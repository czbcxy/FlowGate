import AppKit
import Foundation

/// Metadata describing a running or installed macOS application bundle for visual rule picking.
public struct InstalledAppInfo: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let bundleName: String
    public let bundleIdentifier: String?
    public let bundlePath: String?
    public let executablePath: String?
    public let pid: Int32?
    public let isRunning: Bool
    public let isMultiProcessContainer: Bool

    public init(
        id: String,
        name: String,
        bundleName: String,
        bundleIdentifier: String? = nil,
        bundlePath: String? = nil,
        executablePath: String? = nil,
        pid: Int32? = nil,
        isRunning: Bool = false,
        isMultiProcessContainer: Bool = false
    ) {
        self.id = id
        self.name = name
        self.bundleName = bundleName
        self.bundleIdentifier = bundleIdentifier
        self.bundlePath = bundlePath
        self.executablePath = executablePath
        self.pid = pid
        self.isRunning = isRunning
        self.isMultiProcessContainer = isMultiProcessContainer
    }

    /// Preferred pattern string stored in FlowGate `PolicyMatch.processes`.
    public var policyMatchToken: String {
        if bundleName.hasSuffix(".app") {
            return bundleName
        }
        return name
    }
}

/// Scans running applications (`NSWorkspace.shared.runningApplications`) and installed `.app`
/// bundles under `/Applications`, `/System/Applications`, and `~/Applications`, and identifies
/// multi-process container apps (browsers, IDEs, terminals, Electron apps) so the UI can guide
/// users to enable ancestor process-tree matching (`include_descendants`).
public enum InstalledAppScanner {
    private static let multiProcessBundleIDKeywords: [String] = [
        "chrome",
        "chromium",
        "safari",
        "firefox",
        "brave",
        "edgemac",
        "arc",
        "browser",
        "cursor",
        "vscode",
        "visualstudio",
        "windsurf",
        "jetbrains",
        "xcode",
        "iterm",
        "terminal",
        "ghostty",
        "warp",
        "wezterm",
        "alacritty",
        "kitty",
        "slack",
        "lark",
        "feishu",
        "discord",
        "teams",
        "zoom",
        "electron",
        "claude",
        "chatgpt",
        "openai",
    ]

    private static let multiProcessNameKeywords: [String] = [
        "chrome",
        "safari",
        "firefox",
        "brave",
        "edge",
        "arc",
        "cursor",
        "visual studio code",
        "windsurf",
        "iterm",
        "terminal",
        "ghostty",
        "warp",
        "wezterm",
        "slack",
        "lark",
        "discord",
        "zoom",
        "claude",
        "chatgpt",
    ]

    /// Detects whether an application is a multi-process container (browser, IDE, terminal, Electron).
    public static func isMultiProcessContainer(
        name: String,
        bundleIdentifier: String?,
        bundleURL: URL?
    ) -> Bool {
        let bid = (bundleIdentifier ?? "").lowercased()
        for kw in multiProcessBundleIDKeywords where bid.contains(kw) {
            return true
        }
        let lowerName = name.lowercased()
        for kw in multiProcessNameKeywords where lowerName.contains(kw) {
            return true
        }
        // Check for Electron / Chromium Helper frameworks inside the bundle.
        if let bundleURL {
            let frameworksDir = bundleURL.appendingPathComponent("Contents/Frameworks")
            let electronFramework = frameworksDir.appendingPathComponent("Electron Framework.framework")
            let chromiumFramework = frameworksDir.appendingPathComponent("Chromium Embedded Framework.framework")
            let fm = FileManager.default
            if fm.fileExists(atPath: electronFramework.path) || fm.fileExists(atPath: chromiumFramework.path) {
                return true
            }
        }
        return false
    }

    /// Inspects a `.app` bundle URL (e.g. from Finder drag-and-drop into Policy Editor).
    public static func inspectAppBundle(at url: URL, runningPID: Int32? = nil) -> InstalledAppInfo? {
        let std = url.standardizedFileURL
        guard std.pathExtension.lowercased() == "app" else { return nil }
        let fm = FileManager.default
        guard fm.fileExists(atPath: std.path) else { return nil }

        let bundle = Bundle(url: std)
        let bundleName = std.lastPathComponent
        let displayName = (bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? std.deletingPathExtension().lastPathComponent
        let bundleID = bundle?.bundleIdentifier
        let execPath = bundle?.executableURL?.path
        let multi = isMultiProcessContainer(name: displayName, bundleIdentifier: bundleID, bundleURL: std)

        return InstalledAppInfo(
            id: bundleID ?? std.path,
            name: displayName,
            bundleName: bundleName,
            bundleIdentifier: bundleID,
            bundlePath: std.path,
            executablePath: execPath,
            pid: runningPID,
            isRunning: runningPID != nil,
            isMultiProcessContainer: multi
        )
    }

    /// Scans currently running apps and `/Applications` directories, sorted with running apps first.
    public static func scan(additionalDirectories: [URL] = []) -> [InstalledAppInfo] {
        var byKey: [String: InstalledAppInfo] = [:]

        // 1. Running applications from NSWorkspace.
        for app in NSWorkspace.shared.runningApplications {
            guard app.activationPolicy != .prohibited else { continue }
            guard let name = app.localizedName, !name.isEmpty else { continue }
            let bundleURL = app.bundleURL
            let bundleName = bundleURL?.lastPathComponent ?? name
            let bid = app.bundleIdentifier
            let key = (bid ?? bundleURL?.path ?? name).lowercased()
            let multi = isMultiProcessContainer(name: name, bundleIdentifier: bid, bundleURL: bundleURL)

            let info = InstalledAppInfo(
                id: bid ?? bundleURL?.path ?? "\(name)-\(app.processIdentifier)",
                name: name,
                bundleName: bundleName,
                bundleIdentifier: bid,
                bundlePath: bundleURL?.path,
                executablePath: app.executableURL?.path,
                pid: app.processIdentifier,
                isRunning: true,
                isMultiProcessContainer: multi
            )
            byKey[key] = info
        }

        // 2. Installed .app bundles from standard macOS application directories.
        let fm = FileManager.default
        var scanDirs: [URL] = [
            URL(fileURLWithPath: "/Applications", isDirectory: true),
            URL(fileURLWithPath: "/System/Applications", isDirectory: true),
            fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications", isDirectory: true),
        ]
        scanDirs.append(contentsOf: additionalDirectories)

        for dir in scanDirs {
            guard let items = try? fm.contentsOfDirectory(
                at: dir,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles]
            ) else { continue }

            for item in items {
                if item.pathExtension.lowercased() == "app" {
                    if let info = inspectAppBundle(at: item) {
                        let key = (info.bundleIdentifier ?? info.bundlePath ?? info.name).lowercased()
                        if byKey[key] == nil {
                            byKey[key] = info
                        }
                    }
                } else {
                    // Check one subfolder level (e.g. /System/Applications/Utilities/Terminal.app)
                    var isDir: ObjCBool = false
                    if fm.fileExists(atPath: item.path, isDirectory: &isDir), isDir.boolValue {
                        if let subItems = try? fm.contentsOfDirectory(
                            at: item,
                            includingPropertiesForKeys: nil,
                            options: [.skipsHiddenFiles]
                        ) {
                            for sub in subItems where sub.pathExtension.lowercased() == "app" {
                                if let info = inspectAppBundle(at: sub) {
                                    let key = (info.bundleIdentifier ?? info.bundlePath ?? info.name).lowercased()
                                    if byKey[key] == nil {
                                        byKey[key] = info
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        return byKey.values.sorted { lhs, rhs in
            if lhs.isRunning != rhs.isRunning {
                return lhs.isRunning
            }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
    }

    /// Loads the real macOS app icon for display in the Policy App Picker and Live Flow Timeline.
    public static func icon(for app: InstalledAppInfo) -> NSImage {
        if let path = app.bundlePath, FileManager.default.fileExists(atPath: path) {
            return NSWorkspace.shared.icon(forFile: path)
        }
        if let exec = app.executablePath, FileManager.default.fileExists(atPath: exec) {
            return NSWorkspace.shared.icon(forFile: exec)
        }
        return NSWorkspace.shared.icon(for: .applicationBundle)
    }
}
