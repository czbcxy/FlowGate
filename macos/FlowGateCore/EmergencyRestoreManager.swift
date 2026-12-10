import Foundation

// MARK: - Emergency Network Restore (一键网络恢复兜底)
//
// scripts/network-emergency-restore.command 是唯一的恢复逻辑实现：杀残留进程、
// 按 network-snapshot.json 还原代理与 DNS、清理 FlowGate 残留路由/utun、刷新 DNS 缓存。
// 这里负责三件事：定位 App 内置脚本副本、把脚本同步到用户可及位置（~/Applications）、
// 以及在用户确认「紧急恢复网络」后以管理员授权运行同一脚本。

public enum EmergencyRestoreError: Error, LocalizedError, Sendable {
    case scriptNotFound
    case restoreFailed(String)

    public var errorDescription: String? {
        switch self {
        case .scriptNotFound:
            return "找不到内置的 network-emergency-restore.command 恢复脚本，请重新安装 FlowGate.app"
        case .restoreFailed(let msg):
            return "紧急网络恢复执行失败：\(msg)"
        }
    }
}

public final class EmergencyRestoreManager: Sendable {
    public static let scriptResourceName = "network-emergency-restore"
    public static let scriptResourceExtension = "command"
    /// 投放到 ~/Applications 的用户可读文件名（双击即可在终端运行）。
    public static let userFacingScriptName = "FlowGate-网络紧急恢复.command"

    private let runner: ShellCommandRunning

    public init(runner: ShellCommandRunning = ProcessShellRunner()) {
        self.runner = runner
    }

    /// Locates the bundled restore script inside `FlowGate.app/Contents/Resources/`.
    /// DEBUG (swift run / swift test) builds have no bundle resources, so a few
    /// repo-relative fallbacks are tried as well.
    public func bundledScriptURL(in bundle: Bundle = .main) -> URL? {
        if let res = bundle.url(
            forResource: Self.scriptResourceName,
            withExtension: Self.scriptResourceExtension
        ), FileManager.default.fileExists(atPath: res.path) {
            return res
        }

        #if DEBUG
        let fm = FileManager.default
        var candidates: [URL] = []
        if let execURL = bundle.executableURL {
            candidates.append(
                execURL.deletingLastPathComponent()
                    .appendingPathComponent("network-emergency-restore.command")
            )
        }
        let cwd = URL(fileURLWithPath: fm.currentDirectoryPath)
        candidates.append(cwd.appendingPathComponent("scripts/network-emergency-restore.command"))
        candidates.append(cwd.appendingPathComponent("../scripts/network-emergency-restore.command"))
        for url in candidates where fm.fileExists(atPath: url.path) {
            return url.standardizedFileURL
        }
        #endif
        return nil
    }

    /// The well-known user-facing location: ~/Applications/<userFacingScriptName>.
    public func userFacingScriptURL(homeDirectory: URL? = nil) -> URL {
        let home = homeDirectory ?? URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
        return home
            .appendingPathComponent("Applications", isDirectory: true)
            .appendingPathComponent(Self.userFacingScriptName)
    }

    /// Copies the bundled script to `~/Applications` (refreshing any older copy so the
    /// on-disk script always matches the running app version) and marks it executable.
    /// Best-effort: callers should swallow errors — a missing copy must never block boot.
    @discardableResult
    public func installUserFacingCopy(
        from bundle: Bundle = .main,
        homeDirectory: URL? = nil
    ) throws -> URL {
        guard let src = bundledScriptURL(in: bundle) else {
            throw EmergencyRestoreError.scriptNotFound
        }
        let dst = userFacingScriptURL(homeDirectory: homeDirectory)
        let fm = FileManager.default
        try fm.createDirectory(at: dst.deletingLastPathComponent(), withIntermediateDirectories: true)
        if fm.fileExists(atPath: dst.path) {
            try fm.removeItem(at: dst)
        }
        try fm.copyItem(at: src, to: dst)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dst.path)
        return dst
    }

    /// Runs the restore script with administrator privileges via `osascript`
    /// (same code path as double-clicking the .command, but with a GUI auth prompt).
    /// The script intentionally kills FlowGate/flowgated first, so this process may
    /// terminate before completion output is observed.
    @discardableResult
    public func runEmergencyRestore(scriptURL: URL? = nil) throws -> ShellCommandResult {
        guard let script = scriptURL ?? bundledScriptURL() else {
            throw EmergencyRestoreError.scriptNotFound
        }
        let shellCmd = "bash '\(script.path.replacingOccurrences(of: "'", with: "'\\''"))'"
        let prompt = "FlowGate 将执行紧急网络恢复：断开代理/TUN 接管、清理残留路由与进程并刷新 DNS 缓存。"
        let osaScript = "do shell script \"\(appleScriptEscape(shellCmd))\" with prompt \"\(appleScriptEscape(prompt))\" with administrator privileges"
        let res = try runner.run(executable: "/usr/bin/osascript", arguments: ["-e", osaScript])
        guard res.exitCode == 0 else {
            throw EmergencyRestoreError.restoreFailed(
                res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        }
        return res
    }

    private func appleScriptEscape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }
}
