import CryptoKit
import Foundation

public enum HelperInstallStatus: Equatable, Sendable {
    case notInstalled
    case installedStopped
    case installedRunning

    public var displayText: String {
        switch self {
        case .notInstalled: return "未安装（仅需在启用 TUN 全局挡位时安装一次）"
        case .installedStopped: return "已安装但未运行"
        case .installedRunning: return "已安装并运行中（/var/run/flowgate.sock）"
        }
    }

    public var isInstalled: Bool {
        self != .notInstalled
    }
}

public enum PrivilegedHelperError: Error, LocalizedError, Sendable {
    case daemonBinaryMissing
    case integrityCheckFailed(String)
    case authorizationCancelledOrFailed(String)

    public var errorDescription: String? {
        switch self {
        case .daemonBinaryMissing:
            return "无法定位内置 flowgated 二进制文件，请先完整构建 FlowGate.app"
        case .integrityCheckFailed(let reason):
            return "flowgated 二进制完整性校验失败，已拒绝提权安装：\(reason)"
        case .authorizationCancelledOrFailed(let msg):
            return "管理员授权未完成或执行失败：\(msg)"
        }
    }
}

/// Manages installation, status verification, LaunchDaemon plist generation, and uninstallation
/// of FlowGate's Gear 2 (`utun_tun`) Privileged Helper (`/Library/PrivilegedHelperTools/local.flowgate.daemon`).
public final class PrivilegedHelperManager: Sendable {
    public static let helperLabel = "local.flowgate.daemon"
    public static let defaultHelperBinaryPath = "/Library/PrivilegedHelperTools/local.flowgate.daemon"
    public static let defaultLaunchDaemonPlistPath = "/Library/LaunchDaemons/local.flowgate.daemon.plist"
    public static let defaultHelperSocketPath = "/var/run/flowgate.sock"
    public static let defaultHelperConfigPath = "/Library/Application Support/FlowGate/config.json"

    public let helperBinaryPath: String
    public let launchDaemonPlistPath: String
    public let helperSocketPath: String
    public let helperConfigPath: String
    private let runner: ShellCommandRunning

    public init(
        helperBinaryPath: String = PrivilegedHelperManager.defaultHelperBinaryPath,
        launchDaemonPlistPath: String = PrivilegedHelperManager.defaultLaunchDaemonPlistPath,
        helperSocketPath: String = PrivilegedHelperManager.defaultHelperSocketPath,
        helperConfigPath: String = PrivilegedHelperManager.defaultHelperConfigPath,
        runner: ShellCommandRunning = ProcessShellRunner()
    ) {
        self.helperBinaryPath = helperBinaryPath
        self.launchDaemonPlistPath = launchDaemonPlistPath
        self.helperSocketPath = helperSocketPath
        self.helperConfigPath = helperConfigPath
        self.runner = runner
    }

    /// Checks filesystem installation and Unix socket reachability for the privileged helper.
    public func checkStatus() async -> HelperInstallStatus {
        let fm = FileManager.default
        let hasBinary = fm.isExecutableFile(atPath: helperBinaryPath)
        let hasPlist = fm.fileExists(atPath: launchDaemonPlistPath)
        guard hasBinary && hasPlist else {
            return .notInstalled
        }
        let client = FlowGateRPCClient(socketPath: helperSocketPath)
        if await client.isReachable() {
            return .installedRunning
        }
        return .installedStopped
    }

    /// Generates the macOS LaunchDaemon XML plist for `local.flowgate.daemon`, binding the
    /// Unix socket with `0660` permissions and `FLOWGATE_RPC_ALLOWED_UID` same-UID peer auth.
    public func generateLaunchDaemonPlist(allowedUID: uid_t = getuid()) -> String {
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>\(Self.helperLabel)</string>
            <key>ProgramArguments</key>
            <array>
                <string>\(helperBinaryPath)</string>
                <string>-mode</string>
                <string>utun_tun</string>
                <string>-socket</string>
                <string>\(helperSocketPath)</string>
                <string>-config</string>
                <string>\(helperConfigPath)</string>
            </array>
            <key>EnvironmentVariables</key>
            <dict>
                <key>FLOWGATE_RPC_ALLOWED_UID</key>
                <string>\(allowedUID)</string>
            </dict>
            <key>RunAtLoad</key>
            <true/>
            <key>KeepAlive</key>
            <true/>
            <key>StandardOutPath</key>
            <string>/var/log/flowgate-daemon.log</string>
            <key>StandardErrorPath</key>
            <string>/var/log/flowgate-daemon.err.log</string>
        </dict>
        </plist>
        """
    }

    /// Generates the shell command executed under `osascript ... with administrator privileges`
    /// to install and bootstrap the privileged TUN helper.
    public func buildInstallShellCommand(
        sourceDaemonBinary: URL,
        sourceConfigFile: URL? = nil,
        allowedUID: uid_t = getuid()
    ) -> String {
        let plistContent = generateLaunchDaemonPlist(allowedUID: allowedUID)
        let plistBase64 = Data(plistContent.utf8).base64EncodedString()
        let srcBin = shellQuote(sourceDaemonBinary.path)
        let dstBin = shellQuote(helperBinaryPath)
        let dstPlist = shellQuote(launchDaemonPlistPath)
        let dstCfgDir = shellQuote(URL(fileURLWithPath: helperConfigPath).deletingLastPathComponent().path)
        let dstCfg = shellQuote(helperConfigPath)

        var lines: [String] = [
            "set -e",
            "mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons \(dstCfgDir)",
            "launchctl bootout system/\(Self.helperLabel) 2>/dev/null || true",
            "cp \(srcBin) \(dstBin)",
            "chown root:wheel \(dstBin)",
            "chmod 755 \(dstBin)",
        ]

        if let sourceConfigFile, FileManager.default.fileExists(atPath: sourceConfigFile.path) {
            lines.append("cp \(shellQuote(sourceConfigFile.path)) \(dstCfg)")
            lines.append("chown root:wheel \(dstCfg)")
            lines.append("chmod 640 \(dstCfg)")
        }

        lines.append("echo \(shellQuote(plistBase64)) | base64 -D > \(dstPlist)")
        lines.append("chown root:wheel \(dstPlist)")
        lines.append("chmod 644 \(dstPlist)")
        lines.append("launchctl bootstrap system \(dstPlist)")
        lines.append("launchctl kickstart -k system/\(Self.helperLabel)")

        return lines.joined(separator: " && ")
    }

    /// Generates the shell command to cleanly stop and uninstall the privileged helper.
    public func buildUninstallShellCommand() -> String {
        let dstBin = shellQuote(helperBinaryPath)
        let dstPlist = shellQuote(launchDaemonPlistPath)
        let sock = shellQuote(helperSocketPath)
        return [
            "launchctl bootout system/\(Self.helperLabel) 2>/dev/null || true",
            "rm -f \(dstPlist) \(dstBin) \(sock)",
        ].joined(separator: " && ")
    }

    /// Computes lowercase hex SHA-256 of a local file for helper binary integrity verification.
    public static func sha256Hex(of fileURL: URL) throws -> String {
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Validates that a candidate `flowgated` binary is safe for privileged installation (P1-2):
    /// 1. Exists as a regular executable file;
    /// 2. When `allowedBundleRoot` is given, its symlink-resolved path resides strictly inside that bundle;
    /// 3. Matches `expectedSHA256` (when provided) to prevent tampered binary substitution;
    /// 4. Passes strict `codesign --verify --strict` (when `requireValidCodeSignature` is true).
    public func verifyDaemonBinaryIntegrity(
        at binaryURL: URL,
        expectedSHA256: String? = nil,
        requireValidCodeSignature: Bool = true,
        allowedBundleRoot: URL? = nil
    ) throws {
        let fm = FileManager.default
        let resolved = binaryURL.resolvingSymlinksInPath().standardizedFileURL

        guard fm.isExecutableFile(atPath: resolved.path) else {
            throw PrivilegedHelperError.integrityCheckFailed("目标文件不存在或不可执行：\(resolved.path)")
        }

        if let allowedBundleRoot {
            let rootResolved = allowedBundleRoot.resolvingSymlinksInPath().standardizedFileURL
            let prefix = rootResolved.path.hasSuffix("/") ? rootResolved.path : rootResolved.path + "/"
            guard resolved.path.hasPrefix(prefix) else {
                throw PrivilegedHelperError.integrityCheckFailed("二进制路径不在受信任的 App Bundle 目录内：\(resolved.path)")
            }
        }

        if let expected = expectedSHA256?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !expected.isEmpty {
            let actual = try Self.sha256Hex(of: resolved)
            guard actual == expected else {
                throw PrivilegedHelperError.integrityCheckFailed("SHA-256 摘要不匹配（期望 \(expected.prefix(16))...，实际 \(actual.prefix(16))...）")
            }
        }

        if requireValidCodeSignature {
            let cs = try runner.run(
                executable: "/usr/bin/codesign",
                arguments: ["--verify", "--strict", resolved.path]
            )
            guard cs.exitCode == 0 else {
                throw PrivilegedHelperError.integrityCheckFailed(
                    "codesign 校验未通过：\(cs.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
                )
            }
        }
    }

    /// Runs the one-time administrator authorization prompt via `osascript` to install the TUN helper
    /// after verifying binary integrity (bundle containment + SHA-256 + codesign).
    public func installHelper(
        sourceDaemonBinary: URL? = nil,
        sourceConfigFile: URL? = nil,
        expectedSHA256: String? = nil
    ) throws {
        let expectedHash = expectedSHA256
            ?? (Bundle.main.object(forInfoDictionaryKey: "FlowGateDaemonSHA256") as? String)

        #if DEBUG
        guard let bin = sourceDaemonBinary ?? FlowGateDaemonManager.locateDaemonBinary() else {
            throw PrivilegedHelperError.daemonBinaryMissing
        }
        try verifyDaemonBinaryIntegrity(
            at: bin,
            expectedSHA256: expectedHash,
            requireValidCodeSignature: expectedHash != nil,
            allowedBundleRoot: nil
        )
        #else
        // Production builds ONLY allow installing the bundled flowgated inside Bundle.main
        // and require both Info.plist SHA-256 pinning and strict codesign verification.
        guard let bin = FlowGateDaemonManager.locateBundledDaemonBinary() else {
            throw PrivilegedHelperError.daemonBinaryMissing
        }
        guard let pinnedHash = expectedHash, !pinnedHash.isEmpty else {
            throw PrivilegedHelperError.integrityCheckFailed("Info.plist 缺少 FlowGateDaemonSHA256 校验摘要")
        }
        _ = sourceDaemonBinary
        try verifyDaemonBinaryIntegrity(
            at: bin,
            expectedSHA256: pinnedHash,
            requireValidCodeSignature: true,
            allowedBundleRoot: Bundle.main.bundleURL
        )
        #endif

        let cmd = buildInstallShellCommand(sourceDaemonBinary: bin, sourceConfigFile: sourceConfigFile)
        try executeWithAdministratorPrivileges(
            shellCommand: cmd,
            prompt: "FlowGate 需要一次性管理员权限以安装 TUN 全局接管辅助守护进程（仅在启用 TUN 挡位时需要）。"
        )
    }

    /// Runs the administrator authorization prompt via `osascript` to uninstall the TUN helper.
    public func uninstallHelper() throws {
        let cmd = buildUninstallShellCommand()
        try executeWithAdministratorPrivileges(
            shellCommand: cmd,
            prompt: "FlowGate 需要管理员权限以卸载 TUN 辅助守护进程并清理 LaunchDaemon。"
        )
    }

    private func executeWithAdministratorPrivileges(shellCommand: String, prompt: String) throws {
        let escapedCmd = appleScriptEscape(shellCommand)
        let escapedPrompt = appleScriptEscape(prompt)
        let script = "do shell script \"\(escapedCmd)\" with prompt \"\(escapedPrompt)\" with administrator privileges"
        let res = try runner.run(executable: "/usr/bin/osascript", arguments: ["-e", script])
        guard res.exitCode == 0 else {
            throw PrivilegedHelperError.authorizationCancelledOrFailed(
                res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        }
    }

    private func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func appleScriptEscape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }
}
