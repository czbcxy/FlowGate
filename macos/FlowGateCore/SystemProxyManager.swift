import Foundation

// MARK: - Command Runner Abstraction (Testable without mutating host network settings)

public struct ShellCommandResult: Sendable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public init(exitCode: Int32, stdout: String, stderr: String = "") {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }
}

public protocol ShellCommandRunning: Sendable {
    func run(executable: String, arguments: [String]) throws -> ShellCommandResult
}

public struct ProcessShellRunner: ShellCommandRunning {
    public init() {}

    public func run(executable: String, arguments: [String]) throws -> ShellCommandResult {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        try proc.run()
        proc.waitUntilExit()

        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        return ShellCommandResult(
            exitCode: proc.terminationStatus,
            stdout: String(data: outData, encoding: .utf8) ?? "",
            stderr: String(data: errData, encoding: .utf8) ?? ""
        )
    }
}

// MARK: - Proxy State Snapshots

public struct ProxyProtocolSetting: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var server: String
    public var port: Int

    public init(enabled: Bool, server: String = "", port: Int = 0) {
        self.enabled = enabled
        self.server = server
        self.port = port
    }
}

public struct ServiceProxySnapshot: Codable, Equatable, Sendable {
    public var serviceName: String
    public var http: ProxyProtocolSetting
    public var https: ProxyProtocolSetting
    public var socks: ProxyProtocolSetting

    public init(
        serviceName: String,
        http: ProxyProtocolSetting,
        https: ProxyProtocolSetting,
        socks: ProxyProtocolSetting
    ) {
        self.serviceName = serviceName
        self.http = http
        self.https = https
        self.socks = socks
    }
}

public struct SystemProxyBackup: Codable, Equatable, Sendable {
    public var createdAt: Date
    public var gatewayHost: String
    public var gatewayPort: Int
    public var services: [ServiceProxySnapshot]
}

public enum SystemProxyError: Error, LocalizedError, Sendable {
    case noActiveNetworkServices
    case commandFailed(command: String, stderr: String)

    public var errorDescription: String? {
        switch self {
        case .noActiveNetworkServices:
            return "未检测到可用的 macOS 网络服务（Wi-Fi / 以太网）"
        case .commandFailed(let cmd, let stderr):
            return "执行 networksetup 失败（\(cmd)）：\(stderr)"
        }
    }
}

// MARK: - SystemProxyManager

/// Manages macOS `networksetup` HTTP/HTTPS/SOCKS system proxies for Gear 1 (`local_gateway`)
/// with persistent backup snapshots and atomic rollback on stop, exit, or crash recovery.
public final class SystemProxyManager: @unchecked Sendable {
    private static let networksetupPath = "/usr/sbin/networksetup"

    private let runner: ShellCommandRunning
    private let backupURL: URL
    private let lock = NSLock()
    private var activeBackup: SystemProxyBackup?

    public init(
        runner: ShellCommandRunning = ProcessShellRunner(),
        backupURL: URL? = nil
    ) {
        self.runner = runner
        if let backupURL {
            self.backupURL = backupURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
            self.backupURL = appSupport
                .appendingPathComponent("FlowGate", isDirectory: true)
                .appendingPathComponent("system-proxy-backup.json")
        }
        self.activeBackup = loadPersistedBackup()
    }

    public var isSystemProxyManaged: Bool {
        lock.lock()
        defer { lock.unlock() }
        return activeBackup != nil
    }

    public var hasPendingCrashRecoveryBackup: Bool {
        FileManager.default.fileExists(atPath: backupURL.path)
    }

    /// Parses `networksetup -listallnetworkservices` output, skipping header and disabled (`*`) services.
    public static func parseNetworkServices(_ output: String) -> [String] {
        output
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { line in
                guard !line.isEmpty else { return false }
                if line.hasPrefix("An asterisk") { return false }
                if line.hasPrefix("*") { return false }
                return true
            }
    }

    /// Parses `networksetup -getwebproxy` / `-getsecurewebproxy` / `-getsocksfirewallproxy` output.
    public static func parseProxySetting(_ output: String) -> ProxyProtocolSetting {
        var enabled = false
        var server = ""
        var port = 0

        for line in output.components(separatedBy: .newlines) {
            let parts = line.split(separator: ":", maxSplits: 1).map { String($0).trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2 else { continue }
            switch parts[0].lowercased() {
            case "enabled":
                enabled = parts[1].lowercased() == "yes"
            case "server":
                server = parts[1]
            case "port":
                port = Int(parts[1]) ?? 0
            default:
                break
            }
        }
        return ProxyProtocolSetting(enabled: enabled, server: server, port: port)
    }

    /// Lists enabled macOS network services eligible for system proxy attachment.
    public func listActiveServices() throws -> [String] {
        let res = try runner.run(executable: Self.networksetupPath, arguments: ["-listallnetworkservices"])
        guard res.exitCode == 0 else {
            throw SystemProxyError.commandFailed(command: "-listallnetworkservices", stderr: res.stderr)
        }
        return Self.parseNetworkServices(res.stdout)
    }

    /// Captures existing proxy settings, persists a recovery backup, and enables FlowGate's local gateway proxy.
    public func enableLocalGatewayProxy(host: String, port: Int) throws {
        lock.lock()
        defer { lock.unlock() }

        let services = try listActiveServices()
        guard !services.isEmpty else {
            throw SystemProxyError.noActiveNetworkServices
        }

        // Preserve original snapshot only if we haven't already saved one.
        if activeBackup == nil {
            var snapshots: [ServiceProxySnapshot] = []
            for svc in services {
                let httpOut = try runNetworkSetup(["-getwebproxy", svc])
                let httpsOut = try runNetworkSetup(["-getsecurewebproxy", svc])
                let socksOut = try runNetworkSetup(["-getsocksfirewallproxy", svc])
                snapshots.append(
                    ServiceProxySnapshot(
                        serviceName: svc,
                        http: Self.parseProxySetting(httpOut),
                        https: Self.parseProxySetting(httpsOut),
                        socks: Self.parseProxySetting(socksOut)
                    )
                )
            }
            let backup = SystemProxyBackup(
                createdAt: Date(),
                gatewayHost: host,
                gatewayPort: port,
                services: snapshots
            )
            try persistBackup(backup)
            activeBackup = backup
        }

        let portStr = String(port)
        var appliedServices: [String] = []
        do {
            for svc in services {
                _ = try runNetworkSetup(["-setwebproxy", svc, host, portStr])
                _ = try runNetworkSetup(["-setsecurewebproxy", svc, host, portStr])
                _ = try runNetworkSetup(["-setsocksfirewallproxy", svc, host, portStr])
                _ = try runNetworkSetup(["-setwebproxystate", svc, "on"])
                _ = try runNetworkSetup(["-setsecurewebproxystate", svc, "on"])
                _ = try runNetworkSetup(["-setsocksfirewallproxystate", svc, "on"])
                appliedServices.append(svc)
            }
        } catch {
            // Best-effort atomic rollback if enabling failed partway through.
            if let backup = activeBackup, !appliedServices.isEmpty {
                try? restoreLocked(backup: backup)
            }
            throw error
        }
    }

    /// Atomically restores every network service back to its pre-FlowGate system proxy configuration.
    public func restoreOriginalProxies() throws {
        lock.lock()
        defer { lock.unlock() }

        let backup = activeBackup ?? loadPersistedBackup()
        guard let backup else { return }
        try restoreLocked(backup: backup)
    }

    private func restoreLocked(backup: SystemProxyBackup) throws {
        var firstError: Error?
        for snap in backup.services {
            do {
                try restoreProtocol(
                    service: snap.serviceName,
                    setting: snap.http,
                    setCmd: "-setwebproxy",
                    stateCmd: "-setwebproxystate"
                )
                try restoreProtocol(
                    service: snap.serviceName,
                    setting: snap.https,
                    setCmd: "-setsecurewebproxy",
                    stateCmd: "-setsecurewebproxystate"
                )
                try restoreProtocol(
                    service: snap.serviceName,
                    setting: snap.socks,
                    setCmd: "-setsocksfirewallproxy",
                    stateCmd: "-setsocksfirewallproxystate"
                )
            } catch {
                if firstError == nil { firstError = error }
            }
        }

        activeBackup = nil
        try? FileManager.default.removeItem(at: backupURL)

        if let firstError {
            throw firstError
        }
    }

    private func restoreProtocol(
        service: String,
        setting: ProxyProtocolSetting,
        setCmd: String,
        stateCmd: String
    ) throws {
        if setting.enabled && !setting.server.isEmpty && setting.port > 0 {
            _ = try runNetworkSetup([setCmd, service, setting.server, String(setting.port)])
            _ = try runNetworkSetup([stateCmd, service, "on"])
        } else {
            // P2-8: Clear FlowGate's host/port cleanly before disabling so no stale proxy address remains.
            _ = try runNetworkSetup([setCmd, service, "", "0"])
            _ = try runNetworkSetup([stateCmd, service, "off"])
        }
    }

    private func runNetworkSetup(_ args: [String]) throws -> String {
        let res = try runner.run(executable: Self.networksetupPath, arguments: args)
        guard res.exitCode == 0 else {
            throw SystemProxyError.commandFailed(command: args.joined(separator: " "), stderr: res.stderr)
        }
        return res.stdout
    }

    private func persistBackup(_ backup: SystemProxyBackup) throws {
        let dir = backupURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let data = try FlowGateJSON.makeEncoder(prettyPrinted: true).encode(backup)
        try data.write(to: backupURL, options: [.atomic])
    }

    private func loadPersistedBackup() -> SystemProxyBackup? {
        guard let data = try? Data(contentsOf: backupURL) else { return nil }
        return try? FlowGateJSON.makeDecoder().decode(SystemProxyBackup.self, from: data)
    }

    /// Parses "host:port" (e.g. "127.0.0.1:7890") into (host, port).
    public static func parseHostPort(_ listenAddr: String) -> (host: String, port: Int)? {
        let trimmed = listenAddr.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let lastColon = trimmed.lastIndex(of: ":") else { return nil }
        let hostRaw = String(trimmed[..<lastColon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let portRaw = String(trimmed[trimmed.index(after: lastColon)...])
        guard let port = Int(portRaw), (1...65535).contains(port) else { return nil }
        let host = (hostRaw.isEmpty || hostRaw == "0.0.0.0" || hostRaw == "::") ? "127.0.0.1" : hostRaw
        return (host, port)
    }
}
