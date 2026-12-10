import Foundation

// MARK: - Pre-Takeover Network Baseline Snapshot
//
// FlowGate 在接管系统网络（一挡系统代理 / 二挡 utun 路由劫持）之前，把受影响的
// 系统状态完整快照到固定位置：
//   ~/Library/Application Support/FlowGate/network-snapshot.json
// scripts/network-emergency-restore.command 据此逐项还原，或在无快照时执行保守兜底。

public struct ServiceNetworkSnapshot: Codable, Equatable, Sendable {
    public var name: String
    public var http: ProxyProtocolSetting
    public var https: ProxyProtocolSetting
    public var socks: ProxyProtocolSetting
    /// 捕获时的 DNS 服务器列表；空数组表示「自动获取（DHCP，未手动设置）」。
    public var dnsServers: [String]

    private enum CodingKeys: String, CodingKey {
        case name
        case http
        case https
        case socks
        case dnsServers = "dns_servers"
    }

    public init(
        name: String,
        http: ProxyProtocolSetting,
        https: ProxyProtocolSetting,
        socks: ProxyProtocolSetting,
        dnsServers: [String]
    ) {
        self.name = name
        self.http = http
        self.https = https
        self.socks = socks
        self.dnsServers = dnsServers
    }
}

public struct NetworkBaselineSnapshot: Codable, Equatable, Sendable {
    public var version: Int
    public var createdAt: Date
    public var note: String
    public var ipv4DefaultGateway: String?
    public var ipv4DefaultInterface: String?
    public var ipv6DefaultGateway: String?
    public var ipv6DefaultInterface: String?
    public var services: [ServiceNetworkSnapshot]

    private enum CodingKeys: String, CodingKey {
        case version
        case createdAt = "created_at"
        case note
        case ipv4DefaultGateway = "ipv4_default_gateway"
        case ipv4DefaultInterface = "ipv4_default_interface"
        case ipv6DefaultGateway = "ipv6_default_gateway"
        case ipv6DefaultInterface = "ipv6_default_interface"
        case services
    }

    public init(
        version: Int = 1,
        createdAt: Date,
        note: String,
        ipv4DefaultGateway: String?,
        ipv4DefaultInterface: String?,
        ipv6DefaultGateway: String?,
        ipv6DefaultInterface: String?,
        services: [ServiceNetworkSnapshot]
    ) {
        self.version = version
        self.createdAt = createdAt
        self.note = note
        self.ipv4DefaultGateway = ipv4DefaultGateway
        self.ipv4DefaultInterface = ipv4DefaultInterface
        self.ipv6DefaultGateway = ipv6DefaultGateway
        self.ipv6DefaultInterface = ipv6DefaultInterface
        self.services = services
    }
}

/// Captures the pre-takeover macOS network baseline (per-service HTTP/HTTPS/SOCKS proxy
/// state, per-service DNS servers, and the real IPv4/IPv6 default gateway) and persists
/// it atomically to `network-snapshot.json` for the emergency restore script.
public final class NetworkSnapshotManager: @unchecked Sendable {
    private static let networksetupPath = "/usr/sbin/networksetup"
    private static let routePath = "/sbin/route"

    public static let defaultSnapshotURL: URL = {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return appSupport
            .appendingPathComponent("FlowGate", isDirectory: true)
            .appendingPathComponent("network-snapshot.json")
    }()

    private let runner: ShellCommandRunning
    private let snapshotURL: URL
    private let lock = NSLock()

    public init(
        runner: ShellCommandRunning = ProcessShellRunner(),
        snapshotURL: URL? = nil
    ) {
        self.runner = runner
        self.snapshotURL = snapshotURL ?? Self.defaultSnapshotURL
    }

    public var snapshotExists: Bool {
        FileManager.default.fileExists(atPath: snapshotURL.path)
    }

    /// Captures the current network baseline and atomically replaces the snapshot file.
    /// Call ONLY while FlowGate holds no takeover (no managed system proxy, no active utun),
    /// otherwise the snapshot would record FlowGate's own injected state.
    @discardableResult
    public func captureBaseline() throws -> NetworkBaselineSnapshot {
        lock.lock()
        defer { lock.unlock() }
        return try captureBaselineLocked()
    }

    /// Refreshes the baseline snapshot only while no FlowGate takeover is active;
    /// a no-op when the system proxy is managed or the utun stack is running.
    public func refreshBaselineIfUnmanaged(isSystemProxyManaged: Bool, isTunActive: Bool) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !isSystemProxyManaged, !isTunActive else { return }
        _ = try captureBaselineLocked()
    }

    private func captureBaselineLocked() throws -> NetworkBaselineSnapshot {
        let servicesOut = try runCommand(Self.networksetupPath, ["-listallnetworkservices"])
        let serviceNames = SystemProxyManager.parseNetworkServices(servicesOut)

        var services: [ServiceNetworkSnapshot] = []
        for svc in serviceNames {
            let http = SystemProxyManager.parseProxySetting(
                try runCommand(Self.networksetupPath, ["-getwebproxy", svc])
            )
            let https = SystemProxyManager.parseProxySetting(
                try runCommand(Self.networksetupPath, ["-getsecurewebproxy", svc])
            )
            let socks = SystemProxyManager.parseProxySetting(
                try runCommand(Self.networksetupPath, ["-getsocksfirewallproxy", svc])
            )
            let dnsRaw = (try? runCommand(Self.networksetupPath, ["-getdnsservers", svc])) ?? ""
            services.append(
                ServiceNetworkSnapshot(
                    name: svc,
                    http: http,
                    https: https,
                    socks: socks,
                    dnsServers: Self.parseDNSServers(dnsRaw)
                )
            )
        }

        let (gw4, if4) = Self.parseRouteGet((try? runCommand(Self.routePath, ["-n", "get", "default"])) ?? "")
        let (gw6, if6) = Self.parseRouteGet((try? runCommand(Self.routePath, ["-n", "get", "-inet6", "default"])) ?? "")

        let snapshot = NetworkBaselineSnapshot(
            createdAt: Date(),
            note: "FlowGate 接管前的系统网络基线快照；供 scripts/network-emergency-restore.command 紧急还原使用。",
            ipv4DefaultGateway: gw4,
            ipv4DefaultInterface: if4,
            ipv6DefaultGateway: gw6,
            ipv6DefaultInterface: if6,
            services: services
        )
        try persist(snapshot)
        return snapshot
    }

    /// Parses `networksetup -getdnsservers` output: either one server per line, or
    /// "There aren't any DNS Servers set on <service>." when DHCP-managed.
    public static func parseDNSServers(_ output: String) -> [String] {
        output
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { line in
                !line.isEmpty
                    && !line.hasPrefix("There aren't")
                    && !line.lowercased().hasPrefix("there are")
            }
    }

    /// Parses `route -n get default` output into (gateway, interface) names.
    public static func parseRouteGet(_ output: String) -> (gateway: String?, interface: String?) {
        var gateway: String?
        var iface: String?
        for line in output.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("gateway:") {
                gateway = String(trimmed.dropFirst("gateway:".count)).trimmingCharacters(in: .whitespaces)
            } else if trimmed.hasPrefix("interface:") {
                iface = String(trimmed.dropFirst("interface:".count)).trimmingCharacters(in: .whitespaces)
            }
        }
        return (gateway, iface)
    }

    private func runCommand(_ executable: String, _ args: [String]) throws -> String {
        let res = try runner.run(executable: executable, arguments: args)
        guard res.exitCode == 0 else {
            throw SystemProxyError.commandFailed(command: args.joined(separator: " "), stderr: res.stderr)
        }
        return res.stdout
    }

    private func persist(_ snapshot: NetworkBaselineSnapshot) throws {
        let dir = snapshotURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // .atomic writes to a temp file then renames: a crash mid-write can never
        // leave a truncated half-JSON snapshot for the restore script to trip on.
        let data = try FlowGateJSON.makeEncoder(prettyPrinted: true).encode(snapshot)
        try data.write(to: snapshotURL, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: snapshotURL.path)
    }
}
