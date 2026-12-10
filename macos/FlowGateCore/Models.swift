import Foundation

// MARK: - JSON Coding Helpers (Go RFC3339Nano Compatible)

public enum FlowGateJSON {
    public static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let str = try container.decode(String.self)
            if let parsed = parseRFC3339Date(str) {
                return parsed
            }
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid RFC3339 date: \(str)"
            )
        }
        return decoder
    }

    public static func makeEncoder(prettyPrinted: Bool = false) -> JSONEncoder {
        let encoder = JSONEncoder()
        var formatting: JSONEncoder.OutputFormatting = [.withoutEscapingSlashes]
        if prettyPrinted {
            formatting.insert(.prettyPrinted)
            formatting.insert(.sortedKeys)
        }
        encoder.outputFormatting = formatting
        encoder.dateEncodingStrategy = .custom { date, encoder in
            var container = encoder.singleValueContainer()
            let fmt = ISO8601DateFormatter()
            fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            try container.encode(fmt.string(from: date))
        }
        return encoder
    }

    public static func parseRFC3339Date(_ raw: String) -> Date? {
        if raw.hasPrefix("0001-01-01") {
            return Date(timeIntervalSince1970: 0)
        }
        let withFrac = ISO8601DateFormatter()
        withFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = withFrac.date(from: raw) {
            return d
        }
        let noFrac = ISO8601DateFormatter()
        noFrac.formatOptions = [.withInternetDateTime]
        if let d = noFrac.date(from: raw) {
            return d
        }
        // Go time.Time may emit up to 9 fractional digits (nanoseconds); truncate to 6 if needed.
        if let dotIdx = raw.firstIndex(of: ".") {
            let suffixStart = raw[raw.index(after: dotIdx)...].firstIndex(where: { $0 == "Z" || $0 == "+" || $0 == "-" })
            if let tzIdx = suffixStart {
                let frac = raw[raw.index(after: dotIdx)..<tzIdx]
                let clamped = String(frac.prefix(6))
                let normalized = "\(raw[..<dotIdx]).\(clamped)\(raw[tzIdx...])"
                if let d = withFrac.date(from: normalized) {
                    return d
                }
            }
        }
        return nil
    }
}

// MARK: - Core Constants & Enums

public enum EngineMode: String, Codable, CaseIterable, Sendable, Identifiable {
    case localGateway = "local_gateway"
    case utunTun = "utun_tun"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .localGateway: return "本地混合网关 (免密码)"
        case .utunTun: return "TUN 全局接管 (TCP+UDP)"
        }
    }

    public var shortName: String {
        switch self {
        case .localGateway: return "本地网关"
        case .utunTun: return "TUN 全局"
        }
    }
}

public enum TunnelType: String, Codable, CaseIterable, Sendable, Identifiable {
    case socks5 = "socks5"
    case socks4 = "socks4"
    case socks4a = "socks4a"
    case http = "http"
    case https = "https"
    case shadowsocks = "shadowsocks"
    case trojan = "trojan"
    case vless = "vless"
    case vmess = "vmess"
    case chain = "chain"
    case direct = "direct"
    case reject = "reject"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .socks5: return "SOCKS5"
        case .socks4: return "SOCKS4"
        case .socks4a: return "SOCKS4a"
        case .http: return "HTTP"
        case .https: return "HTTPS"
        case .shadowsocks: return "Shadowsocks"
        case .trojan: return "Trojan"
        case .vless: return "VLESS"
        case .vmess: return "VMess"
        case .chain: return "多跳串联链"
        case .direct: return "直连"
        case .reject: return "拦截"
        }
    }

    public var shortBadge: String {
        switch self {
        case .shadowsocks: return "SS"
        default: return displayName
        }
    }

    public static var singleHopCases: [TunnelType] {
        [.shadowsocks, .trojan, .vless, .vmess, .socks5, .socks4a, .socks4, .http, .https]
    }
}

public enum GroupStrategy: String, Codable, CaseIterable, Sendable, Identifiable {
    case failover = "failover"
    case lowestRTT = "lowest_rtt"
    case consistentHash = "consistent_hash"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .failover: return "主备故障转移 (Failover)"
        case .lowestRTT: return "最低延迟优选 (Lowest-RTT)"
        case .consistentHash: return "eTLD+1 一致性哈希"
        }
    }
}

public enum ProxyDNSMode: String, Codable, CaseIterable, Sendable, Identifiable {
    case tcp = "tcp"
    case doh = "doh"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .tcp: return "DNS over TCP (RFC 1035)"
        case .doh: return "DNS over HTTPS (RFC 8484)"
        }
    }
}

// MARK: - Declarative Configuration Schema v1.0 (Aligned with spec/flowgate-config.schema.json)

public struct FlowGateConfig: Codable, Equatable, Sendable {
    public var schemaVersion: String
    public var profileName: String?
    public var engine: EngineConfig
    public var dns: DNSConfig
    public var localDirectCIDRs: [String]?
    public var subscriptions: [SubscriptionConfig]?
    public var tunnels: [TunnelConfig]
    public var tunnelGroups: [TunnelGroupConfig]?
    public var policies: [PolicyConfig]
    public var defaultTarget: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case profileName = "profile_name"
        case engine
        case dns
        case localDirectCIDRs = "local_direct_cidrs"
        case subscriptions
        case tunnels
        case tunnelGroups = "tunnel_groups"
        case policies
        case defaultTarget = "default_target"
    }

    public init(
        schemaVersion: String = "1.0",
        profileName: String? = "Default Profile",
        engine: EngineConfig = EngineConfig(),
        dns: DNSConfig = DNSConfig(),
        localDirectCIDRs: [String]? = FlowGateConfig.defaultLocalDirectCIDRs,
        subscriptions: [SubscriptionConfig]? = nil,
        tunnels: [TunnelConfig] = [],
        tunnelGroups: [TunnelGroupConfig]? = [],
        policies: [PolicyConfig] = [],
        defaultTarget: String = "DIRECT"
    ) {
        self.schemaVersion = schemaVersion
        self.profileName = profileName
        self.engine = engine
        self.dns = dns
        self.localDirectCIDRs = localDirectCIDRs
        self.subscriptions = subscriptions
        self.tunnels = tunnels
        self.tunnelGroups = tunnelGroups
        self.policies = policies
        self.defaultTarget = defaultTarget
    }

    public static let defaultLocalDirectCIDRs: [String] = [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fe80::/10",
        "fc00::/7",
    ]

    public static func defaultConfig(socketPath: String? = nil) -> FlowGateConfig {
        var cfg = FlowGateConfig()
        if let socketPath, !socketPath.isEmpty {
            cfg.engine.rpc.socketPath = socketPath
        }
        return cfg
    }

    /// Returns all selectable routing targets (DIRECT, REJECT, tunnels, and tunnel groups).
    public var availableTargets: [(id: String, label: String)] {
        var list: [(String, String)] = [
            ("DIRECT", "DIRECT（物理网卡直连）"),
            ("REJECT", "REJECT（立即拦截断开）"),
        ]
        for t in tunnels {
            list.append((t.id, "\(t.name) [\(t.type.displayName)]"))
        }
        for g in tunnelGroups ?? [] {
            list.append((g.id, "\(g.name) [通道组 · \(g.strategy.displayName)]"))
        }
        return list
    }

    public func displayName(forTarget targetID: String) -> String {
        if targetID == "DIRECT" { return "DIRECT" }
        if targetID == "REJECT" { return "REJECT" }
        if let t = tunnels.first(where: { $0.id == targetID }) { return t.name }
        if let g = (tunnelGroups ?? []).first(where: { $0.id == targetID }) { return g.name }
        return targetID
    }
}

public struct EngineConfig: Codable, Equatable, Sendable {
    public var mode: EngineMode
    public var localGateway: LocalGatewayConfig
    public var utun: UtunConfig
    public var rpc: RPCConfig

    enum CodingKeys: String, CodingKey {
        case mode
        case localGateway = "local_gateway"
        case utun
        case rpc
    }

    public init(
        mode: EngineMode = .localGateway,
        localGateway: LocalGatewayConfig = LocalGatewayConfig(),
        utun: UtunConfig = UtunConfig(),
        rpc: RPCConfig = RPCConfig()
    ) {
        self.mode = mode
        self.localGateway = localGateway
        self.utun = utun
        self.rpc = rpc
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.mode = try c.decodeIfPresent(EngineMode.self, forKey: .mode) ?? .localGateway
        self.localGateway = try c.decodeIfPresent(LocalGatewayConfig.self, forKey: .localGateway) ?? LocalGatewayConfig()
        self.utun = try c.decodeIfPresent(UtunConfig.self, forKey: .utun) ?? UtunConfig()
        self.rpc = try c.decodeIfPresent(RPCConfig.self, forKey: .rpc) ?? RPCConfig()
    }
}

public struct LocalGatewayConfig: Codable, Equatable, Sendable {
    public var listenAddr: String
    public var allowLAN: Bool

    enum CodingKeys: String, CodingKey {
        case listenAddr = "listen_addr"
        case allowLAN = "allow_lan"
    }

    public init(listenAddr: String = "127.0.0.1:7890", allowLAN: Bool = false) {
        self.listenAddr = listenAddr
        self.allowLAN = allowLAN
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.listenAddr = try c.decodeIfPresent(String.self, forKey: .listenAddr) ?? "127.0.0.1:7890"
        self.allowLAN = try c.decodeIfPresent(Bool.self, forKey: .allowLAN) ?? false
    }
}

public struct UtunConfig: Codable, Equatable, Sendable {
    public var interfaceName: String?
    public var mtu: Int
    public var ipv4CIDR: String
    public var ipv6CIDR: String?
    public var autoRoute: Bool
    public var bypassRFC1918: Bool
    public var bypassCIDRs: [String]?
    public var bindInterface: String?

    enum CodingKeys: String, CodingKey {
        case interfaceName = "interface_name"
        case mtu
        case ipv4CIDR = "ipv4_cidr"
        case ipv6CIDR = "ipv6_cidr"
        case autoRoute = "auto_route"
        case bypassRFC1918 = "bypass_rfc1918"
        case bypassCIDRs = "bypass_cidrs"
        case bindInterface = "bind_interface"
    }

    public init(
        interfaceName: String? = nil,
        mtu: Int = 1500,
        ipv4CIDR: String = "198.18.0.1/15",
        ipv6CIDR: String? = nil,
        autoRoute: Bool = true,
        bypassRFC1918: Bool = true,
        bypassCIDRs: [String]? = nil,
        bindInterface: String? = nil
    ) {
        self.interfaceName = interfaceName
        self.mtu = mtu
        self.ipv4CIDR = ipv4CIDR
        self.ipv6CIDR = ipv6CIDR
        self.autoRoute = autoRoute
        self.bypassRFC1918 = bypassRFC1918
        self.bypassCIDRs = bypassCIDRs
        self.bindInterface = bindInterface
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.interfaceName = try c.decodeIfPresent(String.self, forKey: .interfaceName)
        self.mtu = try c.decodeIfPresent(Int.self, forKey: .mtu) ?? 1500
        self.ipv4CIDR = try c.decodeIfPresent(String.self, forKey: .ipv4CIDR) ?? "198.18.0.1/15"
        self.ipv6CIDR = try c.decodeIfPresent(String.self, forKey: .ipv6CIDR)
        self.autoRoute = try c.decodeIfPresent(Bool.self, forKey: .autoRoute) ?? true
        self.bypassRFC1918 = try c.decodeIfPresent(Bool.self, forKey: .bypassRFC1918) ?? true
        self.bypassCIDRs = try c.decodeIfPresent([String].self, forKey: .bypassCIDRs)
        self.bindInterface = try c.decodeIfPresent(String.self, forKey: .bindInterface)
    }
}

public struct RPCConfig: Codable, Equatable, Sendable {
    public var socketPath: String
    public var socketMode: String

    enum CodingKeys: String, CodingKey {
        case socketPath = "socket_path"
        case socketMode = "socket_mode"
    }

    public init(socketPath: String = "/tmp/flowgate-flowgated.sock", socketMode: String = "0660") {
        self.socketPath = socketPath
        self.socketMode = socketMode
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.socketPath = try c.decodeIfPresent(String.self, forKey: .socketPath) ?? "/tmp/flowgate-flowgated.sock"
        self.socketMode = try c.decodeIfPresent(String.self, forKey: .socketMode) ?? "0660"
    }
}

public struct DNSConfig: Codable, Equatable, Sendable {
    public var fakeIP: FakeIPConfig
    public var upstreamDirect: [String]?
    public var upstreamProxy: ProxyDNSConfig
    public var sniffing: SniffingConfig

    enum CodingKeys: String, CodingKey {
        case fakeIP = "fake_ip"
        case upstreamDirect = "upstream_direct"
        case upstreamProxy = "upstream_proxy"
        case sniffing
    }

    public init(
        fakeIP: FakeIPConfig = FakeIPConfig(),
        upstreamDirect: [String]? = ["223.5.5.5:53", "114.114.114.114:53"],
        upstreamProxy: ProxyDNSConfig = ProxyDNSConfig(),
        sniffing: SniffingConfig = SniffingConfig()
    ) {
        self.fakeIP = fakeIP
        self.upstreamDirect = upstreamDirect
        self.upstreamProxy = upstreamProxy
        self.sniffing = sniffing
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.fakeIP = try c.decodeIfPresent(FakeIPConfig.self, forKey: .fakeIP) ?? FakeIPConfig()
        self.upstreamDirect = try c.decodeIfPresent([String].self, forKey: .upstreamDirect)
        self.upstreamProxy = try c.decodeIfPresent(ProxyDNSConfig.self, forKey: .upstreamProxy) ?? ProxyDNSConfig()
        self.sniffing = try c.decodeIfPresent(SniffingConfig.self, forKey: .sniffing) ?? SniffingConfig()
    }
}

public struct FakeIPConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var cidr: String
    public var poolSize: Int
    public var ttlSeconds: Int
    public var bypassDomains: [String]?

    enum CodingKeys: String, CodingKey {
        case enabled
        case cidr
        case poolSize = "pool_size"
        case ttlSeconds = "ttl_seconds"
        case bypassDomains = "bypass_domains"
    }

    public init(
        enabled: Bool = true,
        cidr: String = "198.18.0.0/15",
        poolSize: Int = 32768,
        ttlSeconds: Int = 60,
        bypassDomains: [String]? = ["localhost", "*.local", "*.lan", "*.home.arpa", "*.internal"]
    ) {
        self.enabled = enabled
        self.cidr = cidr
        self.poolSize = poolSize
        self.ttlSeconds = ttlSeconds
        self.bypassDomains = bypassDomains
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        self.cidr = try c.decodeIfPresent(String.self, forKey: .cidr) ?? "198.18.0.0/15"
        self.poolSize = try c.decodeIfPresent(Int.self, forKey: .poolSize) ?? 32768
        self.ttlSeconds = try c.decodeIfPresent(Int.self, forKey: .ttlSeconds) ?? 60
        self.bypassDomains = try c.decodeIfPresent([String].self, forKey: .bypassDomains)
    }
}

public struct ProxyDNSConfig: Codable, Equatable, Sendable {
    public var mode: ProxyDNSMode
    public var server: String
    public var tunnelID: String?

    enum CodingKeys: String, CodingKey {
        case mode
        case server
        case tunnelID = "tunnel_id"
    }

    public init(mode: ProxyDNSMode = .tcp, server: String = "1.1.1.1:53", tunnelID: String? = nil) {
        self.mode = mode
        self.server = server
        self.tunnelID = tunnelID
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.mode = try c.decodeIfPresent(ProxyDNSMode.self, forKey: .mode) ?? .tcp
        self.server = try c.decodeIfPresent(String.self, forKey: .server) ?? "1.1.1.1:53"
        self.tunnelID = try c.decodeIfPresent(String.self, forKey: .tunnelID)
    }
}

public struct SniffingConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var tlsSNI: Bool
    public var quicSNI: Bool
    public var httpHost: Bool

    enum CodingKeys: String, CodingKey {
        case enabled
        case tlsSNI = "tls_sni"
        case quicSNI = "quic_sni"
        case httpHost = "http_host"
    }

    public init(enabled: Bool = true, tlsSNI: Bool = true, quicSNI: Bool = true, httpHost: Bool = true) {
        self.enabled = enabled
        self.tlsSNI = tlsSNI
        self.quicSNI = quicSNI
        self.httpHost = httpHost
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        self.tlsSNI = try c.decodeIfPresent(Bool.self, forKey: .tlsSNI) ?? true
        self.quicSNI = try c.decodeIfPresent(Bool.self, forKey: .quicSNI) ?? true
        self.httpHost = try c.decodeIfPresent(Bool.self, forKey: .httpHost) ?? true
    }
}

public struct TLSConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var serverName: String?
    public var insecureSkipVerify: Bool
    public var alpn: [String]?

    enum CodingKeys: String, CodingKey {
        case enabled
        case serverName = "server_name"
        case insecureSkipVerify = "insecure_skip_verify"
        case alpn
    }

    public init(enabled: Bool = false, serverName: String? = nil, insecureSkipVerify: Bool = false, alpn: [String]? = nil) {
        self.enabled = enabled
        self.serverName = serverName
        self.insecureSkipVerify = insecureSkipVerify
        self.alpn = alpn
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        self.serverName = try c.decodeIfPresent(String.self, forKey: .serverName)
        self.insecureSkipVerify = try c.decodeIfPresent(Bool.self, forKey: .insecureSkipVerify) ?? false
        self.alpn = try c.decodeIfPresent([String].self, forKey: .alpn)
    }
}

public struct TransportConfig: Codable, Equatable, Sendable {
    public var type: String
    public var path: String?
    public var host: String?
    public var headers: [String: String]?

    public init(type: String = "tcp", path: String? = nil, host: String? = nil, headers: [String: String]? = nil) {
        self.type = type
        self.path = path
        self.host = host
        self.headers = headers
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.type = try c.decodeIfPresent(String.self, forKey: .type) ?? "tcp"
        self.path = try c.decodeIfPresent(String.self, forKey: .path)
        self.host = try c.decodeIfPresent(String.self, forKey: .host)
        self.headers = try c.decodeIfPresent([String: String].self, forKey: .headers)
    }
}

public struct UnsupportedNode: Codable, Equatable, Sendable, Identifiable {
    public var name: String
    public var protocolName: String
    public var unsupportedReason: String

    public var id: String { "\(protocolName)-\(name)-\(unsupportedReason)" }

    enum CodingKeys: String, CodingKey {
        case name
        case protocolName = "protocol"
        case unsupportedReason = "unsupported_reason"
    }

    public init(name: String, protocolName: String, unsupportedReason: String) {
        self.name = name
        self.protocolName = protocolName
        self.unsupportedReason = unsupportedReason
    }
}

public struct SubscriptionConfig: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var url: String?
    public var nodePrefix: String?
    public var groupID: String?
    public var uploadBytes: UInt64
    public var downloadBytes: UInt64
    public var usedBytes: UInt64
    public var totalBytes: UInt64
    public var expireUnix: Int64
    public var updateIntervalHrs: Int
    public var updatedAt: String?
    public var nodeCount: Int
    public var supportedCount: Int
    public var unsupportedCount: Int
    public var unsupportedNodes: [UnsupportedNode]?

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case url
        case nodePrefix = "node_prefix"
        case groupID = "group_id"
        case uploadBytes = "upload_bytes"
        case downloadBytes = "download_bytes"
        case usedBytes = "used_bytes"
        case totalBytes = "total_bytes"
        case expireUnix = "expire_unix"
        case updateIntervalHrs = "update_interval_hrs"
        case updatedAt = "updated_at"
        case nodeCount = "node_count"
        case supportedCount = "supported_count"
        case unsupportedCount = "unsupported_count"
        case unsupportedNodes = "unsupported_nodes"
    }

    public init(
        id: String,
        name: String,
        url: String? = nil,
        nodePrefix: String? = nil,
        groupID: String? = nil,
        uploadBytes: UInt64 = 0,
        downloadBytes: UInt64 = 0,
        usedBytes: UInt64 = 0,
        totalBytes: UInt64 = 0,
        expireUnix: Int64 = 0,
        updateIntervalHrs: Int = 0,
        updatedAt: String? = nil,
        nodeCount: Int = 0,
        supportedCount: Int = 0,
        unsupportedCount: Int = 0,
        unsupportedNodes: [UnsupportedNode]? = nil
    ) {
        self.id = id
        self.name = name
        self.url = url
        self.nodePrefix = nodePrefix
        self.groupID = groupID
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.usedBytes = usedBytes
        self.totalBytes = totalBytes
        self.expireUnix = expireUnix
        self.updateIntervalHrs = updateIntervalHrs
        self.updatedAt = updatedAt
        self.nodeCount = nodeCount
        self.supportedCount = supportedCount
        self.unsupportedCount = unsupportedCount
        self.unsupportedNodes = unsupportedNodes
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.name = try c.decode(String.self, forKey: .name)
        self.url = try c.decodeIfPresent(String.self, forKey: .url)
        self.nodePrefix = try c.decodeIfPresent(String.self, forKey: .nodePrefix)
        self.groupID = try c.decodeIfPresent(String.self, forKey: .groupID)
        self.uploadBytes = try c.decodeIfPresent(UInt64.self, forKey: .uploadBytes) ?? 0
        self.downloadBytes = try c.decodeIfPresent(UInt64.self, forKey: .downloadBytes) ?? 0
        self.usedBytes = try c.decodeIfPresent(UInt64.self, forKey: .usedBytes) ?? 0
        self.totalBytes = try c.decodeIfPresent(UInt64.self, forKey: .totalBytes) ?? 0
        self.expireUnix = try c.decodeIfPresent(Int64.self, forKey: .expireUnix) ?? 0
        self.updateIntervalHrs = try c.decodeIfPresent(Int.self, forKey: .updateIntervalHrs) ?? 0
        self.updatedAt = try c.decodeIfPresent(String.self, forKey: .updatedAt)
        self.nodeCount = try c.decodeIfPresent(Int.self, forKey: .nodeCount) ?? 0
        self.supportedCount = try c.decodeIfPresent(Int.self, forKey: .supportedCount) ?? 0
        self.unsupportedCount = try c.decodeIfPresent(Int.self, forKey: .unsupportedCount) ?? 0
        self.unsupportedNodes = try c.decodeIfPresent([UnsupportedNode].self, forKey: .unsupportedNodes)
    }

    public var hostDisplay: String {
        guard let raw = url, !raw.isEmpty, let parsed = URL(string: raw), let host = parsed.host else {
            return "本地文本导入"
        }
        return host
    }

    public var usageFraction: Double {
        guard totalBytes > 0 else { return 0 }
        return min(1.0, max(0.0, Double(usedBytes) / Double(totalBytes)))
    }
}

public struct SubscriptionImportResult: Codable, Equatable, Sendable {
    public var subscription: SubscriptionConfig
    public var importedTunnels: [TunnelConfig]
    public var group: TunnelGroupConfig?
    public var unsupportedNodes: [UnsupportedNode]?
    public var config: FlowGateConfig

    enum CodingKeys: String, CodingKey {
        case subscription
        case importedTunnels = "imported_tunnels"
        case group
        case unsupportedNodes = "unsupported_nodes"
        case config
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.subscription = try c.decode(SubscriptionConfig.self, forKey: .subscription)
        self.importedTunnels = try c.decodeIfPresent([TunnelConfig].self, forKey: .importedTunnels) ?? []
        self.group = try c.decodeIfPresent(TunnelGroupConfig.self, forKey: .group)
        self.unsupportedNodes = try c.decodeIfPresent([UnsupportedNode].self, forKey: .unsupportedNodes)
        self.config = try c.decode(FlowGateConfig.self, forKey: .config)
    }
}

public struct LocalProxyCandidate: Codable, Equatable, Sendable, Identifiable {
    public var address: String
    public var port: Int
    public var protocolName: String
    public var mixed: Bool
    public var latencyMS: Int64
    public var label: String

    public var id: String { "\(address)-\(protocolName)" }

    enum CodingKeys: String, CodingKey {
        case address
        case port
        case protocolName = "protocol"
        case mixed
        case latencyMS = "latency_ms"
        case label
    }

    public init(address: String, port: Int, protocolName: String, mixed: Bool = false, latencyMS: Int64 = 0, label: String) {
        self.address = address
        self.port = port
        self.protocolName = protocolName
        self.mixed = mixed
        self.latencyMS = latencyMS
        self.label = label
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.address = try c.decode(String.self, forKey: .address)
        self.port = try c.decode(Int.self, forKey: .port)
        self.protocolName = try c.decode(String.self, forKey: .protocolName)
        self.mixed = try c.decodeIfPresent(Bool.self, forKey: .mixed) ?? false
        self.latencyMS = try c.decodeIfPresent(Int64.self, forKey: .latencyMS) ?? 0
        self.label = try c.decodeIfPresent(String.self, forKey: .label) ?? address
    }
}

public struct TunnelConfig: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var type: TunnelType
    public var address: String?
    public var username: String?
    public var password: String?
    public var cipher: String?
    public var uuid: String?
    public var alterID: Int?
    public var flow: String?
    public var tls: TLSConfig?
    public var transport: TransportConfig?
    public var udpEnabled: Bool
    public var quicFastReject: Bool
    public var chain: [String]?
    public var dialTimeoutMS: Int
    public var subscriptionID: String?

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case type
        case address
        case username
        case password
        case cipher
        case uuid
        case alterID = "alter_id"
        case flow
        case tls
        case transport
        case udpEnabled = "udp_enabled"
        case quicFastReject = "quic_fast_reject"
        case chain
        case dialTimeoutMS = "dial_timeout_ms"
        case subscriptionID = "subscription_id"
    }

    public init(
        id: String,
        name: String,
        type: TunnelType,
        address: String? = nil,
        username: String? = nil,
        password: String? = nil,
        cipher: String? = nil,
        uuid: String? = nil,
        alterID: Int? = nil,
        flow: String? = nil,
        tls: TLSConfig? = nil,
        transport: TransportConfig? = nil,
        udpEnabled: Bool = false,
        quicFastReject: Bool = true,
        chain: [String]? = nil,
        dialTimeoutMS: Int = 5000,
        subscriptionID: String? = nil
    ) {
        self.id = id
        self.name = name
        self.type = type
        self.address = address
        self.username = username
        self.password = password
        self.cipher = cipher
        self.uuid = uuid
        self.alterID = alterID
        self.flow = flow
        self.tls = tls
        self.transport = transport
        self.udpEnabled = udpEnabled
        self.quicFastReject = quicFastReject
        self.chain = chain
        self.dialTimeoutMS = dialTimeoutMS
        self.subscriptionID = subscriptionID
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.name = try c.decode(String.self, forKey: .name)
        self.type = try c.decode(TunnelType.self, forKey: .type)
        self.address = try c.decodeIfPresent(String.self, forKey: .address)
        self.username = try c.decodeIfPresent(String.self, forKey: .username)
        self.password = try c.decodeIfPresent(String.self, forKey: .password)
        self.cipher = try c.decodeIfPresent(String.self, forKey: .cipher)
        self.uuid = try c.decodeIfPresent(String.self, forKey: .uuid)
        self.alterID = try c.decodeIfPresent(Int.self, forKey: .alterID)
        self.flow = try c.decodeIfPresent(String.self, forKey: .flow)
        self.tls = try c.decodeIfPresent(TLSConfig.self, forKey: .tls)
        self.transport = try c.decodeIfPresent(TransportConfig.self, forKey: .transport)
        self.udpEnabled = try c.decodeIfPresent(Bool.self, forKey: .udpEnabled) ?? false
        self.quicFastReject = try c.decodeIfPresent(Bool.self, forKey: .quicFastReject) ?? true
        self.chain = try c.decodeIfPresent([String].self, forKey: .chain)
        self.dialTimeoutMS = try c.decodeIfPresent(Int.self, forKey: .dialTimeoutMS) ?? 5000
        self.subscriptionID = try c.decodeIfPresent(String.self, forKey: .subscriptionID)
    }
}

public struct TunnelGroupConfig: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var strategy: GroupStrategy
    public var members: [String]
    public var probeTarget: String?
    public var probeIntervalSec: Int
    public var failThreshold: Int
    public var cooldownSec: Int

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case strategy
        case members
        case probeTarget = "probe_target"
        case probeIntervalSec = "probe_interval_sec"
        case failThreshold = "fail_threshold"
        case cooldownSec = "cooldown_sec"
    }

    public init(
        id: String,
        name: String,
        strategy: GroupStrategy = .failover,
        members: [String],
        probeTarget: String? = "1.1.1.1:443",
        probeIntervalSec: Int = 30,
        failThreshold: Int = 2,
        cooldownSec: Int = 30
    ) {
        self.id = id
        self.name = name
        self.strategy = strategy
        self.members = members
        self.probeTarget = probeTarget
        self.probeIntervalSec = probeIntervalSec
        self.failThreshold = failThreshold
        self.cooldownSec = cooldownSec
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.name = try c.decode(String.self, forKey: .name)
        self.strategy = try c.decode(GroupStrategy.self, forKey: .strategy)
        self.members = try c.decodeIfPresent([String].self, forKey: .members) ?? []
        self.probeTarget = try c.decodeIfPresent(String.self, forKey: .probeTarget)
        self.probeIntervalSec = try c.decodeIfPresent(Int.self, forKey: .probeIntervalSec) ?? 30
        self.failThreshold = try c.decodeIfPresent(Int.self, forKey: .failThreshold) ?? 2
        self.cooldownSec = try c.decodeIfPresent(Int.self, forKey: .cooldownSec) ?? 30
    }
}

public struct PolicyConfig: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var enabled: Bool
    public var description: String?
    public var match: PolicyMatchConfig
    public var target: String

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case enabled
        case description
        case match
        case target
    }

    public init(
        id: String,
        name: String,
        enabled: Bool = true,
        description: String? = nil,
        match: PolicyMatchConfig = PolicyMatchConfig(),
        target: String = "DIRECT"
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.description = description
        self.match = match
        self.target = target
    }
}

public struct PolicyMatchConfig: Codable, Equatable, Sendable {
    public var processes: [String]?
    public var includeDescendants: Bool?
    public var domains: [String]?
    public var domainSuffixes: [String]?
    public var domainWildcards: [String]?
    public var cidrs: [String]?
    public var ports: [String]?
    public var protocols: [String]?

    enum CodingKeys: String, CodingKey {
        case processes
        case includeDescendants = "include_descendants"
        case domains
        case domainSuffixes = "domain_suffixes"
        case domainWildcards = "domain_wildcards"
        case cidrs
        case ports
        case protocols
    }

    public init(
        processes: [String]? = nil,
        includeDescendants: Bool? = true,
        domains: [String]? = nil,
        domainSuffixes: [String]? = nil,
        domainWildcards: [String]? = nil,
        cidrs: [String]? = nil,
        ports: [String]? = nil,
        protocols: [String]? = nil
    ) {
        self.processes = processes
        self.includeDescendants = includeDescendants
        self.domains = domains
        self.domainSuffixes = domainSuffixes
        self.domainWildcards = domainWildcards
        self.cidrs = cidrs
        self.ports = ports
        self.protocols = protocols
    }

    public var effectiveIncludeDescendants: Bool {
        includeDescendants ?? true
    }
}

// MARK: - Templates

public struct TemplateInfo: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var description: String
    public var category: String

    public init(id: String, name: String, description: String, category: String) {
        self.id = id
        self.name = name
        self.description = description
        self.category = category
    }
}

public struct TemplateOptions: Codable, Equatable, Sendable {
    public var mode: String?
    public var proxyAddress: String?
    public var proxyType: String?
    public var corpAddress: String?
    public var targetApps: [String]?
    public var blockedApps: [String]?
    public var primaryTunnelID: String?
    public var corpTunnelID: String?

    enum CodingKeys: String, CodingKey {
        case mode
        case proxyAddress = "proxy_address"
        case proxyType = "proxy_type"
        case corpAddress = "corp_address"
        case targetApps = "target_apps"
        case blockedApps = "blocked_apps"
        case primaryTunnelID = "primary_tunnel_id"
        case corpTunnelID = "corp_tunnel_id"
    }

    public init(
        mode: String? = nil,
        proxyAddress: String? = nil,
        proxyType: String? = nil,
        corpAddress: String? = nil,
        targetApps: [String]? = nil,
        blockedApps: [String]? = nil,
        primaryTunnelID: String? = nil,
        corpTunnelID: String? = nil
    ) {
        self.mode = mode
        self.proxyAddress = proxyAddress
        self.proxyType = proxyType
        self.corpAddress = corpAddress
        self.targetApps = targetApps
        self.blockedApps = blockedApps
        self.primaryTunnelID = primaryTunnelID
        self.corpTunnelID = corpTunnelID
    }
}

// MARK: - Process, Explain & Telemetry Snapshots

public struct AncestorInfo: Codable, Equatable, Sendable, Identifiable {
    public var pid: Int32
    public var name: String
    public var path: String
    public var bundleName: String?

    public var id: String { "\(pid)-\(name)" }

    enum CodingKeys: String, CodingKey {
        case pid
        case name
        case path
        case bundleName = "bundle_name"
    }

    public init(pid: Int32, name: String, path: String, bundleName: String? = nil) {
        self.pid = pid
        self.name = name
        self.path = path
        self.bundleName = bundleName
    }
}

public struct ProcessInfoSnapshot: Codable, Equatable, Sendable {
    public var pid: Int32
    public var ppid: Int32
    public var name: String
    public var path: String
    public var bundleName: String?
    public var startTimeSec: UInt64?
    public var startTimeUsec: UInt64?
    public var ancestors: [AncestorInfo]?

    enum CodingKeys: String, CodingKey {
        case pid
        case ppid
        case name
        case path
        case bundleName = "bundle_name"
        case startTimeSec = "start_time_sec"
        case startTimeUsec = "start_time_usec"
        case ancestors
    }

    public init(
        pid: Int32 = 0,
        ppid: Int32 = 0,
        name: String,
        path: String = "",
        bundleName: String? = nil,
        startTimeSec: UInt64? = nil,
        startTimeUsec: UInt64? = nil,
        ancestors: [AncestorInfo]? = nil
    ) {
        self.pid = pid
        self.ppid = ppid
        self.name = name
        self.path = path
        self.bundleName = bundleName
        self.startTimeSec = startTimeSec
        self.startTimeUsec = startTimeUsec
        self.ancestors = ancestors
    }

    public var displayTitle: String {
        if let bundle = bundleName, !bundle.isEmpty {
            return bundle.hasSuffix(".app") ? String(bundle.dropLast(4)) : bundle
        }
        return name.isEmpty ? "Unknown Process" : name
    }
}

public struct FlowMetadata: Codable, Equatable, Sendable {
    public var protocolName: String
    public var domain: String?
    public var domainSource: String?
    public var destIP: String?
    public var destPort: UInt16
    public var process: ProcessInfoSnapshot?

    enum CodingKeys: String, CodingKey {
        case protocolName = "protocol"
        case domain
        case domainSource = "domain_source"
        case destIP = "dest_ip"
        case destPort = "dest_port"
        case process
    }

    public init(
        protocolName: String = "tcp",
        domain: String? = nil,
        domainSource: String? = nil,
        destIP: String? = nil,
        destPort: UInt16 = 443,
        process: ProcessInfoSnapshot? = nil
    ) {
        self.protocolName = protocolName
        self.domain = domain
        self.domainSource = domainSource
        self.destIP = destIP
        self.destPort = destPort
        self.process = process
    }
}

public struct PolicyEvalStep: Codable, Equatable, Sendable, Identifiable {
    public var index: Int
    public var policyID: String
    public var policyName: String
    public var enabled: Bool
    public var target: String
    public var matched: Bool
    public var reason: String

    public var id: String { "\(index)-\(policyID)" }

    enum CodingKeys: String, CodingKey {
        case index
        case policyID = "policy_id"
        case policyName = "policy_name"
        case enabled
        case target
        case matched
        case reason
    }
}

public struct ExplainResult: Codable, Equatable, Sendable {
    public var finalTarget: String
    public var matchedPolicyID: String?
    public var matchedPolicyName: String?
    public var usedDefault: Bool
    public var domain: String?
    public var domainSource: String
    public var steps: [PolicyEvalStep]

    enum CodingKeys: String, CodingKey {
        case finalTarget = "final_target"
        case matchedPolicyID = "matched_policy_id"
        case matchedPolicyName = "matched_policy_name"
        case usedDefault = "used_default"
        case domain
        case domainSource = "domain_source"
        case steps
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.finalTarget = try c.decode(String.self, forKey: .finalTarget)
        self.matchedPolicyID = try c.decodeIfPresent(String.self, forKey: .matchedPolicyID)
        self.matchedPolicyName = try c.decodeIfPresent(String.self, forKey: .matchedPolicyName)
        self.usedDefault = try c.decodeIfPresent(Bool.self, forKey: .usedDefault) ?? false
        self.domain = try c.decodeIfPresent(String.self, forKey: .domain)
        self.domainSource = try c.decodeIfPresent(String.self, forKey: .domainSource) ?? "none"
        self.steps = try c.decodeIfPresent([PolicyEvalStep].self, forKey: .steps) ?? []
    }

    public var domainSourceBadge: String {
        switch domainSource {
        case "fake_ip": return "Fake-IP"
        case "sni_tls": return "TLS SNI"
        case "sni_quic": return "QUIC SNI"
        case "http_host": return "HTTP Host"
        case "request": return "请求域名"
        default: return "纯 IP"
        }
    }
}

public struct DiagnosticStage: Codable, Equatable, Sendable, Identifiable {
    public var key: String
    public var name: String
    public var status: String
    public var latencyMS: Int64
    public var detail: String
    public var error: String?

    public var id: String { key }

    public init(
        key: String,
        name: String = "",
        status: String,
        latencyMS: Int64 = 0,
        detail: String = "",
        error: String? = nil
    ) {
        self.key = key
        self.name = name
        self.status = status
        self.latencyMS = latencyMS
        self.detail = detail
        self.error = error
    }

    enum CodingKeys: String, CodingKey {
        case key
        case name
        case status
        case latencyMS = "latency_ms"
        case detail
        case error
    }
}

public struct DiagnosticReport: Codable, Equatable, Sendable, Identifiable {
    public var tunnelID: String
    public var tunnelName: String?
    public var tunnelType: String?
    public var probeTarget: String
    public var healthy: Bool
    public var totalLatencyMS: Int64
    public var summary: String
    public var stages: [DiagnosticStage]

    public var id: String { tunnelID }

    enum CodingKeys: String, CodingKey {
        case tunnelID = "tunnel_id"
        case tunnelName = "tunnel_name"
        case tunnelType = "tunnel_type"
        case probeTarget = "probe_target"
        case healthy
        case totalLatencyMS = "total_latency_ms"
        case summary
        case stages
    }

    public init(
        tunnelID: String,
        tunnelName: String? = nil,
        tunnelType: String? = nil,
        probeTarget: String = "",
        healthy: Bool = false,
        totalLatencyMS: Int64 = 0,
        summary: String = "",
        stages: [DiagnosticStage] = []
    ) {
        self.tunnelID = tunnelID
        self.tunnelName = tunnelName
        self.tunnelType = tunnelType
        self.probeTarget = probeTarget
        self.healthy = healthy
        self.totalLatencyMS = totalLatencyMS
        self.summary = summary
        self.stages = stages
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.tunnelID = try c.decode(String.self, forKey: .tunnelID)
        self.tunnelName = try c.decodeIfPresent(String.self, forKey: .tunnelName)
        self.tunnelType = try c.decodeIfPresent(String.self, forKey: .tunnelType)
        self.probeTarget = try c.decodeIfPresent(String.self, forKey: .probeTarget) ?? ""
        self.healthy = try c.decodeIfPresent(Bool.self, forKey: .healthy) ?? false
        self.totalLatencyMS = try c.decodeIfPresent(Int64.self, forKey: .totalLatencyMS) ?? 0
        self.summary = try c.decodeIfPresent(String.self, forKey: .summary) ?? ""
        self.stages = try c.decodeIfPresent([DiagnosticStage].self, forKey: .stages) ?? []
    }
}

public struct RateSample: Codable, Equatable, Sendable, Identifiable {
    public var timestamp: Date
    public var txBytesPerSec: UInt64
    public var rxBytesPerSec: UInt64
    public var activeConns: Int

    public var id: Date { timestamp }

    enum CodingKeys: String, CodingKey {
        case timestamp
        case txBytesPerSec = "tx_bytes_per_sec"
        case rxBytesPerSec = "rx_bytes_per_sec"
        case activeConns = "active_conns"
    }

    public init(timestamp: Date, txBytesPerSec: UInt64, rxBytesPerSec: UInt64, activeConns: Int) {
        self.timestamp = timestamp
        self.txBytesPerSec = txBytesPerSec
        self.rxBytesPerSec = rxBytesPerSec
        self.activeConns = activeConns
    }
}

public struct ProcessTrafficStats: Codable, Equatable, Sendable, Identifiable {
    public var pid: Int32
    public var processName: String
    public var bundleName: String?
    public var processPath: String?
    public var activeConns: Int
    public var totalConns: UInt64
    public var txBytes: UInt64
    public var rxBytes: UInt64
    public var txBytesPerSec: UInt64
    public var rxBytesPerSec: UInt64

    public var id: String { "\(processPath ?? processName)-\(pid)" }

    enum CodingKeys: String, CodingKey {
        case pid
        case processName = "process_name"
        case bundleName = "bundle_name"
        case processPath = "process_path"
        case activeConns = "active_conns"
        case totalConns = "total_conns"
        case txBytes = "tx_bytes"
        case rxBytes = "rx_bytes"
        case txBytesPerSec = "tx_bytes_per_sec"
        case rxBytesPerSec = "rx_bytes_per_sec"
    }
}

public struct TrafficSummary: Codable, Equatable, Sendable {
    public var totalTxBytes: UInt64
    public var totalRxBytes: UInt64
    public var txBytesPerSec: UInt64
    public var rxBytesPerSec: UInt64
    public var activeConns: Int
    public var history: [RateSample]
    public var byProcess: [ProcessTrafficStats]

    enum CodingKeys: String, CodingKey {
        case totalTxBytes = "total_tx_bytes"
        case totalRxBytes = "total_rx_bytes"
        case txBytesPerSec = "tx_bytes_per_sec"
        case rxBytesPerSec = "rx_bytes_per_sec"
        case activeConns = "active_conns"
        case history
        case byProcess = "by_process"
    }

    public init(
        totalTxBytes: UInt64 = 0,
        totalRxBytes: UInt64 = 0,
        txBytesPerSec: UInt64 = 0,
        rxBytesPerSec: UInt64 = 0,
        activeConns: Int = 0,
        history: [RateSample] = [],
        byProcess: [ProcessTrafficStats] = []
    ) {
        self.totalTxBytes = totalTxBytes
        self.totalRxBytes = totalRxBytes
        self.txBytesPerSec = txBytesPerSec
        self.rxBytesPerSec = rxBytesPerSec
        self.activeConns = activeConns
        self.history = history
        self.byProcess = byProcess
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.totalTxBytes = try c.decodeIfPresent(UInt64.self, forKey: .totalTxBytes) ?? 0
        self.totalRxBytes = try c.decodeIfPresent(UInt64.self, forKey: .totalRxBytes) ?? 0
        self.txBytesPerSec = try c.decodeIfPresent(UInt64.self, forKey: .txBytesPerSec) ?? 0
        self.rxBytesPerSec = try c.decodeIfPresent(UInt64.self, forKey: .rxBytesPerSec) ?? 0
        self.activeConns = try c.decodeIfPresent(Int.self, forKey: .activeConns) ?? 0
        self.history = try c.decodeIfPresent([RateSample].self, forKey: .history) ?? []
        self.byProcess = try c.decodeIfPresent([ProcessTrafficStats].self, forKey: .byProcess) ?? []
    }
}

public struct StatusSnapshot: Codable, Equatable, Sendable {
    public var running: Bool
    public var mode: EngineMode
    public var profileName: String
    public var gatewayAddr: String?
    public var utunInterface: String?
    public var primaryUplink: String?
    public var tunnelCount: Int
    public var tunnelGroupCount: Int
    public var policyCount: Int
    public var fakeIPActive: Int
    public var processLookupHealthy: Bool?
    public var processLookupWarning: String?
    public var traffic: TrafficSummary
    public var startedAt: Date?

    enum CodingKeys: String, CodingKey {
        case running
        case mode
        case profileName = "profile_name"
        case gatewayAddr = "gateway_addr"
        case utunInterface = "utun_interface"
        case primaryUplink = "primary_uplink"
        case tunnelCount = "tunnel_count"
        case tunnelGroupCount = "tunnel_group_count"
        case policyCount = "policy_count"
        case fakeIPActive = "fake_ip_active"
        case processLookupHealthy = "process_lookup_healthy"
        case processLookupWarning = "process_lookup_warning"
        case traffic
        case startedAt = "started_at"
    }

    public static let offline = StatusSnapshot(
        running: false,
        mode: .localGateway,
        profileName: "未连接引擎",
        gatewayAddr: nil,
        utunInterface: nil,
        primaryUplink: nil,
        tunnelCount: 0,
        tunnelGroupCount: 0,
        policyCount: 0,
        fakeIPActive: 0,
        processLookupHealthy: nil,
        processLookupWarning: nil,
        traffic: TrafficSummary(),
        startedAt: nil
    )
}

public struct ConnectionSnapshot: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var gear: String
    public var protocolName: String
    public var status: String
    public var startedAt: Date
    public var endedAt: Date?
    public var sourceAddr: String
    public var destHost: String
    public var destIP: String?
    public var destPort: UInt16
    public var target: String
    public var matchedPolicyID: String?
    public var matchedPolicyName: String?
    public var txBytes: UInt64
    public var rxBytes: UInt64
    public var process: ProcessInfoSnapshot?
    public var explain: ExplainResult
    public var error: String?

    enum CodingKeys: String, CodingKey {
        case id
        case gear
        case protocolName = "protocol"
        case status
        case startedAt = "started_at"
        case endedAt = "ended_at"
        case sourceAddr = "source_addr"
        case destHost = "dest_host"
        case destIP = "dest_ip"
        case destPort = "dest_port"
        case target
        case matchedPolicyID = "matched_policy_id"
        case matchedPolicyName = "matched_policy_name"
        case txBytes = "tx_bytes"
        case rxBytes = "rx_bytes"
        case process
        case explain
        case error
    }

    public var isActive: Bool { status == "active" }

    public var displayDestination: String {
        if !destHost.isEmpty {
            return "\(destHost):\(destPort)"
        }
        if let ip = destIP, !ip.isEmpty {
            return "\(ip):\(destPort)"
        }
        return ":\(destPort)"
    }

    public var durationText: String {
        let end = endedAt ?? Date()
        let delta = max(0, end.timeIntervalSince(startedAt))
        if delta < 1.0 {
            return "\(Int(delta * 1000))ms"
        }
        if delta < 60.0 {
            return String(format: "%.1fs", delta)
        }
        let mins = Int(delta) / 60
        let secs = Int(delta) % 60
        return "\(mins)m\(secs)s"
    }
}

public struct TrafficStreamFrame: Codable, Sendable {
    public var status: StatusSnapshot
    public var connections: [ConnectionSnapshot]

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.status = try c.decode(StatusSnapshot.self, forKey: .status)
        self.connections = try c.decodeIfPresent([ConnectionSnapshot].self, forKey: .connections) ?? []
    }

    enum CodingKeys: String, CodingKey {
        case status
        case connections
    }
}

// MARK: - Formatting Helpers

public enum FlowGateFormat {
    public static func bytes(_ count: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = Double(count)
        var idx = 0
        while value >= 1024 && idx < units.count - 1 {
            value /= 1024
            idx += 1
        }
        if idx == 0 {
            return "\(count) B"
        }
        return String(format: value >= 100 ? "%.0f %@" : "%.1f %@", value, units[idx])
    }

    public static func rate(_ bytesPerSec: UInt64) -> String {
        "\(bytes(bytesPerSec))/s"
    }

    public static func expireDate(_ unixTimestamp: Int64) -> String {
        guard unixTimestamp > 0 else { return "长期有效" }
        let date = Date(timeIntervalSince1970: TimeInterval(unixTimestamp))
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "zh_CN")
        fmt.dateFormat = "yyyy-MM-dd"
        let days = Int(ceil(date.timeIntervalSinceNow / 86400.0))
        if days < 0 {
            return "\(fmt.string(from: date))（已过期）"
        }
        return "\(fmt.string(from: date))（剩 \(days) 天）"
    }

    public static func relativeUpdatedAt(_ isoString: String?) -> String {
        guard let isoString, !isoString.isEmpty, let date = FlowGateJSON.parseRFC3339Date(isoString) else {
            return "未刷新"
        }
        let delta = max(0, Int(Date().timeIntervalSince(date)))
        if delta < 60 { return "刚刚更新" }
        if delta < 3600 { return "\(delta / 60) 分钟前更新" }
        if delta < 86400 { return "\(delta / 3600) 小时前更新" }
        return "\(delta / 86400) 天前更新"
    }
}

// MARK: - Config Persistence Store

public enum ConfigStoreError: Error, LocalizedError, Sendable {
    case unsupportedSchemaVersion(String)
    case emptyDefaultTarget

    public var errorDescription: String? {
        switch self {
        case .unsupportedSchemaVersion(let v):
            return "不支持的配置 Schema 版本：\(v)（仅支持 FlowGate 1.0 JSON 格式）"
        case .emptyDefaultTarget:
            return "默认出口目标（default_target）不能为空"
        }
    }
}

public final class FlowGateConfigStore: Sendable {
    public let configURL: URL

    public init(configURL: URL? = nil) {
        if let configURL {
            self.configURL = configURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
            self.configURL = appSupport
                .appendingPathComponent("FlowGate", isDirectory: true)
                .appendingPathComponent("config.json")
        }
    }

    public func loadOrDefault() -> FlowGateConfig {
        guard let data = try? Data(contentsOf: configURL),
              let cfg = try? decodeAndValidate(data: data) else {
            return FlowGateConfig.defaultConfig(socketPath: Self.defaultUserSocketPath)
        }
        return cfg
    }

    public func save(_ config: FlowGateConfig) throws {
        try validate(config)
        let dir = configURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let data = try FlowGateJSON.makeEncoder(prettyPrinted: true).encode(config)
        try data.write(to: configURL, options: [.atomic])
        // config.json contains node credentials (passwords/UUIDs): owner-only 0600.
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)
    }

    public func decodeAndValidate(data: Data) throws -> FlowGateConfig {
        let cfg = try FlowGateJSON.makeDecoder().decode(FlowGateConfig.self, from: data)
        try validate(cfg)
        return cfg
    }

    public func exportJSON(_ config: FlowGateConfig) throws -> Data {
        try validate(config)
        return try FlowGateJSON.makeEncoder(prettyPrinted: true).encode(config)
    }

    public func validate(_ config: FlowGateConfig) throws {
        guard config.schemaVersion == "1.0" else {
            throw ConfigStoreError.unsupportedSchemaVersion(config.schemaVersion)
        }
        guard !config.defaultTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ConfigStoreError.emptyDefaultTarget
        }
    }

    public static var defaultUserSocketPath: String {
        let uid = getuid()
        let userTmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("flowgate-\(uid).sock")
            .standardizedFileURL.path
        // AF_UNIX sun_path on macOS is limited to 104 bytes including NUL terminator.
        if userTmp.utf8.count < 100 {
            return userTmp
        }
        return "/tmp/flowgate-\(uid).sock"
    }
}
