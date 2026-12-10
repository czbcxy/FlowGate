import AppKit
import Combine
import FlowGateCore
import Foundation
import SwiftUI
import UniformTypeIdentifiers

public enum SidebarSection: String, CaseIterable, Identifiable, Sendable {
    case overview
    case subscriptions
    case policies
    case tunnels
    case diagnostics
    case settings

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .overview: return "概览"
        case .subscriptions: return "订阅"
        case .policies: return "流向策略"
        case .tunnels: return "出口通道"
        case .diagnostics: return "连通性诊断"
        case .settings: return "设置"
        }
    }

    public var iconName: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.33percent"
        case .subscriptions: return "tray.and.arrow.down"
        case .policies: return "arrow.triangle.branch"
        case .tunnels: return "point.3.connected.trianglepath.dotted"
        case .diagnostics: return "stethoscope"
        case .settings: return "gearshape"
        }
    }
}

public struct BannerMessage: Identifiable, Equatable {
    public enum Level {
        case info
        case success
        case warning
        case error
    }

    public let id = UUID()
    public let level: Level
    public let text: String
}

@MainActor
public final class FlowGateViewModel: ObservableObject {
    // Navigation & layout
    @Published public var selectedSection: SidebarSection = .overview
    @Published public var timelineExpanded: Bool = true
    @Published public var selectedConnectionID: String?
    @Published public var includeClosedConnections: Bool = true
    @Published public var connectionSearchText: String = ""

    // Core runtime state
    @Published public var status: StatusSnapshot = .offline
    @Published public var config: FlowGateConfig
    @Published public var templates: [TemplateInfo] = []
    @Published public var connections: [ConnectionSnapshot] = []
    @Published public var isConnectingEngine: Bool = false
    @Published public var isEngineConnected: Bool = false

    // Diagnostics & sandbox
    @Published public var diagnosticReports: [String: DiagnosticReport] = [:]
    @Published public var diagnosingTunnelIDs: Set<String> = []
    @Published public var explainResult: ExplainResult?
    @Published public var isExplaining: Bool = false

    // Subscriptions & local proxy probing
    @Published public var isImportingSubscription: Bool = false
    @Published public var refreshingSubscriptionIDs: Set<String> = []
    @Published public var isProbingLocalProxies: Bool = false
    @Published public var detectedLocalProxies: [LocalProxyCandidate] = []
    @Published public var hasProbedLocalProxies: Bool = false
    @Published public var isBatchDiagnosing: Bool = false

    // System integrations
    @Published public var installedApps: [InstalledAppInfo] = []
    @Published public var systemProxyEnabled: Bool = false
    @Published public var helperStatus: HelperInstallStatus = .notInstalled
    @Published public var banner: BannerMessage?

    // Quick policy creation from Live Flow Timeline
    @Published public var policyEditorDraft: PolicyConfig?
    @Published public var isPolicyEditorPresented: Bool = false
    @Published public var isEditingExistingPolicy: Bool = false

    private let configStore: FlowGateConfigStore
    private let daemonManager: FlowGateDaemonManager
    private let proxyManager: SystemProxyManager
    private let helperManager: PrivilegedHelperManager
    private let snapshotManager: NetworkSnapshotManager
    private let restoreManager: EmergencyRestoreManager
    private let rpcClient: FlowGateRPCClient
    private let userSocketPath: String

    private var streamTask: Task<Void, Never>?
    private var hasBootstrapped = false

    public init(
        configStore: FlowGateConfigStore = FlowGateConfigStore(),
        daemonManager: FlowGateDaemonManager = FlowGateDaemonManager(),
        proxyManager: SystemProxyManager = SystemProxyManager(),
        helperManager: PrivilegedHelperManager = PrivilegedHelperManager(),
        snapshotManager: NetworkSnapshotManager = NetworkSnapshotManager(),
        restoreManager: EmergencyRestoreManager = EmergencyRestoreManager()
    ) {
        self.configStore = configStore
        self.daemonManager = daemonManager
        self.proxyManager = proxyManager
        self.helperManager = helperManager
        self.snapshotManager = snapshotManager
        self.restoreManager = restoreManager
        self.userSocketPath = FlowGateConfigStore.defaultUserSocketPath

        var initialConfig = configStore.loadOrDefault()
        if initialConfig.engine.rpc.socketPath.isEmpty {
            initialConfig.engine.rpc.socketPath = userSocketPath
        }
        self.config = initialConfig
        self.rpcClient = FlowGateRPCClient(socketPath: userSocketPath)
        self.systemProxyEnabled = proxyManager.isSystemProxyManaged
    }

    // MARK: - Lifecycle

    public func bootstrapIfNeeded() async {
        guard !hasBootstrapped else { return }
        hasBootstrapped = true

        // Recover any leftover system proxy snapshot from an abnormal previous exit.
        if proxyManager.hasPendingCrashRecoveryBackup {
            try? proxyManager.restoreOriginalProxies()
            systemProxyEnabled = false
        }

        // Refresh the pre-takeover network baseline snapshot while nothing is managed
        // yet, and sync the double-clickable restore script to ~/Applications.
        refreshBaselineSnapshotIfUnmanaged()
        _ = try? restoreManager.installUserFacingCopy()

        await refreshInstalledApps()
        await refreshHelperStatus()
        await connectOrStartEngine()
    }

    public func connectOrStartEngine() async {
        isConnectingEngine = true
        defer { isConnectingEngine = false }

        do {
            try configStore.save(config)

            if config.engine.mode == .utunTun {
                let hStatus = await helperManager.checkStatus()
                helperStatus = hStatus
                if hStatus == .installedRunning {
                    rpcClient.socketPath = helperManager.helperSocketPath
                } else {
                    // Gracefully fall back to Gear 1 local_gateway until privileged helper is installed.
                    config.engine.mode = .localGateway
                    config.engine.rpc.socketPath = userSocketPath
                    try configStore.save(config)
                    rpcClient.socketPath = userSocketPath
                    _ = try await daemonManager.startLocalDaemon(
                        configPath: configStore.configURL,
                        socketPath: userSocketPath,
                        listenAddr: config.engine.localGateway.listenAddr
                    )
                    showBanner(.warning, "TUN 提权 Helper 未运行，已自动回退至「本地混合网关 (免密码)」模式。")
                }
            } else {
                config.engine.rpc.socketPath = userSocketPath
                try configStore.save(config)
                rpcClient.socketPath = userSocketPath
                _ = try await daemonManager.startLocalDaemon(
                    configPath: configStore.configURL,
                    socketPath: userSocketPath,
                    listenAddr: config.engine.localGateway.listenAddr
                )
            }

            let liveStatus = try await rpcClient.status()
            let liveConfig = try await rpcClient.getConfig()
            let tpls = try await rpcClient.listTemplates()

            status = liveStatus
            config = liveConfig
            templates = tpls
            isEngineConnected = true
            startTrafficStream()
        } catch {
            isEngineConnected = false
            status = .offline
            showBanner(.error, "连接核心引擎失败：\(error.localizedDescription)")
        }
    }

    public func stopEngine() async {
        stopTrafficStream()
        if systemProxyEnabled {
            disableSystemProxySilently()
        }
        if rpcClient.socketPath == userSocketPath {
            await daemonManager.stopLocalDaemon(socketPath: userSocketPath)
        }
        isEngineConnected = false
        status = .offline
        connections = []
        showBanner(.info, "已停止本地引擎并恢复系统代理。")
    }

    public func shutdownForApplicationExit() {
        stopTrafficStream()
        if proxyManager.isSystemProxyManaged {
            try? proxyManager.restoreOriginalProxies()
        }
        daemonManager.terminateImmediately()
    }

    // MARK: - 1Hz Traffic Streaming

    private func startTrafficStream() {
        stopTrafficStream()
        let client = rpcClient
        streamTask = Task { [weak self] in
            while !Task.isCancelled {
                let includeClosed = self?.includeClosedConnections ?? true
                do {
                    let stream = client.streamTraffic(intervalMS: 1000, includeClosed: includeClosed)
                    for try await frame in stream {
                        if Task.isCancelled { break }
                        await MainActor.run {
                            self?.status = frame.status
                            self?.connections = frame.connections
                            self?.isEngineConnected = true
                        }
                    }
                } catch {
                    if Task.isCancelled { break }
                    // Fallback single poll before retry
                    if let st = try? await client.status(),
                       let conns = try? await client.listConnections(includeClosed: includeClosed) {
                        await MainActor.run {
                            self?.status = st
                            self?.connections = conns
                            self?.isEngineConnected = true
                        }
                    } else {
                        await MainActor.run {
                            self?.isEngineConnected = false
                            self?.status = .offline
                        }
                    }
                    try? await Task.sleep(nanoseconds: 1_200_000_000)
                }
            }
        }
    }

    private func stopTrafficStream() {
        streamTask?.cancel()
        streamTask = nil
    }

    // MARK: - Gear Switching & System Proxy

    public func switchGear(to mode: EngineMode) async {
        guard mode != status.mode || !isEngineConnected else { return }

        if mode == .utunTun {
            let hStatus = await helperManager.checkStatus()
            helperStatus = hStatus
            guard hStatus == .installedRunning else {
                showBanner(.warning, "启用 TUN 全局接管前请先在「设置 → TUN 提权 Helper」中完成一次性授权安装。")
                selectedSection = .settings
                return
            }
            if systemProxyEnabled {
                disableSystemProxySilently()
            }
            // Snapshot the pre-takeover baseline before utun routes hijack traffic.
            refreshBaselineSnapshotIfUnmanaged()
            stopTrafficStream()
            rpcClient.socketPath = helperManager.helperSocketPath
            var updated = config
            updated.engine.mode = .utunTun
            updated.engine.rpc.socketPath = helperManager.helperSocketPath
            do {
                status = try await rpcClient.reloadConfig(updated)
                config = updated
                try? configStore.save(updated)
                isEngineConnected = true
                startTrafficStream()
                showBanner(.success, "已切换至「TUN 全局接管 (TCP+UDP)」挡位。")
            } catch {
                showBanner(.error, "切换 TUN 挡位失败：\(error.localizedDescription)")
            }
        } else {
            stopTrafficStream()
            var updated = config
            updated.engine.mode = .localGateway
            updated.engine.rpc.socketPath = userSocketPath
            do {
                try configStore.save(updated)
                rpcClient.socketPath = userSocketPath
                _ = try await daemonManager.startLocalDaemon(
                    configPath: configStore.configURL,
                    socketPath: userSocketPath,
                    listenAddr: updated.engine.localGateway.listenAddr
                )
                status = try await rpcClient.reloadConfig(updated)
                config = updated
                isEngineConnected = true
                startTrafficStream()
                showBanner(.success, "已切换至「本地混合网关 (免密码)」挡位。")
            } catch {
                showBanner(.error, "切换本地混合网关失败：\(error.localizedDescription)")
            }
        }
    }

    public func setSystemProxy(enabled: Bool) {
        if enabled {
            let listenAddr = status.gatewayAddr ?? config.engine.localGateway.listenAddr
            guard let (host, port) = SystemProxyManager.parseHostPort(listenAddr) else {
                showBanner(.error, "本地网关监听地址格式无效：\(listenAddr)")
                systemProxyEnabled = false
                return
            }
            // Snapshot the pre-takeover baseline before touching system proxies.
            refreshBaselineSnapshotIfUnmanaged()
            do {
                try proxyManager.enableLocalGatewayProxy(host: host, port: port)
                systemProxyEnabled = true
                showBanner(.success, "已将系统 HTTP/HTTPS/SOCKS 代理指向 \(host):\(port)（退出时自动恢复）。")
            } catch {
                systemProxyEnabled = false
                showBanner(.error, error.localizedDescription)
            }
        } else {
            do {
                try proxyManager.restoreOriginalProxies()
                systemProxyEnabled = false
                showBanner(.info, "已恢复原有 macOS 系统代理设置。")
            } catch {
                showBanner(.error, "恢复系统代理时出错：\(error.localizedDescription)")
            }
        }
    }

    private func disableSystemProxySilently() {
        try? proxyManager.restoreOriginalProxies()
        systemProxyEnabled = false
    }

    /// Refreshes the pre-takeover baseline snapshot only while FlowGate holds no
    /// takeover (no managed system proxy, no live utun stack) so the snapshot always
    /// reflects the machine's own network state rather than FlowGate's injected one.
    private func refreshBaselineSnapshotIfUnmanaged() {
        try? snapshotManager.refreshBaselineIfUnmanaged(
            isSystemProxyManaged: proxyManager.isSystemProxyManaged || proxyManager.hasPendingCrashRecoveryBackup,
            isTunActive: isTunLikelyActive()
        )
    }

    /// Beyond the cached `status`: probes live signals so a stale VM status can
    /// never mask an active utun takeover. Helper socket presence alone is not
    /// enough (the daemon may run in local-gateway mode), and utun interfaces
    /// alone are not enough (iCloud Private Relay and other VPNs keep their
    /// own utuns alive) — both live signals together point at our TUN stack.
    private func isTunLikelyActive() -> Bool {
        if status.running && status.mode == .utunTun {
            return true
        }
        return FileManager.default.fileExists(atPath: PrivilegedHelperManager.defaultHelperSocketPath)
            && anyLiveUtunInterface()
    }

    private func anyLiveUtunInterface() -> Bool {
        var addrs: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&addrs) == 0, let first = addrs else { return false }
        defer { freeifaddrs(addrs) }
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let iface = cur {
            if String(cString: iface.pointee.ifa_name).hasPrefix("utun") {
                return true
            }
            cur = iface.pointee.ifa_next
        }
        return false
    }

    // MARK: - Emergency Network Restore (断网自救)

    /// Runs the bundled network-emergency-restore.command with administrator privileges.
    /// The script kills FlowGate/flowgated processes itself, so the app may terminate
    /// while it runs — that is the intended emergency behavior.
    public func runEmergencyRestore() async {
        do {
            _ = try restoreManager.runEmergencyRestore()
            systemProxyEnabled = false
            isEngineConnected = false
            status = .offline
            showBanner(.success, "已执行紧急网络恢复：代理接管已解除、残留路由与进程已清理、DNS 缓存已刷新。")
        } catch {
            showBanner(.error, error.localizedDescription)
        }
    }

    /// The user-facing double-clickable restore script location (~/Applications).
    public func emergencyRestoreScriptURL() -> URL {
        restoreManager.userFacingScriptURL()
    }

    /// Re-syncs the double-clickable restore script to ~/Applications on demand.
    public func installEmergencyRestoreScript() {
        do {
            let dst = try restoreManager.installUserFacingCopy()
            showBanner(.success, "已将恢复脚本放到 \(dst.path)")
        } catch {
            showBanner(.error, error.localizedDescription)
        }
    }

    // MARK: - Config Persistence & Hot Reload

    public func commitConfig(_ newConfig: FlowGateConfig, successMessage: String? = nil) async {
        do {
            try configStore.validate(newConfig)
            try configStore.save(newConfig)
            if isEngineConnected {
                let st = try await rpcClient.reloadConfig(newConfig)
                status = st
            }
            config = newConfig
            if let msg = successMessage {
                showBanner(.success, msg)
            }
        } catch {
            showBanner(.error, "下发配置失败：\(error.localizedDescription)")
        }
    }

    public func applyTemplate(id: String, options: TemplateOptions) async {
        guard isEngineConnected else {
            showBanner(.warning, "核心引擎未连接，请先启动引擎。")
            return
        }
        do {
            let applied = try await rpcClient.applyTemplate(id: id, options: options)
            config = applied
            try? configStore.save(applied)
            status = try await rpcClient.status()
            showBanner(.success, "已应用模板「\(applied.profileName ?? id)」并热生效。")
        } catch {
            showBanner(.error, "应用模板失败：\(error.localizedDescription)")
        }
    }

    // MARK: - Policy Operations

    public func movePolicies(from source: IndexSet, to destination: Int) async {
        var updated = config
        updated.policies.move(fromOffsets: source, toOffset: destination)
        await commitConfig(updated, successMessage: "已更新策略优先级顺序。")
    }

    public func movePolicy(at index: Int, offset: Int) async {
        let dest = index + offset
        guard config.policies.indices.contains(index),
              config.policies.indices.contains(dest) else { return }
        var updated = config
        updated.policies.swapAt(index, dest)
        await commitConfig(updated)
    }

    public func togglePolicy(id: String, enabled: Bool) async {
        var updated = config
        guard let idx = updated.policies.firstIndex(where: { $0.id == id }) else { return }
        updated.policies[idx].enabled = enabled
        await commitConfig(updated)
    }

    public func upsertPolicy(_ policy: PolicyConfig) async {
        var updated = config
        if let idx = updated.policies.firstIndex(where: { $0.id == policy.id }) {
            updated.policies[idx] = policy
        } else {
            updated.policies.insert(policy, at: 0)
        }
        await commitConfig(updated, successMessage: "已保存策略「\(policy.name)」。")
    }

    public func deletePolicy(id: String) async {
        var updated = config
        updated.policies.removeAll { $0.id == id }
        await commitConfig(updated, successMessage: "已删除策略。")
    }

    public func openNewPolicySheet(prefilled: PolicyConfig? = nil) {
        if let prefilled {
            policyEditorDraft = prefilled
            isEditingExistingPolicy = config.policies.contains(where: { $0.id == prefilled.id })
        } else {
            policyEditorDraft = PolicyConfig(
                id: "policy-\(UUID().uuidString.prefix(8).lowercased())",
                name: "",
                enabled: true,
                description: nil,
                match: PolicyMatchConfig(includeDescendants: true),
                target: config.tunnels.first?.id ?? "DIRECT"
            )
            isEditingExistingPolicy = false
        }
        isPolicyEditorPresented = true
    }

    public func openNewPolicyFromConnection(_ conn: ConnectionSnapshot) {
        var processes: [String]? = nil
        var nameParts: [String] = []
        if let proc = conn.process {
            let token = (proc.bundleName?.isEmpty == false ? proc.bundleName! : proc.name)
            if !token.isEmpty {
                processes = [token]
                nameParts.append(proc.displayTitle)
            }
        }
        var suffixes: [String]? = nil
        if !conn.destHost.isEmpty {
            suffixes = [conn.destHost]
            nameParts.append(conn.destHost)
        }
        let title = nameParts.isEmpty ? "新建流向策略" : "\(nameParts.joined(separator: " → ")) 策略"
        let draft = PolicyConfig(
            id: "policy-\(UUID().uuidString.prefix(8).lowercased())",
            name: title,
            enabled: true,
            description: "由实时流向时间线一键生成",
            match: PolicyMatchConfig(
                processes: processes,
                includeDescendants: true,
                domainSuffixes: suffixes
            ),
            target: config.tunnels.first?.id ?? "DIRECT"
        )
        selectedSection = .policies
        openNewPolicySheet(prefilled: draft)
    }

    // MARK: - Tunnel & Group Operations

    public func upsertTunnel(_ tunnel: TunnelConfig) async {
        var updated = config
        if let idx = updated.tunnels.firstIndex(where: { $0.id == tunnel.id }) {
            updated.tunnels[idx] = tunnel
        } else {
            updated.tunnels.append(tunnel)
        }
        await commitConfig(updated, successMessage: "已保存出口通道「\(tunnel.name)」。")
    }

    public func deleteTunnel(id: String) async {
        var updated = config
        updated.tunnels.removeAll { $0.id == id }
        // Clean references in policies/defaultTarget so validation stays clean
        for i in updated.policies.indices where updated.policies[i].target == id {
            updated.policies[i].target = "DIRECT"
        }
        if updated.defaultTarget == id {
            updated.defaultTarget = "DIRECT"
        }
        await commitConfig(updated, successMessage: "已删除出口通道。")
    }

    public func upsertTunnelGroup(_ group: TunnelGroupConfig) async {
        var updated = config
        var groups = updated.tunnelGroups ?? []
        if let idx = groups.firstIndex(where: { $0.id == group.id }) {
            groups[idx] = group
        } else {
            groups.append(group)
        }
        updated.tunnelGroups = groups
        await commitConfig(updated, successMessage: "已保存通道组「\(group.name)」。")
    }

    public func deleteTunnelGroup(id: String) async {
        var updated = config
        updated.tunnelGroups = (updated.tunnelGroups ?? []).filter { $0.id != id }
        for i in updated.policies.indices where updated.policies[i].target == id {
            updated.policies[i].target = "DIRECT"
        }
        if updated.defaultTarget == id {
            updated.defaultTarget = "DIRECT"
        }
        await commitConfig(updated, successMessage: "已删除通道组。")
    }

    // MARK: - Subscription Import, Refresh, Local Probe & Batch Testing

    public func importSubscription(
        input: String,
        name: String = "",
        strategy: GroupStrategy = .lowestRTT,
        setAsDefault: Bool = true
    ) async -> Bool {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            showBanner(.warning, "请先粘贴订阅链接（https://...）或节点分享链接。")
            return false
        }
        guard isEngineConnected else {
            showBanner(.warning, "核心引擎未连接，请先启动引擎。")
            return false
        }

        isImportingSubscription = true
        defer { isImportingSubscription = false }

        let lines = trimmed.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let isSingleHTTPURL = lines.count == 1 && (trimmed.lowercased().hasPrefix("http://") || trimmed.lowercased().hasPrefix("https://"))
        // A single http(s)://user:pass@host:port line is an HTTP proxy node link,
        // not a fetchable subscription URL — feed it to the raw-text parser.
        let isHTTPProxyNodeLink: Bool = {
            guard isSingleHTTPURL, let comps = URLComponents(string: trimmed) else { return false }
            return comps.user != nil || comps.password != nil
        }()
        let customName = name.trimmingCharacters(in: .whitespacesAndNewlines)

        do {
            let res = try await rpcClient.importSubscription(
                url: isSingleHTTPURL && !isHTTPProxyNodeLink ? trimmed : nil,
                rawText: isSingleHTTPURL && !isHTTPProxyNodeLink ? nil : trimmed,
                name: customName.isEmpty ? nil : customName,
                strategy: strategy,
                setAsDefault: setAsDefault
            )
            config = res.config
            try? configStore.save(res.config)
            status = try await rpcClient.status()

            var msg = "已导入订阅「\(res.subscription.name)」：共 \(res.subscription.supportedCount) 个可用节点"
            if res.subscription.unsupportedCount > 0 {
                msg += "（另有 \(res.subscription.unsupportedCount) 个未内置协议节点已标注）"
            }
            if let grp = res.group {
                msg += "，已生成通道组「\(grp.name)」。"
            }
            showBanner(.success, msg)
            return true
        } catch {
            showBanner(.error, "导入订阅失败：\(error.localizedDescription)")
            return false
        }
    }

    public func refreshSubscription(id: String) async {
        guard isEngineConnected else {
            showBanner(.warning, "核心引擎未连接，无法刷新订阅。")
            return
        }
        refreshingSubscriptionIDs.insert(id)
        defer { refreshingSubscriptionIDs.remove(id) }

        do {
            let res = try await rpcClient.refreshSubscription(id: id)
            config = res.config
            try? configStore.save(res.config)
            status = try await rpcClient.status()
            showBanner(.success, "订阅「\(res.subscription.name)」已刷新：\(res.subscription.supportedCount) 个可用节点。")
        } catch {
            showBanner(.error, "刷新订阅失败：\(error.localizedDescription)")
        }
    }

    public func deleteSubscription(id: String) async {
        guard isEngineConnected else {
            showBanner(.warning, "核心引擎未连接，无法删除订阅。")
            return
        }
        do {
            let nextCfg = try await rpcClient.deleteSubscription(id: id)
            config = nextCfg
            try? configStore.save(nextCfg)
            status = try await rpcClient.status()
            showBanner(.info, "已删除订阅及其关联节点和通道组。")
        } catch {
            showBanner(.error, "删除订阅失败：\(error.localizedDescription)")
        }
    }

    public func probeLocalProxies() async {
        guard isEngineConnected else {
            showBanner(.warning, "核心引擎未连接，无法探测本地代理端口。")
            return
        }
        isProbingLocalProxies = true
        defer { isProbingLocalProxies = false }

        do {
            let found = try await rpcClient.probeLocalProxies()
            detectedLocalProxies = found
            hasProbedLocalProxies = true
            if found.isEmpty {
                showBanner(.info, "未在常见本地端口（7890/7897/1080/10808 等）探测到运行中的其他本地代理。")
            } else {
                showBanner(.success, "探测到 \(found.count) 个可用本地代理端口，可一键接入 FlowGate。")
            }
        } catch {
            showBanner(.error, "探测本地代理端口失败：\(error.localizedDescription)")
        }
    }

    public func importLocalProxyCandidate(_ cand: LocalProxyCandidate, setAsDefault: Bool = false) async {
        let tunnelType: TunnelType = cand.protocolName.lowercased() == "socks5" ? .socks5 : .http
        let id = "local-\(cand.protocolName.lowercased())-\(cand.port)"
        let tunnel = TunnelConfig(
            id: id,
            name: cand.label,
            type: tunnelType,
            address: cand.address,
            udpEnabled: tunnelType == .socks5,
            quicFastReject: tunnelType != .socks5,
            dialTimeoutMS: 5000
        )
        var updated = config
        if let idx = updated.tunnels.firstIndex(where: { $0.id == id }) {
            updated.tunnels[idx] = tunnel
        } else {
            updated.tunnels.append(tunnel)
        }
        if setAsDefault {
            updated.defaultTarget = id
        }
        await commitConfig(updated, successMessage: "已一键接入本地代理「\(cand.address)」(\(tunnelType.displayName))。")
    }

    public func setDefaultTarget(_ targetID: String, label: String) async {
        var updated = config
        updated.defaultTarget = targetID
        await commitConfig(updated, successMessage: "已将默认出口切换为「\(label)」。")
    }

    public func openNewPolicyForTarget(_ targetID: String, label: String) {
        let draft = PolicyConfig(
            id: "policy-\(UUID().uuidString.prefix(8).lowercased())",
            name: "分流至 \(label)",
            enabled: true,
            description: "由订阅节点快捷创建",
            match: PolicyMatchConfig(includeDescendants: true),
            target: targetID
        )
        selectedSection = .policies
        openNewPolicySheet(prefilled: draft)
    }

    public func tunnels(forSubscriptionID subID: String) -> [TunnelConfig] {
        config.tunnels.filter { $0.subscriptionID == subID }
    }

    public func diagnoseTunnelsBatch(ids: [String], probeTarget: String = "1.1.1.1:443") async {
        guard !ids.isEmpty else { return }
        guard isEngineConnected else {
            showBanner(.warning, "核心引擎未运行，无法执行批量测速。")
            return
        }
        isBatchDiagnosing = true
        for id in ids {
            diagnosingTunnelIDs.insert(id)
        }
        defer {
            isBatchDiagnosing = false
            for id in ids {
                diagnosingTunnelIDs.remove(id)
            }
        }
        do {
            let reports = try await rpcClient.diagnoseAll(tunnelIDs: ids, probeTarget: probeTarget, timeoutMS: 6000)
            for rep in reports {
                diagnosticReports[rep.tunnelID] = rep
            }
            let healthyCount = reports.filter(\.healthy).count
            showBanner(.info, "批量测速完成：\(healthyCount)/\(reports.count) 个节点连通正常。")
        } catch {
            showBanner(.error, "批量测速失败：\(error.localizedDescription)")
        }
    }

    // MARK: - Diagnostics & Explain

    public func diagnoseTunnel(id: String, probeTarget: String = "1.1.1.1:443") async {
        guard isEngineConnected else {
            showBanner(.warning, "核心引擎未运行，无法执行通道体检。")
            return
        }
        diagnosingTunnelIDs.insert(id)
        defer { diagnosingTunnelIDs.remove(id) }

        do {
            let report = try await rpcClient.diagnoseTunnel(tunnelID: id, probeTarget: probeTarget, timeoutMS: 8000)
            diagnosticReports[id] = report
        } catch {
            showBanner(.error, "通道体检失败：\(error.localizedDescription)")
        }
    }

    public func diagnoseAllTunnels(probeTarget: String = "1.1.1.1:443") async {
        var targetIDs: [String] = ["DIRECT"]
        targetIDs.append(contentsOf: config.tunnels.map(\.id))
        targetIDs.append(contentsOf: (config.tunnelGroups ?? []).map(\.id))

        await withTaskGroup(of: Void.self) { group in
            for id in targetIDs {
                group.addTask { [weak self] in
                    await self?.diagnoseTunnel(id: id, probeTarget: probeTarget)
                }
            }
        }
    }

    public func runExplain(_ flow: FlowMetadata) async {
        guard isEngineConnected else {
            showBanner(.warning, "核心引擎未运行，无法评估策略轨迹。")
            return
        }
        isExplaining = true
        defer { isExplaining = false }
        do {
            explainResult = try await rpcClient.explain(flow)
        } catch {
            showBanner(.error, "策略沙盒评估失败：\(error.localizedDescription)")
        }
    }

    // MARK: - Live Connections Control

    public func disconnectConnection(id: String) async {
        do {
            let ok = try await rpcClient.disconnectConnection(id: id)
            if ok {
                showBanner(.info, "已断开连接 \(id)。")
            }
        } catch {
            showBanner(.error, "断开连接失败：\(error.localizedDescription)")
        }
    }

    public func disconnectAllConnections() async {
        do {
            let count = try await rpcClient.disconnectAll()
            showBanner(.info, "已断开全部 \(count) 条活跃连接。")
        } catch {
            showBanner(.error, "批量断开失败：\(error.localizedDescription)")
        }
    }

    // MARK: - Installed Apps & Privileged Helper & Import/Export

    public func refreshInstalledApps() async {
        let scanned = await Task.detached(priority: .utility) {
            InstalledAppScanner.scan()
        }.value
        installedApps = scanned
    }

    public func refreshHelperStatus() async {
        helperStatus = await helperManager.checkStatus()
    }

    public func installPrivilegedHelper() async {
        do {
            try configStore.save(config)
            try helperManager.installHelper(sourceConfigFile: configStore.configURL)
            await refreshHelperStatus()
            showBanner(.success, "TUN 提权 Helper 安装完成，现可一键切换至「TUN 全局接管」挡位。")
        } catch {
            showBanner(.error, error.localizedDescription)
        }
    }

    public func uninstallPrivilegedHelper() async {
        do {
            if status.mode == .utunTun {
                await switchGear(to: .localGateway)
            }
            try helperManager.uninstallHelper()
            await refreshHelperStatus()
            showBanner(.info, "已卸载 TUN 提权 Helper 与 LaunchDaemon。")
        } catch {
            showBanner(.error, error.localizedDescription)
        }
    }

    public func exportConfigToFile() {
        let panel = NSSavePanel()
        panel.title = "导出 FlowGate 配置（JSON Schema v1.0）"
        panel.nameFieldStringValue = "flowgate-profile.json"
        panel.allowedContentTypes = [.json]
        if panel.runModal() == .OK, let url = panel.url {
            do {
                let data = try configStore.exportJSON(config)
                try data.write(to: url, options: [.atomic])
                showBanner(.success, "已导出配置至 \(url.lastPathComponent)。")
            } catch {
                showBanner(.error, "导出配置失败：\(error.localizedDescription)")
            }
        }
    }

    /// Opens an NSOpenPanel for a subscription node file (.yaml/.yml/.txt/.list)
    /// and returns its text plus the filename stem as a suggested name. The text
    /// is imported via the same raw-text pipeline as pasted input.
    public func pickSubscriptionNodeFile() -> (suggestedName: String, text: String)? {
        let panel = NSOpenPanel()
        panel.title = "导入订阅或节点配置文件"
        panel.message = "支持 YAML 配置文件（proxies:）与 Base64/URI 节点列表（.yaml .yml .txt .list）"
        panel.allowedContentTypes = [.yaml, .plainText] + [
            UTType(filenameExtension: "yml"),
            UTType(filenameExtension: "list"),
        ].compactMap { $0 }
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        var usedEncoding: String.Encoding = .utf8
        guard let text = try? String(contentsOf: url, usedEncoding: &usedEncoding),
              !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            showBanner(.error, "无法读取文件 \(url.lastPathComponent)（需为非空的文本文件）。")
            return nil
        }
        return (url.deletingPathExtension().lastPathComponent, text)
    }

    public func importConfigFromFile() async {
        let panel = NSOpenPanel()
        panel.title = "导入 FlowGate 配置（JSON Schema v1.0）"
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            do {
                let data = try Data(contentsOf: url)
                var imported = try configStore.decodeAndValidate(data: data)
                imported.engine.rpc.socketPath = rpcClient.socketPath
                await commitConfig(imported, successMessage: "已导入并应用配置文件 \(url.lastPathComponent)。")
            } catch {
                showBanner(.error, "导入配置失败（请确认符合 FlowGate JSON Schema v1.0）：\(error.localizedDescription)")
            }
        }
    }

    public func setGlobalQUICFastReject(_ enabled: Bool) async {
        var updated = config
        for i in updated.tunnels.indices where !updated.tunnels[i].udpEnabled {
            updated.tunnels[i].quicFastReject = enabled
        }
        await commitConfig(updated, successMessage: enabled ? "已为非 UDP 通道启用 QUIC 快拒回退 TCP。" : "已关闭 QUIC 快拒回退。")
    }

    public var globalQUICFastRejectEnabled: Bool {
        let nonUDP = config.tunnels.filter { !$0.udpEnabled }
        if nonUDP.isEmpty { return true }
        return nonUDP.allSatisfy(\.quicFastReject)
    }

    public var filteredConnections: [ConnectionSnapshot] {
        let query = connectionSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return connections.filter { conn in
            if !includeClosedConnections && !conn.isActive {
                return false
            }
            if query.isEmpty { return true }
            let proc = conn.process?.displayTitle.lowercased() ?? ""
            return conn.destHost.lowercased().contains(query)
                || (conn.destIP?.lowercased().contains(query) ?? false)
                || conn.target.lowercased().contains(query)
                || proc.contains(query)
                || (conn.matchedPolicyName?.lowercased().contains(query) ?? false)
        }
    }

    public var selectedConnection: ConnectionSnapshot? {
        guard let id = selectedConnectionID else { return nil }
        return connections.first(where: { $0.id == id })
    }

    public func showBanner(_ level: BannerMessage.Level, _ text: String) {
        banner = BannerMessage(level: level, text: text)
    }

    public func dismissBanner() {
        banner = nil
    }
}
