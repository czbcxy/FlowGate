import AppKit
import Combine
import FlowGateCore
import Foundation
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers
import UserNotifications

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
        case .subscriptions: return "连接"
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

    /// 专业模式开关（默认关 = 小白模式）。只切换显示层，配置/策略/订阅完全共享。
    @Published public var proModeEnabled: Bool {
        didSet {
            UserDefaults.standard.set(proModeEnabled, forKey: Self.proModeDefaultsKey)
        }
    }
    public var isSimpleMode: Bool { !proModeEnabled }

    /// 通知开关：掉线等意外情况时弹一条系统通知。
    @Published public var notificationsEnabled: Bool {
        didSet {
            UserDefaults.standard.set(notificationsEnabled, forKey: Self.notificationsDefaultsKey)
            if notificationsEnabled { requestNotificationAuthorization() }
        }
    }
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
    @Published public var autoProbingSubscriptionIDs: Set<String> = []

    /// User-adjustable subscription auto-refresh interval in hours (default 6).
    /// A provider-supplied Profile-Update-Interval wins per feed when present.
    @Published public var subscriptionAutoRefreshHours: Int {
        didSet {
            subscriptionAutoRefreshHours = min(168, max(1, subscriptionAutoRefreshHours))
            UserDefaults.standard.set(subscriptionAutoRefreshHours, forKey: Self.autoRefreshHoursDefaultsKey)
        }
    }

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
    private var autoMaintenanceTask: Task<Void, Never>?
    private var lastAutoProbeAt: Date = .distantPast
    private var hasBootstrapped = false

    private static let autoRefreshHoursDefaultsKey = "flowgate.subscriptionAutoRefreshHours"
    private static let proModeDefaultsKey = "flowgate.proMode"
    private static let notificationsDefaultsKey = "flowgate.notifyOnDrop"
    public static let defaultAutoRefreshHours = 6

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
        self.subscriptionAutoRefreshHours = UserDefaults.standard
            .object(forKey: Self.autoRefreshHoursDefaultsKey) as? Int
            ?? Self.defaultAutoRefreshHours
        self.proModeEnabled = UserDefaults.standard.bool(forKey: Self.proModeDefaultsKey)
        self.notificationsEnabled = UserDefaults.standard.bool(forKey: Self.notificationsDefaultsKey)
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
        startSubscriptionAutoMaintenance()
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
                    showBanner(.warning, "「全局接管」需要一次管理员授权，已先用普通模式连上。")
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
            autoTakeoverSystemProxyIfNeeded()
        } catch {
            isEngineConnected = false
            status = .offline
            showBanner(.error, "没连上：\(error.localizedDescription)。点「重新连接」再试一次。")
        }
    }

    /// Waits out any in-flight connect attempt, then connects if still offline.
    /// Returns whether the engine is reachable afterwards so callers can guard;
    /// a failed connect already surfaces a banner via connectOrStartEngine.
    public func ensureEngineConnected() async -> Bool {
        await EngineConnectionGate.ensureConnected(
            isConnecting: { self.isConnectingEngine },
            isConnected: { self.isEngineConnected },
            connect: { await self.connectOrStartEngine() }
        )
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
        showBanner(.info, "已断开连接，系统代理也恢复了。")
    }

    public func shutdownForApplicationExit() {
        stopTrafficStream()
        autoMaintenanceTask?.cancel()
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
                            self?.notifyIfEnabled(
                                title: "FlowGate 掉线了",
                                body: "连接掉了，打开主窗口点「连接」就能恢复。"
                            )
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
                showBanner(.warning, "开「全局接管」需要先在设置里做一次管理员授权。")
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
                showBanner(.success, "已切换到「全局接管」，所有 App 的流量都会走。")
            } catch {
                showBanner(.error, "切换全局接管失败：\(error.localizedDescription)")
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
                autoTakeoverSystemProxyIfNeeded()
                showBanner(.success, "已切换到「普通模式」。")
            } catch {
                showBanner(.error, "切换普通模式失败：\(error.localizedDescription)")
            }
        }
    }

    public func setSystemProxy(enabled: Bool) {
        if enabled {
            let listenAddr = status.gatewayAddr ?? config.engine.localGateway.listenAddr
            guard let (host, port) = SystemProxyManager.parseHostPort(listenAddr) else {
                showBanner(.error, "本地监听地址格式不对：\(listenAddr)")
                systemProxyEnabled = false
                return
            }
            // Snapshot the pre-takeover baseline before touching system proxies.
            refreshBaselineSnapshotIfUnmanaged()
            do {
                try proxyManager.enableLocalGatewayProxy(host: host, port: port)
                systemProxyEnabled = true
                showBanner(.success, "已让系统流量走 FlowGate（\(host):\(port)），退出时自动恢复。")
            } catch {
                systemProxyEnabled = false
                showBanner(.error, error.localizedDescription)
            }
        } else {
            do {
                try proxyManager.restoreOriginalProxies()
                systemProxyEnabled = false
                showBanner(.info, "已恢复原来的系统代理设置。")
            } catch {
                showBanner(.error, "恢复系统代理时出错：\(error.localizedDescription)")
            }
        }
    }

    private func disableSystemProxySilently() {
        try? proxyManager.restoreOriginalProxies()
        systemProxyEnabled = false
    }

    /// 小白模式默认化「系统代理接管」：连上即接管、断开即恢复，用户不该感知开关。
    /// Pro mode keeps the explicit toggle untouched.
    private func autoTakeoverSystemProxyIfNeeded() {
        guard isSimpleMode, status.mode == .localGateway, !systemProxyEnabled else { return }
        setSystemProxy(enabled: true)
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
            showBanner(.success, "已执行紧急网络恢复：代理接管解除、残留路由与进程已清理、DNS 缓存已刷新。")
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
            showBanner(.warning, "还没连上，先点页面上的「连接」。")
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

    @discardableResult
    public func importSubscription(
        input: String,
        name: String = "",
        strategy: GroupStrategy = .lowestRTT,
        setAsDefault: Bool = true
    ) async -> SubscriptionImportResult? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            showBanner(.warning, "先把服务商发你的链接贴进来。")
            return nil
        }
        guard isEngineConnected else {
            showBanner(.warning, "还没连上，先点页面上的「连接」。")
            return nil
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

            var msg = "已导入「\(res.subscription.name)」：\(res.subscription.supportedCount) 条线路可用"
            if res.subscription.unsupportedCount > 0 {
                msg += "（另有 \(res.subscription.unsupportedCount) 条暂不支持的线路已保留）"
            }
            if res.group != nil {
                msg += "，已开启自动选最快。"
            }
            showBanner(.success, msg)
            return res
        } catch {
            showBanner(.error, "导入失败：\(error.localizedDescription)。请确认链接没有过期再试一次。")
            return nil
        }
    }

    /// One-touch import used by the simplified subscription page: auto-name,
    /// lowest-RTT group as default exit, then a background probe that pins the
    /// fastest healthy node and reports "N 节点 M 可用" in the status card.
    public func importSubscriptionAuto(
        input: String,
        name: String = "",
        strategy: GroupStrategy = .lowestRTT,
        setAsDefault: Bool = true
    ) async -> Bool {
        guard let res = await importSubscription(
            input: input,
            name: name,
            strategy: strategy,
            setAsDefault: setAsDefault
        ) else {
            return false
        }
        if setAsDefault {
            let subID = res.subscription.id
            Task { await self.probeAndSelectFastestNode(subscriptionID: subID) }
        }
        return true
    }

    /// Probes a subscription's nodes in the background and pins the fastest
    /// healthy node as the current connection. Reused by the status card's
    /// 「换一个」 fix-up and by post-import auto-selection. In `quiet` mode no
    /// banner is shown and an already-healthy current pick is left untouched.
    public func probeAndSelectFastestNode(subscriptionID subID: String, quiet: Bool = false) async {
        let subTunnels = tunnels(forSubscriptionID: subID)
        guard !subTunnels.isEmpty, isEngineConnected else { return }
        let subName = (config.subscriptions ?? []).first(where: { $0.id == subID })?.name ?? "当前服务"

        autoProbingSubscriptionIDs.insert(subID)
        defer { autoProbingSubscriptionIDs.remove(subID) }

        do {
            let reports = try await rpcClient.diagnoseAll(
                tunnelIDs: subTunnels.map(\.id),
                probeTarget: "1.1.1.1:443",
                timeoutMS: 6000
            )
            for rep in reports {
                diagnosticReports[rep.tunnelID] = rep
            }
            let healthy = reports.filter(\.healthy).sorted { $0.totalLatencyMS < $1.totalLatencyMS }
            guard let best = healthy.first,
                  let bestTunnel = subTunnels.first(where: { $0.id == best.tunnelID }) else {
                if !quiet {
                    showBanner(.warning, "「\(subName)」的 \(reports.count) 条线路暂时都连不上，请确认服务商链接没过期，或稍后点「换一个」重试。")
                }
                return
            }
            if best.tunnelID == config.defaultTarget {
                if !quiet {
                    showBanner(.info, "当前线路「\(bestTunnel.name)」已是最快（\(best.totalLatencyMS)ms）。")
                }
                return
            }
            if quiet, diagnosticReports[config.defaultTarget]?.healthy == true {
                // Silent re-probe: the user's current pick is still healthy —
                // keep it and only refresh the latency data.
                return
            }
            var updated = config
            updated.defaultTarget = best.tunnelID
            await commitConfig(
                updated,
                successMessage: quiet ? nil : "已换到最快线路「\(bestTunnel.name)」· \(best.totalLatencyMS)ms（\(healthy.count)/\(reports.count) 条可用）。"
            )
        } catch {
            if !quiet {
                showBanner(.error, "测速失败：\(error.localizedDescription)。请稍后点「换一个」重试。")
            }
        }
    }

    /// Silent re-probe that only refreshes latency results for the status card.
    public func probeSubscriptionQuietly(subscriptionID subID: String) async {
        let ids = tunnels(forSubscriptionID: subID).map(\.id)
        await diagnoseTunnelsBatch(ids: ids, quiet: true)
    }

    /// The subscription whose group or tunnel currently carries traffic.
    public var activeSubscriptionID: String? {
        for sub in config.subscriptions ?? [] {
            if sub.groupID == config.defaultTarget { return sub.id }
            if config.tunnels.contains(where: { $0.subscriptionID == sub.id && $0.id == config.defaultTarget }) {
                return sub.id
            }
        }
        return nil
    }

    // MARK: - Auto Maintenance (auto refresh + silent re-probe)

    /// Starts the background loop that keeps subscriptions fresh: a quiet
    /// refresh on launch and whenever a feed is due (the provider's
    /// Profile-Update-Interval wins over `subscriptionAutoRefreshHours`,
    /// default 6h), plus a silent latency re-probe of the active service at
    /// most every 30 minutes.
    public func startSubscriptionAutoMaintenance() {
        autoMaintenanceTask?.cancel()
        autoMaintenanceTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            while !Task.isCancelled {
                await self?.runSubscriptionMaintenanceTick()
                try? await Task.sleep(nanoseconds: 600_000_000_000)
            }
        }
    }

    private func runSubscriptionMaintenanceTick() async {
        guard isEngineConnected else { return }
        var activeWasRefreshed = false
        for sub in config.subscriptions ?? [] where sub.url?.isEmpty == false {
            guard sub.isRefreshDue(fallbackIntervalHours: subscriptionAutoRefreshHours) else { continue }
            let wasActive = activeSubscriptionID == sub.id
            await refreshSubscription(id: sub.id, quiet: true)
            activeWasRefreshed = activeWasRefreshed || wasActive
        }
        let probeStale = Date().timeIntervalSince(lastAutoProbeAt) > 30 * 60
        if let activeID = activeSubscriptionID, activeWasRefreshed || probeStale {
            lastAutoProbeAt = Date()
            await probeAndSelectFastestNode(subscriptionID: activeID, quiet: true)
        }
    }

    public func refreshSubscription(id: String, quiet: Bool = false) async {
        guard isEngineConnected else {
            if !quiet {
                showBanner(.warning, "还没连上，暂时更新不了。")
            }
            return
        }
        refreshingSubscriptionIDs.insert(id)
        defer { refreshingSubscriptionIDs.remove(id) }

        do {
            let res = try await rpcClient.refreshSubscription(id: id)
            config = res.config
            try? configStore.save(res.config)
            status = try await rpcClient.status()
            if !quiet {
                showBanner(.success, "「\(res.subscription.name)」已更新：\(res.subscription.supportedCount) 条线路可用。")
            }
        } catch {
            if !quiet {
                showBanner(.error, "更新失败：\(error.localizedDescription)。请稍后重试。")
            }
        }
    }

    public func deleteSubscription(id: String) async {
        guard isEngineConnected else {
            showBanner(.warning, "还没连上，暂时删不掉。")
            return
        }
        do {
            let nextCfg = try await rpcClient.deleteSubscription(id: id)
            config = nextCfg
            try? configStore.save(nextCfg)
            status = try await rpcClient.status()
            showBanner(.info, "已删除这个服务和它带来的线路。")
        } catch {
            showBanner(.error, "删除失败：\(error.localizedDescription)。请稍后重试。")
        }
    }

    public func probeLocalProxies() async {
        guard isEngineConnected else {
            showBanner(.warning, "还没连上，扫不了本机代理端口。")
            return
        }
        isProbingLocalProxies = true
        defer { isProbingLocalProxies = false }

        do {
            let found = try await rpcClient.probeLocalProxies()
            detectedLocalProxies = found
            hasProbedLocalProxies = true
            if found.isEmpty {
                showBanner(.info, "没在本机常见端口上找到其他运行中的代理。")
            } else {
                showBanner(.success, "找到 \(found.count) 个本机代理端口，可以一键接入。")
            }
        } catch {
            showBanner(.error, "扫描本机代理端口失败：\(error.localizedDescription)")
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
        await commitConfig(updated, successMessage: "当前连接已切换为「\(label)」。")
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

    public func diagnoseTunnelsBatch(ids: [String], probeTarget: String = "1.1.1.1:443", quiet: Bool = false) async {
        guard !ids.isEmpty else { return }
        guard isEngineConnected else {
            if !quiet {
                showBanner(.warning, "还没连上，暂时测不了速。")
            }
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
            if !quiet {
                let healthyCount = reports.filter(\.healthy).count
                showBanner(.info, "测速完成：\(healthyCount)/\(reports.count) 条线路连通。")
            }
        } catch {
            if !quiet {
                showBanner(.error, "测速失败：\(error.localizedDescription)。请稍后重试。")
            }
        }
    }

    // MARK: - Diagnostics & Explain

    public func diagnoseTunnel(id: String, probeTarget: String = "1.1.1.1:443") async {
        guard isEngineConnected else {
            showBanner(.warning, "还没连上，暂时做不了检查。")
            return
        }
        diagnosingTunnelIDs.insert(id)
        defer { diagnosingTunnelIDs.remove(id) }

        do {
            let report = try await rpcClient.diagnoseTunnel(tunnelID: id, probeTarget: probeTarget, timeoutMS: 8000)
            diagnosticReports[id] = report
        } catch {
            showBanner(.error, "检查这条线失败：\(error.localizedDescription)")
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
            showBanner(.warning, "还没连上，暂时评估不了。")
            return
        }
        isExplaining = true
        defer { isExplaining = false }
        do {
            explainResult = try await rpcClient.explain(flow)
        } catch {
            showBanner(.error, "评估失败：\(error.localizedDescription)")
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

    // MARK: - Simple Mode (小白模式)

    /// Whether a proxy route currently exists at all (something other than
    /// DIRECT/REJECT sits on the default target).
    public var hasProxyTarget: Bool {
        config.defaultTarget != "DIRECT" && config.defaultTarget != "REJECT"
    }

    /// Friendly name of the line currently carrying traffic (「不走代理」 for DIRECT).
    public var currentLineLabel: String {
        SimpleCopy.targetLabel(config.defaultTarget, config: config)
    }

    /// Health-check report for the current pick, when measured.
    public var currentLineReport: DiagnosticReport? {
        diagnosticReports[config.defaultTarget]
    }

    /// Latency of the current pick: the pinned tunnel's report, or the fastest
    /// healthy member of the active subscription's auto-pick group.
    public var currentLineLatencyMS: Int64? {
        if let rep = diagnosticReports[config.defaultTarget], rep.healthy {
            return rep.totalLatencyMS
        }
        if let activeID = activeSubscriptionID {
            return tunnels(forSubscriptionID: activeID)
                .compactMap { diagnosticReports[$0.id] }
                .filter(\.healthy)
                .map(\.totalLatencyMS)
                .min()
        }
        return nil
    }

    /// The subscription carrying traffic (for quota/expiry display in simple mode).
    public var activeSubscription: SubscriptionConfig? {
        guard let id = activeSubscriptionID else { return nil }
        return (config.subscriptions ?? []).first(where: { $0.id == id })
    }

    /// The tunnel currently carrying a service's traffic: the pinned default
    /// node, or the fastest healthy reported member of its auto-pick group.
    public func currentTunnel(forSubscriptionID subID: String) -> (tunnel: TunnelConfig?, report: DiagnosticReport?) {
        let ts = tunnels(forSubscriptionID: subID)
        if let t = ts.first(where: { $0.id == config.defaultTarget }) {
            return (t, diagnosticReports[t.id])
        }
        guard let sub = (config.subscriptions ?? []).first(where: { $0.id == subID }),
              sub.groupID == config.defaultTarget else { return (nil, nil) }
        let best = ts
            .compactMap { t -> (TunnelConfig, DiagnosticReport)? in
                guard let r = diagnosticReports[t.id], r.healthy else { return nil }
                return (t, r)
            }
            .sorted { $0.1.totalLatencyMS < $1.1.totalLatencyMS }
            .first
        return (best?.0, best?.1)
    }

    /// Up to `limit` fastest probed lines of a service, for 「换一个」 menus.
    public struct SimpleNodeChoice: Identifiable, Sendable {
        public let id: String
        public let name: String
        public let latencyMS: Int64
        public let healthy: Bool
    }

    public func topNodeChoices(forSubscriptionID subID: String, limit: Int = 5) -> [SimpleNodeChoice] {
        Array(tunnels(forSubscriptionID: subID)
            .compactMap { t -> SimpleNodeChoice? in
                guard let r = diagnosticReports[t.id] else { return nil }
                return SimpleNodeChoice(id: t.id, name: t.name, latencyMS: r.totalLatencyMS, healthy: r.healthy)
            }
            .sorted { a, b in
                if a.healthy != b.healthy { return a.healthy }
                return a.latencyMS < b.latencyMS
            }
            .prefix(limit))
    }

    /// Running apps plus any app that already has an explicit simple-mode route
    /// (so a choice stays visible even after the app quits).
    public var simpleRoutingApps: [InstalledAppInfo] {
        var seen = Set<String>()
        var rows: [InstalledAppInfo] = installedApps.filter(\.isRunning)
        for app in rows { seen.insert(app.policyMatchToken) }
        for policy in config.policies where policy.id.hasPrefix(SimpleRouting.policyIDPrefix) {
            for token in policy.match.processes ?? [] where !seen.contains(token) {
                seen.insert(token)
                rows.append(InstalledAppInfo(
                    id: token,
                    name: policy.name.replacingOccurrences(of: SimpleRouting.policyNamePrefix, with: ""),
                    bundleName: token
                ))
            }
        }
        return rows
    }

    /// The explicit choice made for an app, nil = 跟着默认走.
    public func simpleRoute(forAppToken token: String) -> SimpleRouteChoice? {
        SimpleRouting.policy(forAppToken: token, in: config).map(SimpleRouting.routeChoice)
    }

    /// Writes (or clears, when `choice` is nil) the two-tier route for an app.
    /// Everything it writes is an ordinary policy, fully editable in pro mode.
    public func setSimpleRoute(forApp app: InstalledAppInfo, choice: SimpleRouteChoice?) async {
        var updated = config
        let token = app.policyMatchToken
        if let choice {
            if choice == .proxy, !hasProxyTarget {
                showBanner(.warning, "还没有可用线路，先把服务商发你的链接贴进来。")
                return
            }
            let policy = SimpleRouting.makePolicy(
                appToken: token,
                appName: app.name,
                choice: choice,
                proxyTarget: config.defaultTarget
            )
            if let idx = updated.policies.firstIndex(where: { $0.id == policy.id }) {
                updated.policies[idx] = policy
            } else {
                updated.policies.insert(policy, at: 0)
            }
            await commitConfig(
                updated,
                successMessage: choice == .direct
                    ? "「\(app.name)」以后不走代理。"
                    : "「\(app.name)」以后走代理。"
            )
        } else {
            updated.policies.removeAll {
                $0.id.hasPrefix(SimpleRouting.policyIDPrefix)
                    && ($0.match.processes ?? []).contains(token)
            }
            await commitConfig(updated, successMessage: "「\(app.name)」恢复跟着其他 App 走。")
        }
    }

    /// 「出问题了？点我检查一下」: reconnects when offline, otherwise re-probes
    /// the active service's lines and pins the fastest healthy one.
    public func runSimpleHealthCheck() async {
        if !isEngineConnected {
            await connectOrStartEngine()
            return
        }
        guard let activeID = activeSubscriptionID else {
            await diagnoseAllTunnels()
            return
        }
        await probeAndSelectFastestNode(subscriptionID: activeID)
    }

    // MARK: - 一键人话诊断（出问题了？）

    /// Human-language outcome of the simple-mode one-tap check.
    public struct SimpleDiagnosis: Sendable, Equatable {
        public enum Fix: Sendable, Equatable {
            case reconnect
            case switchLine(tunnelID: String, name: String)
            case refreshSubscription(subID: String)
            case pasteLink
            case none
        }
        public var headline: String
        public var detail: String
        public var fix: Fix
        public var fixLabel: String
    }

    @Published public var simpleDiagnosis: SimpleDiagnosis?
    @Published public var isSimpleDiagnosing: Bool = false

    /// Runs the one-tap check and produces a jargon-free conclusion plus a
    /// fix action: reconnect → probe all lines of the active service →
    /// "卡在认证，建议换到 X" style result.
    public func runSimpleDiagnosis() async {
        isSimpleDiagnosing = true
        simpleDiagnosis = nil
        defer { isSimpleDiagnosing = false }

        if !isEngineConnected {
            await connectOrStartEngine()
            guard isEngineConnected else {
                simpleDiagnosis = SimpleDiagnosis(
                    headline: "没连上。",
                    detail: "引擎没起来，或者连接刚掉了。",
                    fix: .reconnect,
                    fixLabel: "重新连接"
                )
                return
            }
        }

        guard hasProxyTarget || activeSubscriptionID != nil else {
            simpleDiagnosis = SimpleDiagnosis(
                headline: "还没有可用线路。",
                detail: "把机场发你的链接贴到主屏的框里，会自动帮你挑最快的。",
                fix: .pasteLink,
                fixLabel: "去贴链接"
            )
            return
        }

        if let activeID = activeSubscriptionID {
            await diagnoseActiveService(subID: activeID)
            return
        }

        // Hand-made tunnel without a subscription: check the current line only.
        let target = config.defaultTarget
        await diagnoseTunnel(id: target)
        if let rep = diagnosticReports[target] {
            if rep.healthy {
                simpleDiagnosis = SimpleDiagnosis(
                    headline: "现在是通的，走的是「\(currentLineLabel)」。",
                    detail: SimpleCopy.latencyText(rep.totalLatencyMS).map { "当前速度 \($0)。" } ?? "",
                    fix: .none,
                    fixLabel: ""
                )
            } else {
                simpleDiagnosis = SimpleDiagnosis(
                    headline: SimpleCopy.conclusion(for: rep),
                    detail: "去专业模式的「连通性诊断」能看逐步排查细节。",
                    fix: .none,
                    fixLabel: ""
                )
            }
        } else {
            simpleDiagnosis = SimpleDiagnosis(
                headline: "检查没跑成，再点一次试试。",
                detail: "",
                fix: .none,
                fixLabel: ""
            )
        }
    }

    private func diagnoseActiveService(subID: String) async {
        let subTunnels = tunnels(forSubscriptionID: subID)
        let ids = subTunnels.map(\.id)
        guard !ids.isEmpty else {
            simpleDiagnosis = SimpleDiagnosis(
                headline: "这个服务还没有可用线路。",
                detail: "更新一下订阅试试，不行就找机场要新链接。",
                fix: .refreshSubscription(subID: subID),
                fixLabel: "更新订阅"
            )
            return
        }
        do {
            let reports = try await rpcClient.diagnoseAll(
                tunnelIDs: ids,
                probeTarget: "1.1.1.1:443",
                timeoutMS: 6000
            )
            for rep in reports {
                diagnosticReports[rep.tunnelID] = rep
            }
            let healthy = reports.filter(\.healthy).sorted { $0.totalLatencyMS < $1.totalLatencyMS }
            let currentRep = diagnosticReports[config.defaultTarget]

            if let cur = currentRep, cur.healthy {
                simpleDiagnosis = SimpleDiagnosis(
                    headline: "现在是通的，走的是「\(currentLineLabel)」。",
                    detail: SimpleCopy.latencyText(cur.totalLatencyMS)
                        .map { "当前速度 \($0)。觉得慢可以手动换一条。" } ?? "",
                    fix: .none,
                    fixLabel: ""
                )
                return
            }

            if let best = healthy.first,
               let bestTunnel = subTunnels.first(where: { $0.id == best.tunnelID }) {
                let reason = currentRep.map { SimpleCopy.conclusion(for: $0) } ?? "当前这条线路不通。"
                simpleDiagnosis = SimpleDiagnosis(
                    headline: reason + "建议换到「\(bestTunnel.name)」。",
                    detail: "测了 \(reports.count) 条线路，\(healthy.count) 条能用，「\(bestTunnel.name)」最快（\(best.totalLatencyMS)ms）。",
                    fix: .switchLine(tunnelID: best.tunnelID, name: bestTunnel.name),
                    fixLabel: "换到这条"
                )
                return
            }

            simpleDiagnosis = SimpleDiagnosis(
                headline: "这个套餐的 \(reports.count) 条线路都连不上。",
                detail: "可能是套餐到期、链接失效或服务商故障。先更新订阅试试，不行就找机场要新链接。",
                fix: .refreshSubscription(subID: subID),
                fixLabel: "更新订阅"
            )
        } catch {
            simpleDiagnosis = SimpleDiagnosis(
                headline: "检查没跑成，再点一次试试。",
                detail: error.localizedDescription,
                fix: .none,
                fixLabel: ""
            )
        }
    }

    /// Executes the fix attached to the current diagnosis.
    public func applySimpleDiagnosisFix() async {
        guard let d = simpleDiagnosis else { return }
        switch d.fix {
        case .reconnect:
            await connectOrStartEngine()
        case .switchLine(let tunnelID, let name):
            await setDefaultTarget(tunnelID, label: name)
        case .refreshSubscription(let subID):
            await refreshSubscription(id: subID)
            await probeAndSelectFastestNode(subscriptionID: subID, quiet: true)
        case .pasteLink, .none:
            break
        }
        simpleDiagnosis = nil
    }

    // MARK: - Launch at Login & Notifications (simple settings)

    public var launchAtLoginEnabled: Bool {
        SMAppService.mainApp.status == .enabled
    }

    public func setLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            objectWillChange.send()
            showBanner(.success, enabled ? "已开启开机自动启动。" : "已关闭开机自动启动。")
        } catch {
            showBanner(.error, "开机自启设置失败：\(error.localizedDescription)")
        }
    }

    public func requestNotificationAuthorization() {
        guard Bundle.main.bundleIdentifier != nil else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    /// Posts a macOS notification when enabled (e.g. an unexpected drop).
    /// No-ops when the preference is off or we're not running bundled.
    public func notifyIfEnabled(title: String, body: String) {
        guard notificationsEnabled, Bundle.main.bundleIdentifier != nil else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        UNUserNotificationCenter.current().add(
            UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        )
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
