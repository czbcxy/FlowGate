import FlowGateCore
import SwiftUI

struct SubscriptionsView: View {
    @ObservedObject var viewModel: FlowGateViewModel

    @State private var importInput: String = ""
    @State private var customName: String = ""
    @State private var selectedStrategy: GroupStrategy = .lowestRTT
    @State private var importAsBackup: Bool = false
    @State private var expandedSubscriptionIDs: Set<String> = []
    @State private var showUnsupportedForIDs: Set<String> = []
    @State private var showAdvanced: Bool = false
    @State private var showAllServices: Bool = false
    @State private var autoImportTask: Task<Void, Never>?
    @State private var lastAutoImportCandidate: String = ""

    private var subscriptions: [SubscriptionConfig] {
        viewModel.config.subscriptions ?? []
    }

    /// Active service first, the rest in config order.
    private var orderedSubscriptions: [SubscriptionConfig] {
        let activeID = viewModel.activeSubscriptionID
        let rest = subscriptions.filter { $0.id != activeID }
        guard let activeID, let active = subscriptions.first(where: { $0.id == activeID }) else {
            return rest
        }
        return [active] + rest
    }

    private var visibleSubscriptions: [SubscriptionConfig] {
        showAllServices ? orderedSubscriptions : Array(orderedSubscriptions.prefix(3))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                headerBar
                quickImportCard
                statusCardsSection
                advancedSection
            }
            .padding(20)
        }
        .onChange(of: importInput) { _, newValue in
            scheduleAutoImport(candidate: newValue)
        }
        .onDisappear {
            autoImportTask?.cancel()
        }
    }

    // MARK: - Header

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("连接")
                .font(.title2.bold())
            Text("把服务商发你的链接贴进来，自动连上最快的线路。")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - Paste-to-Import Box

    private var quickImportCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 10) {
                TextField(
                    "粘贴链接，自动导入",
                    text: $importInput,
                    axis: .vertical
                )
                .textFieldStyle(.roundedBorder)
                .lineLimit(1...4)
                .font(.callout.monospaced())
                .disabled(viewModel.isImportingSubscription)

                if viewModel.isImportingSubscription {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("导入中")
                    }
                    .frame(minWidth: 88)
                } else if !importInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Button {
                        runImport(input: importInput)
                    } label: {
                        Label("导入", systemImage: "square.and.arrow.down")
                            .frame(minWidth: 60)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!viewModel.isEngineConnected)
                    .help("识别不了时点这里手动导入")
                }
            }

            HStack(spacing: 8) {
                Button {
                    if let file = viewModel.pickSubscriptionNodeFile() {
                        importInput = file.text
                        if customName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            customName = file.suggestedName
                        }
                    }
                } label: {
                    Label("从文件导入", systemImage: "doc.badge.plus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(!viewModel.isEngineConnected || viewModel.isImportingSubscription)
                .help("选择 .yaml / .yml / .txt / .list 配置文件，内容将自动导入")

                Text("粘贴即导入，不用点按钮")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(16)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private func scheduleAutoImport(candidate: String) {
        autoImportTask?.cancel()
        let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
        guard SubscriptionLinkDetector.isLikelyImportable(trimmed),
              trimmed != lastAutoImportCandidate,
              viewModel.isEngineConnected,
              !viewModel.isImportingSubscription else { return }
        autoImportTask = Task { @MainActor in
            try? await Task.sleep(nanoseconds: 400_000_000)
            guard !Task.isCancelled else { return }
            guard importInput.trimmingCharacters(in: .whitespacesAndNewlines) == trimmed else { return }
            lastAutoImportCandidate = trimmed
            runImport(input: trimmed)
        }
    }

    private func runImport(input: String) {
        Task {
            let ok = await viewModel.importSubscriptionAuto(
                input: input,
                name: customName,
                strategy: selectedStrategy,
                setAsDefault: !importAsBackup
            )
            if ok {
                importInput = ""
                customName = ""
                importAsBackup = false
            }
        }
    }

    // MARK: - Status Cards

    @ViewBuilder
    private var statusCardsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            if subscriptions.isEmpty {
                Text("还没有连接。把服务商发你的链接贴到上面的框里，剩下的交给 FlowGate。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(18)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
            } else {
                ForEach(visibleSubscriptions) { sub in
                    statusCard(for: sub)
                }
                if orderedSubscriptions.count > 3 {
                    Button {
                        withAnimation(.easeInOut(duration: 0.18)) { showAllServices.toggle() }
                    } label: {
                        Label(
                            showAllServices ? "收起" : "还有 \(orderedSubscriptions.count - 3) 个服务",
                            systemImage: showAllServices ? "chevron.up" : "chevron.down"
                        )
                    }
                    .buttonStyle(.borderless)
                    .font(.caption.weight(.medium))
                }
            }
        }
    }

    @ViewBuilder
    private func statusCard(for sub: SubscriptionConfig) -> some View {
        let isActive = viewModel.activeSubscriptionID == sub.id
        let current = currentNode(for: sub)
        StatusCardView(
            sub: sub,
            isActive: isActive,
            isConnected: viewModel.isEngineConnected && viewModel.status.running,
            isProbing: viewModel.autoProbingSubscriptionIDs.contains(sub.id),
            isRefreshing: viewModel.refreshingSubscriptionIDs.contains(sub.id),
            currentNodeName: current.tunnel?.name,
            currentReport: current.report,
            topNodes: topNodeChoices(for: sub),
            hasRemoteURL: sub.url?.isEmpty == false,
            onPickNode: { tid, name in
                Task { await viewModel.setDefaultTarget(tid, label: name) }
            },
            onAutoPick: {
                Task { await viewModel.probeAndSelectFastestNode(subscriptionID: sub.id) }
            },
            onUseThis: {
                Task {
                    if let gid = sub.groupID {
                        await viewModel.setDefaultTarget(gid, label: sub.name)
                    }
                    await viewModel.probeAndSelectFastestNode(subscriptionID: sub.id)
                }
            },
            onRefresh: {
                Task { await viewModel.refreshSubscription(id: sub.id) }
            },
            onOpenAdvanced: {
                withAnimation(.easeInOut(duration: 0.18)) {
                    showAdvanced = true
                    expandedSubscriptionIDs.insert(sub.id)
                }
            },
            onDelete: {
                expandedSubscriptionIDs.remove(sub.id)
                Task { await viewModel.deleteSubscription(id: sub.id) }
            }
        )
    }

    /// The tunnel currently carrying this service's traffic: the pinned
    /// default node, or the fastest healthy reported member of its group.
    private func currentNode(for sub: SubscriptionConfig) -> (tunnel: TunnelConfig?, report: DiagnosticReport?) {
        let ts = viewModel.tunnels(forSubscriptionID: sub.id)
        if let t = ts.first(where: { $0.id == viewModel.config.defaultTarget }) {
            return (t, viewModel.diagnosticReports[t.id])
        }
        guard sub.groupID == viewModel.config.defaultTarget else { return (nil, nil) }
        let best = ts
            .compactMap { t -> (TunnelConfig, DiagnosticReport)? in
                guard let r = viewModel.diagnosticReports[t.id], r.healthy else { return nil }
                return (t, r)
            }
            .sorted { $0.1.totalLatencyMS < $1.1.totalLatencyMS }
            .first
        return (best?.0, best?.1)
    }

    /// Up to 5 fastest probed lines for the 「换一个」 menu.
    private func topNodeChoices(for sub: SubscriptionConfig, limit: Int = 5) -> [StatusCardView.NodeChoice] {
        Array(viewModel.tunnels(forSubscriptionID: sub.id)
            .compactMap { t -> StatusCardView.NodeChoice? in
                guard let r = viewModel.diagnosticReports[t.id] else { return nil }
                return StatusCardView.NodeChoice(id: t.id, name: t.name, latencyMS: r.totalLatencyMS, healthy: r.healthy)
            }
            .sorted { a, b in
                if a.healthy != b.healthy { return a.healthy }
                return a.latencyMS < b.latencyMS
            }
            .prefix(limit))
    }

    // MARK: - Advanced (collapsed): full cards, node tables, strategies, tools

    private var advancedSection: some View {
        DisclosureGroup(isExpanded: $showAdvanced) {
            VStack(alignment: .leading, spacing: 16) {
                autoRefreshRow
                importOptionsSection
                localProxySection
                if !subscriptions.isEmpty {
                    fullDetailsSection
                }
            }
            .padding(.top, 10)
        } label: {
            Label("高级", systemImage: "gearshape")
                .font(.subheadline.weight(.semibold))
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private var autoRefreshRow: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 10) {
                Text("自动更新")
                    .font(.callout.weight(.medium))
                Stepper(
                    "每 \(viewModel.subscriptionAutoRefreshHours) 小时",
                    value: Binding(
                        get: { viewModel.subscriptionAutoRefreshHours },
                        set: { viewModel.subscriptionAutoRefreshHours = $0 }
                    ),
                    in: 1...168
                )
                .font(.caption)
            }
            Text("到点自动同步服务商的最新线路，并静默帮你换到最快的。服务商自带更新周期时会听服务商的。")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private var importOptionsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("导入选项")
                .font(.callout.weight(.medium))
            HStack(spacing: 14) {
                TextField("给这个服务起个名字（可选）", text: $customName)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 220)
                Picker("选路方式", selection: $selectedStrategy) {
                    Text("自动选最快").tag(GroupStrategy.lowestRTT)
                    Text("主备切换").tag(GroupStrategy.failover)
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 220)
                Toggle("导入为备用（先不用于上网）", isOn: $importAsBackup)
                    .toggleStyle(.checkbox)
                    .font(.caption)
            }
        }
    }

    private var localProxySection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("从本机其他代理接入")
                    .font(.callout.weight(.medium))
                Spacer()
                Button {
                    Task { await viewModel.probeLocalProxies() }
                } label: {
                    if viewModel.isProbingLocalProxies {
                        HStack(spacing: 5) {
                            ProgressView().controlSize(.small)
                            Text("正在扫描")
                        }
                    } else {
                        Text("扫描本机代理端口")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isProbingLocalProxies || !viewModel.isEngineConnected)
                .help("自动扫描本机 7890 / 7897 / 1080 / 10808 等常见代理端口")
            }

            if viewModel.hasProbedLocalProxies || viewModel.isProbingLocalProxies {
                localProxyDiscoveryResults
            }
        }
    }

    @ViewBuilder
    private var localProxyDiscoveryResults: some View {
        VStack(alignment: .leading, spacing: 8) {
            if viewModel.isProbingLocalProxies {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("正在扫描常见本地代理端口（7890 / 7897 / 1080 / 10808 / 6152 等）...")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            } else if viewModel.detectedLocalProxies.isEmpty {
                Text("没发现本机上有正在运行的其他代理。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(viewModel.detectedLocalProxies) { cand in
                    HStack(spacing: 10) {
                        Image(systemName: "network")
                            .foregroundStyle(.green)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(cand.label)
                                    .font(.callout.weight(.medium))
                                Text(cand.mixed ? "MIXED" : cand.protocolName.uppercased())
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.green.opacity(0.14), in: Capsule())
                                    .foregroundStyle(.green)
                            }
                            Text("\(cand.address) · 响应 \(cand.latencyMS)ms")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("接入") {
                            Task { await viewModel.importLocalProxyCandidate(cand, setAsDefault: false) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button("接入并使用") {
                            Task { await viewModel.importLocalProxyCandidate(cand, setAsDefault: true) }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    .padding(10)
                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    /// The pre-simplification full subscription cards plus per-node drawers —
    /// every capability kept, just collapsed behind 「高级」.
    private var fullDetailsSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("全部详情")
                    .font(.callout.weight(.medium))
                Spacer()
                Text("当前默认出口：\(viewModel.config.displayName(forTarget: viewModel.config.defaultTarget))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button {
                    let allSubTunnelIDs = viewModel.config.tunnels
                        .filter { $0.subscriptionID != nil }
                        .map(\.id)
                    Task { await viewModel.diagnoseTunnelsBatch(ids: allSubTunnelIDs) }
                } label: {
                    if viewModel.isBatchDiagnosing {
                        HStack(spacing: 5) {
                            ProgressView().controlSize(.small)
                            Text("测速中...")
                        }
                    } else {
                        Label("全部线路测速", systemImage: "speedometer")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isBatchDiagnosing || !viewModel.isEngineConnected)
            }

            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 320, maximum: 580), spacing: 14)],
                alignment: .leading,
                spacing: 14
            ) {
                ForEach(subscriptions) { sub in
                    SubscriptionCardView(
                        sub: sub,
                        isActiveDefault: sub.groupID != nil && viewModel.config.defaultTarget == sub.groupID,
                        isRefreshing: viewModel.refreshingSubscriptionIDs.contains(sub.id),
                        isExpanded: expandedSubscriptionIDs.contains(sub.id),
                        onRefresh: {
                            Task { await viewModel.refreshSubscription(id: sub.id) }
                        },
                        onBatchTest: {
                            let ids = viewModel.tunnels(forSubscriptionID: sub.id).map(\.id)
                            expandedSubscriptionIDs.insert(sub.id)
                            Task { await viewModel.diagnoseTunnelsBatch(ids: ids) }
                        },
                        onActivateGroup: {
                            if let gid = sub.groupID {
                                Task { await viewModel.setDefaultTarget(gid, label: "订阅优选 (\(sub.name))") }
                            }
                        },
                        onToggleExpand: {
                            withAnimation(.easeInOut(duration: 0.18)) {
                                if expandedSubscriptionIDs.contains(sub.id) {
                                    expandedSubscriptionIDs.remove(sub.id)
                                } else {
                                    expandedSubscriptionIDs.insert(sub.id)
                                }
                            }
                        },
                        onDelete: {
                            expandedSubscriptionIDs.remove(sub.id)
                            Task { await viewModel.deleteSubscription(id: sub.id) }
                        }
                    )
                }
            }

            ForEach(subscriptions.filter { expandedSubscriptionIDs.contains($0.id) }) { sub in
                SubscriptionNodesDrawerView(
                    sub: sub,
                    tunnels: viewModel.tunnels(forSubscriptionID: sub.id),
                    defaultTarget: viewModel.config.defaultTarget,
                    diagnosticReports: viewModel.diagnosticReports,
                    diagnosingTunnelIDs: viewModel.diagnosingTunnelIDs,
                    showUnsupported: Binding(
                        get: { showUnsupportedForIDs.contains(sub.id) },
                        set: { on in
                            if on { showUnsupportedForIDs.insert(sub.id) } else { showUnsupportedForIDs.remove(sub.id) }
                        }
                    ),
                    onBatchTest: {
                        let ids = viewModel.tunnels(forSubscriptionID: sub.id).map(\.id)
                        Task { await viewModel.diagnoseTunnelsBatch(ids: ids) }
                    },
                    onTestSingle: { tid in
                        Task { await viewModel.diagnoseTunnel(id: tid) }
                    },
                    onSelectDefault: { tid, name in
                        Task { await viewModel.setDefaultTarget(tid, label: name) }
                    },
                    onUseInPolicy: { tid, name in
                        viewModel.openNewPolicyForTarget(tid, label: name)
                    }
                )
            }
        }
    }
}

// MARK: - Simplified Status Card

private struct StatusCardView: View {
    struct NodeChoice: Identifiable {
        let id: String
        let name: String
        let latencyMS: Int64
        let healthy: Bool
    }

    let sub: SubscriptionConfig
    let isActive: Bool
    let isConnected: Bool
    let isProbing: Bool
    let isRefreshing: Bool
    let currentNodeName: String?
    let currentReport: DiagnosticReport?
    let topNodes: [NodeChoice]
    let hasRemoteURL: Bool
    let onPickNode: (String, String) -> Void
    let onAutoPick: () -> Void
    let onUseThis: () -> Void
    let onRefresh: () -> Void
    let onOpenAdvanced: () -> Void
    let onDelete: () -> Void

    @State private var showDeleteConfirm = false

    private static let expireFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MM-dd"
        return f
    }()

    private var expiryText: (text: String, urgent: Bool)? {
        guard let days = sub.daysUntilExpiry() else { return nil }
        let date = Date(timeIntervalSince1970: TimeInterval(sub.expireUnix))
        return ("\(Self.expireFormatter.string(from: date)) 到期", days <= 7)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Line 1: ● connection state · current line · latency
            HStack(spacing: 8) {
                Circle()
                    .fill(isActive ? (isConnected ? Color.green : Color.orange) : Color.gray.opacity(0.5))
                    .frame(width: 9, height: 9)
                if isActive {
                    Text(isConnected ? "已连接" : "未连接")
                        .font(.callout.weight(.semibold))
                    if let name = currentNodeName {
                        Text("·")
                            .foregroundStyle(.tertiary)
                        Text(name)
                            .font(.callout.weight(.medium))
                            .lineLimit(1)
                    }
                    if isProbing || isRefreshing {
                        ProgressView().controlSize(.small)
                        Text(isProbing ? "正在挑最快线路" : "正在更新")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else if let report = currentReport, report.healthy {
                        Text("· \(report.totalLatencyMS)ms")
                            .font(.callout.monospacedDigit())
                            .foregroundStyle(report.totalLatencyMS < 150 ? .green : (report.totalLatencyMS < 350 ? .orange : .red))
                    }
                } else {
                    Text("未使用")
                        .font(.callout.weight(.medium))
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            // Line 2: service name · remaining traffic · expiry
            HStack(spacing: 4) {
                Text(sub.name)
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
                if let remaining = sub.remainingTrafficPercent {
                    Text("· 剩余 \(remaining)%")
                        .foregroundStyle(remaining <= 20 ? Color.red : Color.secondary)
                }
                if let expiry = expiryText {
                    Text("· \(expiry.text)")
                        .foregroundStyle(expiry.urgent ? Color.orange : Color.secondary)
                }
                Spacer()
            }
            .font(.caption)
            .foregroundStyle(.secondary)

            // One-line human-readable failure + clickable fix.
            if isActive, let report = currentReport, !report.healthy, !isProbing {
                HStack(spacing: 8) {
                    Text("这条线路暂时连不上。")
                        .font(.caption)
                        .foregroundStyle(.red)
                    Button("点这里换条最快的") {
                        onAutoPick()
                    }
                    .buttonStyle(.link)
                    .font(.caption.weight(.medium))
                }
            }

            // Actions: [换一个] Top5 / [用这个] · [⋯]
            HStack(spacing: 8) {
                if isActive {
                    Menu {
                        Button("自动选最快") { onAutoPick() }
                        if !topNodes.isEmpty {
                            Divider()
                            ForEach(topNodes) { choice in
                                Button {
                                    onPickNode(choice.id, choice.name)
                                } label: {
                                    if choice.healthy {
                                        Text("\(choice.name) · \(choice.latencyMS)ms")
                                    } else {
                                        Text("\(choice.name) · 连不上")
                                    }
                                }
                            }
                        } else if !isProbing {
                            Text("测速后这里会列出最快的几条线路")
                        }
                    } label: {
                        if isProbing {
                            HStack(spacing: 5) {
                                ProgressView().controlSize(.small)
                                Text("测速中")
                            }
                        } else {
                            Label("换一个", systemImage: "arrow.triangle.2.circlepath")
                        }
                    }
                    .menuStyle(.borderedButton)
                    .controlSize(.small)
                    .disabled(isProbing)
                } else {
                    Button("用这个") { onUseThis() }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                }

                Spacer()

                Menu {
                    if hasRemoteURL {
                        Button {
                            onRefresh()
                        } label: {
                            Label("立即更新", systemImage: "arrow.clockwise")
                        }
                        .disabled(isRefreshing)
                    }
                    Button {
                        onAutoPick()
                    } label: {
                        Label("重新测速", systemImage: "speedometer")
                    }
                    Button {
                        onOpenAdvanced()
                    } label: {
                        Label("查看全部线路和高级设置", systemImage: "list.bullet")
                    }
                    Divider()
                    Button(role: .destructive) {
                        showDeleteConfirm = true
                    } label: {
                        Label("删除这个服务", systemImage: "trash")
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .frame(minWidth: 20)
                }
                .menuStyle(.borderedButton)
                .controlSize(.small)
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(isActive ? Color.green.opacity(0.45) : Color.primary.opacity(0.08), lineWidth: isActive ? 1.5 : 1)
        )
        .confirmationDialog(
            "删除「\(sub.name)」？",
            isPresented: $showDeleteConfirm,
            titleVisibility: .visible
        ) {
            Button("删除这个服务", role: .destructive, action: onDelete)
            Button("取消", role: .cancel) {}
        } message: {
            Text("会同时删掉它带进来的 \(sub.supportedCount) 条线路。")
        }
    }
}

// MARK: - Subscription Card (full detail, lives under 「高级」)

private struct SubscriptionCardView: View {
    let sub: SubscriptionConfig
    let isActiveDefault: Bool
    let isRefreshing: Bool
    let isExpanded: Bool
    let onRefresh: () -> Void
    let onBatchTest: () -> Void
    let onActivateGroup: () -> Void
    let onToggleExpand: () -> Void
    let onDelete: () -> Void

    @State private var showDeleteConfirm = false

    private var usageTint: Color {
        let ratio = sub.usageFraction
        if ratio >= 0.90 { return .red }
        if ratio >= 0.75 { return .orange }
        return .accentColor
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Card Header: Name + Domain + Refresh/Delete
            HStack(alignment: .top, spacing: 8) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(sub.name)
                            .font(.headline)
                            .lineLimit(1)
                        if isActiveDefault {
                            Label("当前默认优选", systemImage: "checkmark.seal.fill")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.green.opacity(0.15), in: Capsule())
                                .foregroundStyle(.green)
                        }
                    }
                    HStack(spacing: 6) {
                        Image(systemName: sub.url?.isEmpty == false ? "globe" : "doc.text")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text(sub.hostDisplay)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer()
                if sub.url?.isEmpty == false {
                    Button(action: onRefresh) {
                        if isRefreshing {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isRefreshing)
                    .help("重新拉取订阅链接并更新节点与流量信息")
                }
                Button(role: .destructive) {
                    showDeleteConfirm = true
                } label: {
                    Image(systemName: "trash")
                }
                .buttonStyle(.borderless)
                .help("删除订阅及其所有导入节点")
                .confirmationDialog(
                    "删除订阅「\(sub.name)」？",
                    isPresented: $showDeleteConfirm,
                    titleVisibility: .visible
                ) {
                    Button("删除订阅及全部节点", role: .destructive, action: onDelete)
                    Button("取消", role: .cancel) {}
                } message: {
                    Text("将连同删除该订阅导入的 \(sub.supportedCount) 个节点及自动生成的通道组，引用它们的分流策略会重置为直连。")
                }
            }

            // Traffic Quota Bar (when subscription-userinfo provided total_bytes)
            if sub.totalBytes > 0 {
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Text("已用流量")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text("\(FlowGateFormat.bytes(sub.usedBytes)) / \(FlowGateFormat.bytes(sub.totalBytes))")
                            .font(.caption.monospacedDigit().weight(.semibold))
                    }
                    ProgressView(value: sub.usageFraction)
                        .tint(usageTint)
                        .progressViewStyle(.linear)
                    HStack {
                        Text("上传 \(FlowGateFormat.bytes(sub.uploadBytes)) · 下载 \(FlowGateFormat.bytes(sub.downloadBytes))")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(String(format: "%.0f%%", sub.usageFraction * 100))
                            .font(.caption2.monospacedDigit().weight(.medium))
                            .foregroundStyle(usageTint)
                    }
                }
                .padding(10)
                .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 8))
            }

            // Metadata pills: Expire date + Node counts + Updated time
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 10) {
                    Label("到期：\(FlowGateFormat.expireDate(sub.expireUnix))", systemImage: "calendar")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer()
                    Text(FlowGateFormat.relativeUpdatedAt(sub.updatedAt))
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }

                HStack(spacing: 6) {
                    Text("可用 \(sub.supportedCount) / 总计 \(sub.nodeCount) 节点")
                        .font(.caption2.weight(.medium))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Color.accentColor.opacity(0.12), in: Capsule())
                        .foregroundStyle(Color.accentColor)

                    if sub.unsupportedCount > 0 {
                        Text("\(sub.unsupportedCount) 个未内置协议已标注")
                            .font(.caption2)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background(Color.orange.opacity(0.14), in: Capsule())
                            .foregroundStyle(.orange)
                    }
                }
            }

            Divider()

            // Card Footer Actions
            HStack(spacing: 8) {
                if sub.groupID != nil {
                    Button(action: onActivateGroup) {
                        Label(
                            isActiveDefault ? "已设为优选组" : "设为当前自动优选组",
                            systemImage: isActiveDefault ? "checkmark.circle.fill" : "bolt.circle"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(isActiveDefault ? .green : .accentColor)
                    .controlSize(.small)
                    .disabled(isActiveDefault)
                }

                Button(action: onBatchTest) {
                    Label("一键测速", systemImage: "speedometer")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(sub.supportedCount == 0)

                Spacer()

                Button(action: onToggleExpand) {
                    Label(
                        isExpanded ? "收起节点" : "展开节点",
                        systemImage: isExpanded ? "chevron.up" : "chevron.down"
                    )
                }
                .buttonStyle(.borderless)
                .font(.caption.weight(.medium))
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(isActiveDefault ? Color.green.opacity(0.45) : Color.primary.opacity(0.08), lineWidth: isActiveDefault ? 1.5 : 1)
        )
    }
}

// MARK: - Expanded Subscription Nodes Drawer (lives under 「高级」)

private struct SubscriptionNodesDrawerView: View {
    let sub: SubscriptionConfig
    let tunnels: [TunnelConfig]
    let defaultTarget: String
    let diagnosticReports: [String: DiagnosticReport]
    let diagnosingTunnelIDs: Set<String>
    @Binding var showUnsupported: Bool
    let onBatchTest: () -> Void
    let onTestSingle: (String) -> Void
    let onSelectDefault: (String, String) -> Void
    let onUseInPolicy: (String, String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("「\(sub.name)」节点列表（\(tunnels.count) 个可用）", systemImage: "server.rack")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if let gid = sub.groupID {
                    Button {
                        onUseInPolicy(gid, "订阅优选 (\(sub.name))")
                    } label: {
                        Label("用优选组创建流向策略", systemImage: "arrow.triangle.branch")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                Button(action: onBatchTest) {
                    Label("批量测延迟", systemImage: "speedometer")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }

            if tunnels.isEmpty {
                Text("此订阅中暂无内置协议可用节点。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                VStack(spacing: 6) {
                    ForEach(tunnels) { tunnel in
                        nodeRow(tunnel)
                    }
                }
            }

            if let unsup = sub.unsupportedNodes, !unsup.isEmpty {
                DisclosureGroup(
                    "查看 \(unsup.count) 个未内置协议节点（已保留标注，可通过本地代理端口桥接）",
                    isExpanded: $showUnsupported
                ) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(unsup) { node in
                            HStack(spacing: 8) {
                                Text(node.protocolName.uppercased())
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.orange.opacity(0.14), in: Capsule())
                                    .foregroundStyle(.orange)
                                Text(node.name)
                                    .font(.caption.weight(.medium))
                                Text("— \(node.unsupportedReason)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                Spacer()
                            }
                            .padding(.vertical, 2)
                        }
                    }
                    .padding(.top, 6)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private func nodeRow(_ tunnel: TunnelConfig) -> some View {
        let isDefault = defaultTarget == tunnel.id
        let isTesting = diagnosingTunnelIDs.contains(tunnel.id)
        let report = diagnosticReports[tunnel.id]

        return HStack(spacing: 10) {
            Text(tunnel.type.shortBadge)
                .font(.caption2.weight(.bold))
                .frame(minWidth: 46)
                .padding(.horizontal, 6)
                .padding(.vertical, 3)
                .background(Color.accentColor.opacity(0.14), in: Capsule())
                .foregroundStyle(Color.accentColor)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(tunnel.name)
                        .font(.callout.weight(.medium))
                        .lineLimit(1)
                    if isDefault {
                        Text("默认")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Color.green.opacity(0.16), in: Capsule())
                            .foregroundStyle(.green)
                    }
                }
                HStack(spacing: 6) {
                    Text(tunnel.address ?? "")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                    if let cipher = tunnel.cipher, !cipher.isEmpty {
                        tagPill(cipher)
                    }
                    if tunnel.tls?.enabled == true {
                        tagPill("TLS")
                    }
                    if tunnel.transport?.type.lowercased() == "ws" {
                        tagPill("WS")
                    }
                    if tunnel.udpEnabled {
                        tagPill("UDP")
                    }
                }
            }

            Spacer()

            latencyBadge(report: report, isTesting: isTesting)

            Button {
                onTestSingle(tunnel.id)
            } label: {
                Image(systemName: "waveform.path.ecg")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isTesting)
            .help("对该节点执行四级体检测速")

            Button {
                onSelectDefault(tunnel.id, tunnel.name)
            } label: {
                Text(isDefault ? "已选中" : "设为出口")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isDefault)

            Button {
                onUseInPolicy(tunnel.id, tunnel.name)
            } label: {
                Image(systemName: "arrow.triangle.branch")
            }
            .buttonStyle(.borderless)
            .help("基于此节点创建流向策略")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(Color.primary.opacity(isDefault ? 0.06 : 0.025), in: RoundedRectangle(cornerRadius: 8))
    }

    private func tagPill(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 10))
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(Color.primary.opacity(0.06), in: Capsule())
            .foregroundStyle(.secondary)
    }

    @ViewBuilder
    private func latencyBadge(report: DiagnosticReport?, isTesting: Bool) -> some View {
        if isTesting {
            ProgressView()
                .controlSize(.small)
                .frame(width: 56)
        } else if let report {
            if report.healthy {
                let ms = report.totalLatencyMS
                let color: Color = ms < 150 ? .green : (ms < 350 ? .orange : .red)
                Text("\(ms) ms")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(color)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(color.opacity(0.14), in: Capsule())
                    .frame(minWidth: 58)
            } else {
                Text("不可达")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.red)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.red.opacity(0.14), in: Capsule())
                    .frame(minWidth: 58)
                    .help(report.summary)
            }
        } else {
            Text("-- ms")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.tertiary)
                .frame(minWidth: 58)
        }
    }
}
