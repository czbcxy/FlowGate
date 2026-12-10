import FlowGateCore
import SwiftUI

struct SubscriptionsView: View {
    @ObservedObject var viewModel: FlowGateViewModel

    @State private var importInput: String = ""
    @State private var customName: String = ""
    @State private var selectedStrategy: GroupStrategy = .lowestRTT
    @State private var setAsDefaultOnImport: Bool = true
    @State private var expandedSubscriptionIDs: Set<String> = []
    @State private var showUnsupportedForIDs: Set<String> = []

    private var subscriptions: [SubscriptionConfig] {
        viewModel.config.subscriptions ?? []
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                headerBar
                quickImportCard
                if viewModel.hasProbedLocalProxies || viewModel.isProbingLocalProxies {
                    localProxyDiscoveryCard
                }
                subscriptionsSection
            }
            .padding(20)
        }
    }

    // MARK: - Header

    private var headerBar: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("订阅与一键导入")
                    .font(.title2.bold())
                Text("支持 Base64 节点列表、YAML 配置文件（proxies:）与 Shadowsocks / Trojan / VLESS / VMess 洁净室直连")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if !subscriptions.isEmpty {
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
                        Label("全部节点测速", systemImage: "speedometer")
                    }
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isBatchDiagnosing || !viewModel.isEngineConnected)
            }
        }
    }

    // MARK: - Top One-Click Import Bar

    private var quickImportCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "link.badge.plus")
                    .foregroundStyle(Color.accentColor)
                Text("一键导入订阅或分享链接")
                    .font(.headline)
                Spacer()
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
                .disabled(!viewModel.isEngineConnected)
                .help("选择 .yaml / .yml / .txt / .list 节点配置文件，内容将填入下方文本框")
                Button {
                    Task { await viewModel.probeLocalProxies() }
                } label: {
                    if viewModel.isProbingLocalProxies {
                        HStack(spacing: 5) {
                            ProgressView().controlSize(.small)
                            Text("正在探测本地端口...")
                        }
                    } else {
                        Label("从本地代理端口导入", systemImage: "antenna.radiowaves.left.and.right")
                    }
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isProbingLocalProxies || !viewModel.isEngineConnected)
                .help("自动扫描本机 7890 / 7897 / 1080 / 10808 等常见代理端口并一键接入")
            }

            HStack(alignment: .top, spacing: 10) {
                TextField(
                    "粘贴订阅链接或节点分享链接，或点右上角「从文件导入」选择 .yaml/.txt 配置文件",
                    text: $importInput,
                    axis: .vertical
                )
                .textFieldStyle(.roundedBorder)
                .lineLimit(1...4)
                .font(.callout.monospaced())

                Button {
                    Task {
                        let ok = await viewModel.importSubscription(
                            input: importInput,
                            name: customName,
                            strategy: selectedStrategy,
                            setAsDefault: setAsDefaultOnImport
                        )
                        if ok {
                            importInput = ""
                            customName = ""
                            setAsDefaultOnImport = true
                            if let newest = viewModel.config.subscriptions?.last {
                                expandedSubscriptionIDs.insert(newest.id)
                            }
                        }
                    }
                } label: {
                    if viewModel.isImportingSubscription {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text("导入中")
                        }
                        .frame(minWidth: 88)
                    } else {
                        Label("一键导入", systemImage: "square.and.arrow.down")
                            .frame(minWidth: 88)
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    viewModel.isImportingSubscription
                        || !viewModel.isEngineConnected
                        || importInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }

            ViewThatFits(in: .horizontal) {
                importOptionsRow
                VStack(alignment: .leading, spacing: 8) {
                    importOptionsRowCompactTop
                    importOptionsRowCompactBottom
                }
            }
        }
        .padding(16)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private var importOptionsRow: some View {
        HStack(spacing: 14) {
            TextField("自定义名称（可选）", text: $customName)
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: 200)

            Picker("优选策略", selection: $selectedStrategy) {
                Text("最低延迟优选").tag(GroupStrategy.lowestRTT)
                Text("主备故障转移").tag(GroupStrategy.failover)
            }
            .pickerStyle(.segmented)
            .frame(maxWidth: 220)

            Toggle("导入后设为默认出口组", isOn: $setAsDefaultOnImport)
                .toggleStyle(.checkbox)
                .font(.caption)

            Spacer()
        }
    }

    private var importOptionsRowCompactTop: some View {
        HStack(spacing: 10) {
            TextField("自定义名称（可选）", text: $customName)
                .textFieldStyle(.roundedBorder)
            Picker("优选策略", selection: $selectedStrategy) {
                Text("最低延迟").tag(GroupStrategy.lowestRTT)
                Text("故障转移").tag(GroupStrategy.failover)
            }
            .pickerStyle(.segmented)
            .frame(maxWidth: 180)
        }
    }

    private var importOptionsRowCompactBottom: some View {
        Toggle("导入后设为默认自动优选组", isOn: $setAsDefaultOnImport)
            .toggleStyle(.checkbox)
            .font(.caption)
    }

    // MARK: - Local Proxy Discovery Bar

    private var localProxyDiscoveryCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("本机代理端口探测结果", systemImage: "desktopcomputer")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Button("重新扫描") {
                    Task { await viewModel.probeLocalProxies() }
                }
                .buttonStyle(.link)
                .font(.caption)
                .disabled(viewModel.isProbingLocalProxies)
            }

            if viewModel.isProbingLocalProxies {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("正在扫描常见本地代理端口（7890 / 7897 / 1080 / 10808 / 6152 等）...")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            } else if viewModel.detectedLocalProxies.isEmpty {
                Text("未发现其他运行中的本地代理端口。您可直接粘贴订阅链接由 FlowGate 洁净室核心直连。")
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
                        Button("一键接入") {
                            Task { await viewModel.importLocalProxyCandidate(cand, setAsDefault: false) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button("接入并设为默认") {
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
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.green.opacity(0.25), lineWidth: 1)
        )
    }

    // MARK: - Subscription Cards Grid & Expanded Nodes

    private var subscriptionsSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("已配置订阅（\(subscriptions.count)）")
                    .font(.headline)
                Spacer()
                if !subscriptions.isEmpty {
                    Text("当前默认出口：\(viewModel.config.displayName(forTarget: viewModel.config.defaultTarget))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if subscriptions.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Text("尚未导入任何订阅服务")
                        .font(.callout.weight(.medium))
                    Text("在上方粘贴订阅链接（支持 Base64 URI 与 YAML proxies: 格式），或点击「从文件导入」选择 .yaml/.txt 配置文件，即可自动导入全部 Shadowsocks / Trojan / VLESS / VMess 节点并生成「订阅优选」最低延迟通道组。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(18)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
            } else {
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

                // Expanded node drawers rendered cleanly at full width below the card grid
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
}

// MARK: - Subscription Card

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

// MARK: - Expanded Subscription Nodes Drawer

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
