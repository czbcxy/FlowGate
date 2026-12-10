import FlowGateCore
import SwiftUI

struct TunnelsView: View {
    @ObservedObject var viewModel: FlowGateViewModel
    @State private var editingTunnel: TunnelConfig?
    @State private var editingChain: TunnelConfig?
    @State private var editingGroup: TunnelGroupConfig?

    private var singleHopTunnels: [TunnelConfig] {
        viewModel.config.tunnels.filter { $0.type != .chain }
    }

    private var chainTunnels: [TunnelConfig] {
        viewModel.config.tunnels.filter { $0.type == .chain }
    }

    private var groups: [TunnelGroupConfig] {
        viewModel.config.tunnelGroups ?? []
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                // Header with adaptive button wrapping
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("出口通道")
                            .font(.title2.bold())
                        Text("管理单跳代理通道、多跳串联链与故障转移 / 最低延迟 / 一致性哈希通道组")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    HStack(spacing: 8) {
                        Button {
                            viewModel.selectedSection = .subscriptions
                        } label: {
                            Label("订阅导入", systemImage: "tray.and.arrow.down")
                        }
                        .buttonStyle(.bordered)

                        Button {
                            editingTunnel = TunnelConfig(
                                id: "tunnel-\(UUID().uuidString.prefix(6).lowercased())",
                                name: "",
                                type: .socks5,
                                address: "127.0.0.1:1080",
                                udpEnabled: false,
                                quicFastReject: true
                            )
                        } label: {
                            Label("新增通道", systemImage: "plus")
                        }
                        .buttonStyle(.borderedProminent)

                        Button {
                            let initialHops = Array(singleHopTunnels.prefix(2).map(\.id))
                            editingChain = TunnelConfig(
                                id: "chain-\(UUID().uuidString.prefix(6).lowercased())",
                                name: "",
                                type: .chain,
                                quicFastReject: true,
                                chain: initialHops
                            )
                        } label: {
                            Label("新增串联链", systemImage: "link")
                        }
                        .buttonStyle(.bordered)
                        .disabled(singleHopTunnels.count < 2)

                        Button {
                            editingGroup = TunnelGroupConfig(
                                id: "group-\(UUID().uuidString.prefix(6).lowercased())",
                                name: "",
                                strategy: .failover,
                                members: singleHopTunnels.first.map { [$0.id] } ?? []
                            )
                        } label: {
                            Label("新增通道组", systemImage: "square.stack.3d.up")
                        }
                        .buttonStyle(.bordered)
                        .disabled(viewModel.config.tunnels.isEmpty)
                    }
                }

                // Section 1: Single-hop Exit Tunnels
                VStack(alignment: .leading, spacing: 10) {
                    Text("单跳出口通道（Shadowsocks / Trojan / VLESS / VMess / SOCKS5 / HTTP(S)）")
                        .font(.headline)
                    if singleHopTunnels.isEmpty {
                        emptyHintCard("尚未添加单跳代理通道，点击右上角「新增通道」即可配置 SOCKS5 或 HTTP/HTTPS 出口。")
                    } else {
                        ForEach(singleHopTunnels) { tunnel in
                            TunnelCardView(
                                title: tunnel.name,
                                badge: tunnel.type.displayName,
                                subtitle: tunnel.address ?? "",
                                tags: tunnelTags(tunnel),
                                report: viewModel.diagnosticReports[tunnel.id],
                                isDiagnosing: viewModel.diagnosingTunnelIDs.contains(tunnel.id),
                                onDiagnose: {
                                    Task { await viewModel.diagnoseTunnel(id: tunnel.id) }
                                },
                                onEdit: { editingTunnel = tunnel },
                                onDelete: {
                                    Task { await viewModel.deleteTunnel(id: tunnel.id) }
                                }
                            )
                        }
                    }
                }

                // Section 2: Multi-hop Chains
                VStack(alignment: .leading, spacing: 10) {
                    Text("通道串联链（多跳代理，支持拖拽调整跳数顺序）")
                        .font(.headline)
                    if chainTunnels.isEmpty {
                        emptyHintCard("至少配置 2 个单跳通道后，可点击「新增串联链」组合任意 N 跳中继链路。")
                    } else {
                        ForEach(chainTunnels) { chain in
                            let hopNames = (chain.chain ?? []).map { viewModel.config.displayName(forTarget: $0) }
                            TunnelCardView(
                                title: chain.name,
                                badge: "串联链 · \((chain.chain ?? []).count) 跳",
                                subtitle: hopNames.joined(separator: "  →  "),
                                tags: chain.quicFastReject ? ["QUIC 快拒回退 TCP"] : [],
                                report: viewModel.diagnosticReports[chain.id],
                                isDiagnosing: viewModel.diagnosingTunnelIDs.contains(chain.id),
                                onDiagnose: {
                                    Task { await viewModel.diagnoseTunnel(id: chain.id) }
                                },
                                onEdit: { editingChain = chain },
                                onDelete: {
                                    Task { await viewModel.deleteTunnel(id: chain.id) }
                                }
                            )
                        }
                    }
                }

                // Section 3: Tunnel Groups
                VStack(alignment: .leading, spacing: 10) {
                    Text("通道组（Failover / Lowest-RTT / eTLD+1 一致性哈希）")
                        .font(.headline)
                    if groups.isEmpty {
                        emptyHintCard("可将多个出口通道编组，按故障转移、最低延迟优选或 eTLD+1 一致性哈希智能调度。")
                    } else {
                        ForEach(groups) { group in
                            let memberNames = group.members.map { viewModel.config.displayName(forTarget: $0) }
                            TunnelCardView(
                                title: group.name,
                                badge: group.strategy.displayName,
                                subtitle: "成员：\(memberNames.joined(separator: " · "))",
                                tags: [
                                    "探测间隔 \(group.probeIntervalSec)s",
                                    "熔断阈值 \(group.failThreshold) 次",
                                ],
                                report: viewModel.diagnosticReports[group.id],
                                isDiagnosing: viewModel.diagnosingTunnelIDs.contains(group.id),
                                onDiagnose: {
                                    Task { await viewModel.diagnoseTunnel(id: group.id, probeTarget: group.probeTarget ?? "1.1.1.1:443") }
                                },
                                onEdit: { editingGroup = group },
                                onDelete: {
                                    Task { await viewModel.deleteTunnelGroup(id: group.id) }
                                }
                            )
                        }
                    }
                }
            }
            .padding(20)
        }
        .sheet(item: $editingTunnel) { tunnel in
            TunnelEditorSheet(
                tunnel: tunnel,
                onSave: { saved in
                    editingTunnel = nil
                    Task { await viewModel.upsertTunnel(saved) }
                },
                onCancel: { editingTunnel = nil }
            )
        }
        .sheet(item: $editingChain) { chain in
            ChainEditorSheet(
                chain: chain,
                availableHops: singleHopTunnels,
                onSave: { saved in
                    editingChain = nil
                    Task { await viewModel.upsertTunnel(saved) }
                },
                onCancel: { editingChain = nil }
            )
        }
        .sheet(item: $editingGroup) { group in
            TunnelGroupEditorSheet(
                group: group,
                availableMembers: viewModel.config.tunnels,
                onSave: { saved in
                    editingGroup = nil
                    Task { await viewModel.upsertTunnelGroup(saved) }
                },
                onCancel: { editingGroup = nil }
            )
        }
    }

    private func tunnelTags(_ tunnel: TunnelConfig) -> [String] {
        var tags: [String] = []
        if let cipher = tunnel.cipher, !cipher.isEmpty { tags.append(cipher) }
        if tunnel.username?.isEmpty == false { tags.append("已配置认证") }
        if tunnel.tls?.enabled == true || tunnel.type == .https || tunnel.type == .trojan { tags.append("TLS") }
        if tunnel.transport?.type.lowercased() == "ws" { tags.append("WebSocket") }
        if tunnel.udpEnabled { tags.append("UDP 转发") }
        if tunnel.quicFastReject && !tunnel.udpEnabled { tags.append("QUIC 快拒回退 TCP") }
        if tunnel.subscriptionID != nil { tags.append("订阅节点") }
        return tags
    }

    private func emptyHintCard(_ text: String) -> some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(.secondary)
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
    }
}

// MARK: - Tunnel Card + 4-Stage Diagnostic Bar

struct TunnelCardView: View {
    let title: String
    let badge: String
    let subtitle: String
    let tags: [String]
    let report: DiagnosticReport?
    let isDiagnosing: Bool
    let onDiagnose: () -> Void
    let onEdit: () -> Void
    let onDelete: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(title)
                            .font(.headline)
                        Text(badge)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.accentColor.opacity(0.14), in: Capsule())
                            .foregroundStyle(Color.accentColor)
                    }
                    Text(subtitle)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Button(action: onDiagnose) {
                    if isDiagnosing {
                        HStack(spacing: 5) {
                            ProgressView()
                                .controlSize(.small)
                            Text("体检中")
                        }
                    } else {
                        Label("一键体检", systemImage: "stethoscope")
                    }
                }
                .buttonStyle(.bordered)
                .disabled(isDiagnosing)

                Button(action: onEdit) {
                    Image(systemName: "pencil")
                }
                .buttonStyle(.borderless)

                Button(role: .destructive, action: onDelete) {
                    Image(systemName: "trash")
                }
                .buttonStyle(.borderless)
            }

            if !tags.isEmpty {
                HStack(spacing: 6) {
                    ForEach(tags, id: \.self) { tag in
                        Text(tag)
                            .font(.caption2)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.primary.opacity(0.06), in: Capsule())
                            .foregroundStyle(.secondary)
                    }
                }
            }

            if let report {
                DiagnosticStageBar(report: report)
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }
}

/// Renders the 4-stage `DNS ✓ → TCP ✓ → 认证/TLS ✓ → 出口 ✓` diagnostic pipeline bar.
struct DiagnosticStageBar: View {
    let report: DiagnosticReport

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                ForEach(Array(report.stages.enumerated()), id: \.element.id) { idx, stage in
                    HStack(spacing: 4) {
                        Image(systemName: iconForStatus(stage.status))
                            .font(.caption.bold())
                            .foregroundStyle(colorForStatus(stage.status))
                        Text(shortLabel(for: stage))
                            .font(.caption.weight(.medium))
                        if stage.status == "ok" {
                            Text("\(stage.latencyMS)ms")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(colorForStatus(stage.status).opacity(0.11), in: Capsule())

                    if idx < report.stages.count - 1 {
                        Image(systemName: "arrow.right")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }
                Spacer()
                Text(report.healthy ? "总耗时 \(report.totalLatencyMS)ms" : "体检异常")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(report.healthy ? .green : .red)
            }

            Text(report.summary)
                .font(.caption2)
                .foregroundStyle(report.healthy ? Color.secondary : Color.red)
        }
        .padding(10)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8))
    }

    private func shortLabel(for stage: DiagnosticStage) -> String {
        switch stage.key {
        case "dns": return "DNS"
        case "tcp": return "TCP"
        case "auth": return "认证/TLS"
        case "egress": return "出口"
        default: return stage.name
        }
    }

    private func iconForStatus(_ status: String) -> String {
        switch status {
        case "ok": return "checkmark.circle.fill"
        case "failed": return "xmark.circle.fill"
        default: return "minus.circle"
        }
    }

    private func colorForStatus(_ status: String) -> Color {
        switch status {
        case "ok": return .green
        case "failed": return .red
        default: return .secondary
        }
    }
}

// MARK: - Single-hop Tunnel Editor

private struct TunnelEditorSheet: View {
    let onSave: (TunnelConfig) -> Void
    let onCancel: () -> Void

    @State private var id: String
    @State private var name: String
    @State private var type: TunnelType
    @State private var address: String
    @State private var username: String
    @State private var password: String
    @State private var cipher: String
    @State private var uuid: String
    @State private var tlsEnabled: Bool
    @State private var tlsServerName: String
    @State private var tlsInsecure: Bool
    @State private var wsEnabled: Bool
    @State private var wsPath: String
    @State private var wsHost: String
    @State private var udpEnabled: Bool
    @State private var quicFastReject: Bool
    @State private var dialTimeoutMS: Int
    private let subscriptionID: String?

    init(tunnel: TunnelConfig, onSave: @escaping (TunnelConfig) -> Void, onCancel: @escaping () -> Void) {
        self.onSave = onSave
        self.onCancel = onCancel
        self.subscriptionID = tunnel.subscriptionID
        _id = State(initialValue: tunnel.id)
        _name = State(initialValue: tunnel.name)
        _type = State(initialValue: TunnelType.singleHopCases.contains(tunnel.type) ? tunnel.type : .socks5)
        _address = State(initialValue: tunnel.address ?? "127.0.0.1:1080")
        _username = State(initialValue: tunnel.username ?? "")
        _password = State(initialValue: tunnel.password ?? "")
        _cipher = State(initialValue: tunnel.cipher ?? (tunnel.type == .vmess ? "aes-128-gcm" : "aes-256-gcm"))
        _uuid = State(initialValue: tunnel.uuid ?? "")
        _tlsEnabled = State(initialValue: tunnel.tls?.enabled ?? (tunnel.type == .https || tunnel.type == .trojan))
        _tlsServerName = State(initialValue: tunnel.tls?.serverName ?? "")
        _tlsInsecure = State(initialValue: tunnel.tls?.insecureSkipVerify ?? false)
        _wsEnabled = State(initialValue: tunnel.transport?.type.lowercased() == "ws")
        _wsPath = State(initialValue: tunnel.transport?.path ?? "/")
        _wsHost = State(initialValue: tunnel.transport?.host ?? "")
        _udpEnabled = State(initialValue: tunnel.udpEnabled)
        _quicFastReject = State(initialValue: tunnel.quicFastReject)
        _dialTimeoutMS = State(initialValue: tunnel.dialTimeoutMS)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("编辑出口通道")
                .font(.title3.bold())

            Form {
                TextField("通道名称", text: $name)
                Picker("协议类型", selection: $type) {
                    ForEach(TunnelType.singleHopCases) { t in
                        Text(t.displayName).tag(t)
                    }
                }
                TextField("服务器地址 (host:port)", text: $address)

                if type == .shadowsocks {
                    Picker("AEAD 加密方式", selection: $cipher) {
                        Text("aes-256-gcm").tag("aes-256-gcm")
                        Text("aes-128-gcm").tag("aes-128-gcm")
                        Text("chacha20-poly1305").tag("chacha20-poly1305")
                    }
                    SecureField("密码", text: $password)
                } else if type == .trojan {
                    SecureField("Trojan 密码", text: $password)
                } else if type == .vless || type == .vmess {
                    TextField("UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)", text: $uuid)
                    if type == .vmess {
                        Picker("AEAD 加密方式", selection: $cipher) {
                            Text("aes-128-gcm").tag("aes-128-gcm")
                            Text("chacha20-poly1305").tag("chacha20-poly1305")
                            Text("none").tag("none")
                        }
                    }
                } else {
                    TextField("用户名（可选）", text: $username)
                    SecureField("密码（可选）", text: $password)
                }

                if type == .https || type == .http || type == .trojan || type == .vless || type == .vmess {
                    if type != .trojan && type != .https {
                        Toggle("启用 TLS 传输", isOn: $tlsEnabled)
                    }
                    if tlsEnabled || type == .https || type == .trojan {
                        TextField("TLS ServerName / SNI（可选）", text: $tlsServerName)
                        Toggle("跳过 TLS 证书校验（仅自签名测试环境）", isOn: $tlsInsecure)
                    }
                }

                if type == .trojan || type == .vless || type == .vmess {
                    Toggle("启用 WebSocket (WS) 传输", isOn: $wsEnabled)
                    if wsEnabled {
                        TextField("WS Path（例如 /ws）", text: $wsPath)
                        TextField("WS Host（可选）", text: $wsHost)
                    }
                }

                if type == .socks5 || type == .shadowsocks || type == .trojan || type == .vless {
                    Toggle("启用 UDP 转发", isOn: $udpEnabled)
                }
                Toggle("非 UDP 通道对 UDP/443 (QUIC) 快拒以平滑回退 TCP", isOn: $quicFastReject)
                Stepper("连接超时：\(dialTimeoutMS) ms", value: $dialTimeoutMS, in: 500...30000, step: 500)
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("取消", action: onCancel)
                Button("保存通道") {
                    let needsTLS = tlsEnabled || type == .https || type == .trojan
                    let tlsCfg: TLSConfig? = needsTLS
                        ? TLSConfig(
                            enabled: true,
                            serverName: tlsServerName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : tlsServerName.trimmingCharacters(in: .whitespacesAndNewlines),
                            insecureSkipVerify: tlsInsecure
                        )
                        : nil
                    let trCfg: TransportConfig? = (wsEnabled && (type == .trojan || type == .vless || type == .vmess))
                        ? TransportConfig(
                            type: "ws",
                            path: wsPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "/" : wsPath.trimmingCharacters(in: .whitespacesAndNewlines),
                            host: wsHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : wsHost.trimmingCharacters(in: .whitespacesAndNewlines)
                        )
                        : nil
                    let supportsUDP = type == .socks5 || type == .shadowsocks || type == .trojan || type == .vless
                    let saved = TunnelConfig(
                        id: id,
                        name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                        type: type,
                        address: address.trimmingCharacters(in: .whitespacesAndNewlines),
                        username: username.isEmpty ? nil : username,
                        password: password.isEmpty ? nil : password,
                        cipher: (type == .shadowsocks || type == .vmess) ? cipher : nil,
                        uuid: (type == .vless || type == .vmess) ? uuid.trimmingCharacters(in: .whitespacesAndNewlines) : nil,
                        tls: tlsCfg,
                        transport: trCfg,
                        udpEnabled: supportsUDP ? udpEnabled : false,
                        quicFastReject: quicFastReject,
                        chain: nil,
                        dialTimeoutMS: dialTimeoutMS,
                        subscriptionID: subscriptionID
                    )
                    onSave(saved)
                }
                .buttonStyle(.borderedProminent)
                .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(18)
        .frame(width: 520, height: 560)
    }
}

// MARK: - Multi-Hop Chain Editor (Drag-and-drop hop ordering)

private struct ChainEditorSheet: View {
    let availableHops: [TunnelConfig]
    let onSave: (TunnelConfig) -> Void
    let onCancel: () -> Void

    @State private var id: String
    @State private var name: String
    @State private var hops: [String]
    @State private var selectedHopToAdd: String
    @State private var quicFastReject: Bool

    init(
        chain: TunnelConfig,
        availableHops: [TunnelConfig],
        onSave: @escaping (TunnelConfig) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.availableHops = availableHops
        self.onSave = onSave
        self.onCancel = onCancel
        _id = State(initialValue: chain.id)
        _name = State(initialValue: chain.name)
        _hops = State(initialValue: chain.chain ?? [])
        _selectedHopToAdd = State(initialValue: availableHops.first?.id ?? "")
        _quicFastReject = State(initialValue: chain.quicFastReject)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("编辑多跳串联链")
                .font(.title3.bold())
            TextField("串联链名称（例如：跳板 → 公司出口）", text: $name)
                .textFieldStyle(.roundedBorder)

            HStack {
                Picker("追加一跳", selection: $selectedHopToAdd) {
                    ForEach(availableHops) { h in
                        Text("\(h.name) (\(h.type.displayName))").tag(h.id)
                    }
                }
                Button("添加到链路") {
                    if !selectedHopToAdd.isEmpty && !hops.contains(selectedHopToAdd) {
                        hops.append(selectedHopToAdd)
                    }
                }
                .disabled(selectedHopToAdd.isEmpty || hops.contains(selectedHopToAdd))
            }

            Text("链路跳数顺序（可上下拖拽排序，至少 2 跳）：")
                .font(.caption)
                .foregroundStyle(.secondary)

            List {
                ForEach(Array(hops.enumerated()), id: \.element) { idx, hopID in
                    HStack {
                        Text("第 \(idx + 1) 跳")
                            .font(.caption.monospacedDigit().bold())
                            .foregroundStyle(.secondary)
                            .frame(width: 48, alignment: .leading)
                        Text(availableHops.first(where: { $0.id == hopID })?.name ?? hopID)
                            .font(.callout.weight(.medium))
                        Spacer()
                        Button(role: .destructive) {
                            hops.removeAll { $0 == hopID }
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                        .buttonStyle(.borderless)
                    }
                }
                .onMove { src, dst in
                    hops.move(fromOffsets: src, toOffset: dst)
                }
            }
            .frame(height: 170)

            Toggle("QUIC (UDP/443) 快拒回退 TCP", isOn: $quicFastReject)

            HStack {
                Spacer()
                Button("取消", action: onCancel)
                Button("保存串联链") {
                    let saved = TunnelConfig(
                        id: id,
                        name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                        type: .chain,
                        udpEnabled: false,
                        quicFastReject: quicFastReject,
                        chain: hops
                    )
                    onSave(saved)
                }
                .buttonStyle(.borderedProminent)
                .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || hops.count < 2)
            }
        }
        .padding(18)
        .frame(width: 500, height: 460)
    }
}

// MARK: - Tunnel Group Editor

private struct TunnelGroupEditorSheet: View {
    let availableMembers: [TunnelConfig]
    let onSave: (TunnelGroupConfig) -> Void
    let onCancel: () -> Void

    @State private var id: String
    @State private var name: String
    @State private var strategy: GroupStrategy
    @State private var selectedMembers: [String]
    @State private var probeTarget: String
    @State private var probeIntervalSec: Int
    @State private var failThreshold: Int
    @State private var cooldownSec: Int

    init(
        group: TunnelGroupConfig,
        availableMembers: [TunnelConfig],
        onSave: @escaping (TunnelGroupConfig) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.availableMembers = availableMembers
        self.onSave = onSave
        self.onCancel = onCancel
        _id = State(initialValue: group.id)
        _name = State(initialValue: group.name)
        _strategy = State(initialValue: group.strategy)
        _selectedMembers = State(initialValue: group.members)
        _probeTarget = State(initialValue: group.probeTarget ?? "1.1.1.1:443")
        _probeIntervalSec = State(initialValue: group.probeIntervalSec)
        _failThreshold = State(initialValue: group.failThreshold)
        _cooldownSec = State(initialValue: group.cooldownSec)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("编辑通道组")
                .font(.title3.bold())

            Form {
                TextField("通道组名称", text: $name)
                Picker("调度策略", selection: $strategy) {
                    ForEach(GroupStrategy.allCases) { s in
                        Text(s.displayName).tag(s)
                    }
                }
                TextField("健康探测目标 (host:port)", text: $probeTarget)
                Stepper("探测周期：\(probeIntervalSec) 秒", value: $probeIntervalSec, in: 5...600, step: 5)
                Stepper("熔断失败阈值：\(failThreshold) 次", value: $failThreshold, in: 1...10)
                Stepper("熔断冷却恢复：\(cooldownSec) 秒", value: $cooldownSec, in: 5...600, step: 5)

                Section("勾选成员通道（至少 1 个）") {
                    ForEach(availableMembers) { m in
                        Toggle(isOn: Binding(
                            get: { selectedMembers.contains(m.id) },
                            set: { on in
                                if on {
                                    if !selectedMembers.contains(m.id) { selectedMembers.append(m.id) }
                                } else {
                                    selectedMembers.removeAll { $0 == m.id }
                                }
                            }
                        )) {
                            Text("\(m.name) (\(m.type.displayName))")
                        }
                    }
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("取消", action: onCancel)
                Button("保存通道组") {
                    let saved = TunnelGroupConfig(
                        id: id,
                        name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                        strategy: strategy,
                        members: selectedMembers,
                        probeTarget: probeTarget.trimmingCharacters(in: .whitespacesAndNewlines),
                        probeIntervalSec: probeIntervalSec,
                        failThreshold: failThreshold,
                        cooldownSec: cooldownSec
                    )
                    onSave(saved)
                }
                .buttonStyle(.borderedProminent)
                .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || selectedMembers.isEmpty)
            }
        }
        .padding(18)
        .frame(width: 500, height: 520)
    }
}
