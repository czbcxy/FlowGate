import AppKit
import FlowGateCore
import SwiftUI

/// Collapsible 1Hz Live Flow Timeline docked at the bottom of the main window,
/// paired with an expandable right-side "为什么走这条线" inspector.
struct LiveFlowTimelineView: View {
    @ObservedObject var viewModel: FlowGateViewModel

    var body: some View {
        VStack(spacing: 0) {
            // Header bar (always visible)
            HStack(spacing: 10) {
                Button {
                    withAnimation(.easeInOut(duration: 0.2)) {
                        viewModel.timelineExpanded.toggle()
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: viewModel.timelineExpanded ? "chevron.down" : "chevron.up")
                            .font(.caption.bold())
                        Image(systemName: "waveform.path.ecg.rectangle")
                            .foregroundStyle(Color.accentColor)
                        Text("实时流向时间线")
                            .font(.subheadline.weight(.semibold))
                    }
                }
                .buttonStyle(.plain)

                Text("\(viewModel.status.traffic.activeConns) 活跃 / 共 \(viewModel.connections.count) 条")
                    .font(.caption.monospacedDigit())
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.primary.opacity(0.06), in: Capsule())

                if viewModel.timelineExpanded {
                    HStack(spacing: 4) {
                        Image(systemName: "magnifyingglass")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        TextField("过滤 App、域名或通道...", text: $viewModel.connectionSearchText)
                            .textFieldStyle(.plain)
                            .font(.caption)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .frame(maxWidth: 220)
                    .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))

                    Toggle("含近期已关闭", isOn: $viewModel.includeClosedConnections)
                        .toggleStyle(.checkbox)
                        .font(.caption)
                }

                Spacer()

                Text("↑ \(FlowGateFormat.rate(viewModel.status.traffic.txBytesPerSec))   ↓ \(FlowGateFormat.rate(viewModel.status.traffic.rxBytesPerSec))")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)

                if viewModel.status.traffic.activeConns > 0 {
                    Button(role: .destructive) {
                        Task { await viewModel.disconnectAllConnections() }
                    } label: {
                        Text("全部断开")
                            .font(.caption)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(Color(nsColor: .controlBackgroundColor))

            if viewModel.timelineExpanded {
                Divider()
                HSplitView {
                    connectionListPane
                        .frame(minWidth: 420)
                    if let selected = viewModel.selectedConnection {
                        ConnectionWhyInspector(
                            connection: selected,
                            config: viewModel.config,
                            onDisconnect: {
                                Task { await viewModel.disconnectConnection(id: selected.id) }
                            },
                            onCreatePolicy: {
                                viewModel.openNewPolicyFromConnection(selected)
                            },
                            onClose: {
                                viewModel.selectedConnectionID = nil
                            }
                        )
                        .frame(minWidth: 310, idealWidth: 360, maxWidth: 460)
                    }
                }
                .frame(height: 225)
            }
        }
    }

    private var connectionListPane: some View {
        Group {
            if viewModel.filteredConnections.isEmpty {
                VStack(spacing: 6) {
                    Text("暂无匹配的网络流记录")
                        .font(.callout.weight(.medium))
                        .foregroundStyle(.secondary)
                    Text("当应用流量经过本地混合网关或 utun 虚拟网卡时，将按 1Hz 实时呈现在此；点击任意流即可查看「为什么走这条线」。")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(viewModel.filteredConnections, selection: $viewModel.selectedConnectionID) { conn in
                    ConnectionTimelineRow(
                        connection: conn,
                        targetLabel: viewModel.config.displayName(forTarget: conn.target)
                    )
                    .tag(conn.id)
                }
                .listStyle(.plain)
            }
        }
    }
}

private struct ConnectionTimelineRow: View {
    let connection: ConnectionSnapshot
    let targetLabel: String

    var body: some View {
        HStack(spacing: 10) {
            Circle()
                .fill(statusColor)
                .frame(width: 7, height: 7)

            // App / process identity
            HStack(spacing: 6) {
                Image(nsImage: iconForProcess(connection.process))
                    .resizable()
                    .frame(width: 18, height: 18)
                Text(connection.process?.displayTitle ?? "未知进程")
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
            }
            .frame(width: 120, alignment: .leading)

            // Destination + Fake-IP / SNI provenance badge
            HStack(spacing: 5) {
                Text(connection.displayDestination)
                    .font(.caption.monospaced())
                    .lineLimit(1)
                if connection.explain.domainSource != "none" {
                    Text(connection.explain.domainSourceBadge)
                        .font(.system(size: 9, weight: .semibold))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.blue.opacity(0.12), in: Capsule())
                        .foregroundStyle(.blue)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            // Matched policy
            Text(connection.matchedPolicyName ?? "默认出口")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .frame(width: 110, alignment: .leading)

            // Exit tunnel pill
            Text(targetLabel)
                .font(.caption2.weight(.semibold))
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(targetColor.opacity(0.14), in: Capsule())
                .foregroundStyle(targetColor)

            // Duration & Traffic
            Text("\(connection.durationText) · ↑\(FlowGateFormat.bytes(connection.txBytes)) ↓\(FlowGateFormat.bytes(connection.rxBytes))")
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.secondary)
                .frame(width: 165, alignment: .trailing)
        }
        .padding(.vertical, 2)
    }

    private var statusColor: Color {
        switch connection.status {
        case "active": return .green
        case "rejected": return .red
        case "error": return .orange
        default: return .secondary
        }
    }

    private var targetColor: Color {
        if connection.target == "DIRECT" { return .green }
        if connection.target == "REJECT" { return .red }
        return .blue
    }

    private func iconForProcess(_ proc: ProcessInfoSnapshot?) -> NSImage {
        if let path = proc?.path, !path.isEmpty {
            if let range = path.range(of: ".app") {
                let appPath = String(path[..<range.upperBound])
                if FileManager.default.fileExists(atPath: appPath) {
                    return NSWorkspace.shared.icon(forFile: appPath)
                }
            }
            if FileManager.default.fileExists(atPath: path) {
                return NSWorkspace.shared.icon(forFile: path)
            }
        }
        return NSWorkspace.shared.icon(for: .executable)
    }
}

/// Right-side "为什么走这条线" live explanation inspector with Disconnect & Create Policy actions.
private struct ConnectionWhyInspector: View {
    let connection: ConnectionSnapshot
    let config: FlowGateConfig
    let onDisconnect: () -> Void
    let onCreatePolicy: () -> Void
    let onClose: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("为什么走这条线", systemImage: "questionmark.circle.fill")
                        .font(.subheadline.bold())
                    Spacer()
                    Button(action: onClose) {
                        Image(systemName: "xmark")
                            .font(.caption)
                    }
                    .buttonStyle(.plain)
                }

                // Quick actions
                HStack(spacing: 8) {
                    if connection.isActive {
                        Button(role: .destructive, action: onDisconnect) {
                            Label("断开此连接", systemImage: "xmark.octagon")
                                .font(.caption)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    Button(action: onCreatePolicy) {
                        Label("为该 App/域名新建策略", systemImage: "plus.circle")
                            .font(.caption)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                // Flow summary
                VStack(alignment: .leading, spacing: 4) {
                    Text("目标：\(connection.displayDestination) (\(connection.protocolName.uppercased()))")
                        .font(.caption.monospaced())
                    if let proc = connection.process {
                        Text("发起进程：\(proc.displayTitle) (PID \(proc.pid))")
                            .font(.caption)
                        if let ancestors = proc.ancestors, !ancestors.isEmpty {
                            let chain = ancestors.map { $0.bundleName ?? $0.name }.joined(separator: " ← ")
                            Text("祖先链：\(chain)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    if let err = connection.error, !err.isEmpty {
                        Text("错误信息：\(err)")
                            .font(.caption2)
                            .foregroundStyle(.red)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))

                // Full Explain decision trace
                ExplainTraceView(result: connection.explain, config: config)
            }
            .padding(12)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }
}
