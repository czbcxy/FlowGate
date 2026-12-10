import FlowGateCore
import SwiftUI

struct OverviewView: View {
    @ObservedObject var viewModel: FlowGateViewModel

    private let kpiColumns = [
        GridItem(.adaptive(minimum: 165, maximum: 260), spacing: 12),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                headerSection
                gearControlCard
                if viewModel.status.mode == .localGateway {
                    systemProxyCard
                }
                telemetryCardsSection
                rateHistoryCard
                bottomGridSection
            }
            .padding(20)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var headerSection: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("概览")
                    .font(.largeTitle.bold())
                Text("双挡分流引擎状态、实时吞吐与常用快捷入口")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                Task {
                    if viewModel.isEngineConnected {
                        await viewModel.stopEngine()
                    } else {
                        await viewModel.connectOrStartEngine()
                    }
                }
            } label: {
                Label(
                    viewModel.isEngineConnected ? "停止引擎" : "启动引擎",
                    systemImage: viewModel.isEngineConnected ? "stop.fill" : "play.fill"
                )
            }
            .buttonStyle(.borderedProminent)
            .tint(viewModel.isEngineConnected ? .orange : .accentColor)
            .disabled(viewModel.isConnectingEngine)
        }
    }

    private var gearControlCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("运行挡位切换", systemImage: "dial.high.fill")
                    .font(.headline)
                Spacer()
                if let uplink = viewModel.status.primaryUplink, !uplink.isEmpty {
                    Label("物理上联 \(uplink)", systemImage: "network")
                        .font(.caption.monospaced())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Color.primary.opacity(0.06), in: Capsule())
                }
            }

            HStack(spacing: 12) {
                GearOptionCard(
                    title: "本地混合网关 (免密码)",
                    subtitle: "用户态 HTTP CONNECT + SOCKS5 混合监听，零 root 权限，即开即用。",
                    detail: viewModel.status.gatewayAddr ?? viewModel.config.engine.localGateway.listenAddr,
                    icon: "lock.open.desktopcomputer",
                    selected: viewModel.status.mode == .localGateway,
                    accent: .blue
                ) {
                    Task { await viewModel.switchGear(to: .localGateway) }
                }

                GearOptionCard(
                    title: "TUN 全局接管 (TCP+UDP)",
                    subtitle: "macOS utun + gVisor 用户态协议栈，透明接管终端/IDE/CLI 及 UDP 流量。",
                    detail: viewModel.status.utunInterface?.isEmpty == false
                        ? "虚拟网卡 \(viewModel.status.utunInterface!)"
                        : (viewModel.helperStatus == .installedRunning ? "提权 Helper 已就绪" : "需在设置中安装一次 Helper"),
                    icon: "shield.lefthalf.filled.badge.checkmark",
                    selected: viewModel.status.mode == .utunTun,
                    accent: .teal
                ) {
                    Task { await viewModel.switchGear(to: .utunTun) }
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

    private var systemProxyCard: some View {
        HStack(spacing: 14) {
            Image(systemName: viewModel.systemProxyEnabled ? "checkmark.shield.fill" : "globe")
                .font(.title2)
                .foregroundStyle(viewModel.systemProxyEnabled ? Color.green : Color.secondary)
                .frame(width: 34)

            VStack(alignment: .leading, spacing: 3) {
                Text("系统代理一键接管（HTTP / HTTPS / SOCKS）")
                    .font(.headline)
                Text("将 macOS 活跃网络服务的系统代理指向 \(viewModel.status.gatewayAddr ?? viewModel.config.engine.localGateway.listenAddr)。停止引擎或退出 FlowGate 时自动原子恢复原设置。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Toggle("", isOn: Binding(
                get: { viewModel.systemProxyEnabled },
                set: { viewModel.setSystemProxy(enabled: $0) }
            ))
            .toggleStyle(.switch)
            .labelsHidden()
            .disabled(!viewModel.isEngineConnected)
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(viewModel.systemProxyEnabled ? Color.green.opacity(0.45) : Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private var telemetryCardsSection: some View {
        LazyVGrid(columns: kpiColumns, spacing: 12) {
            TelemetryKPICard(
                title: "实时上传",
                value: FlowGateFormat.rate(viewModel.status.traffic.txBytesPerSec),
                footnote: "累计 \(FlowGateFormat.bytes(viewModel.status.traffic.totalTxBytes))",
                icon: "arrow.up.circle.fill",
                tint: .blue
            )
            TelemetryKPICard(
                title: "实时下载",
                value: FlowGateFormat.rate(viewModel.status.traffic.rxBytesPerSec),
                footnote: "累计 \(FlowGateFormat.bytes(viewModel.status.traffic.totalRxBytes))",
                icon: "arrow.down.circle.fill",
                tint: .green
            )
            TelemetryKPICard(
                title: "活跃连接流",
                value: "\(viewModel.status.traffic.activeConns)",
                footnote: "策略 \(viewModel.status.policyCount) · 通道 \(viewModel.status.tunnelCount)",
                icon: "waveform.path.ecg",
                tint: .purple
            )
            TelemetryKPICard(
                title: "Fake-IP 映射",
                value: "\(viewModel.status.fakeIPActive)",
                footnote: viewModel.config.dns.fakeIP.enabled ? viewModel.config.dns.fakeIP.cidr : "已关闭",
                icon: "cube.transparent.fill",
                tint: .orange
            )
        }
    }

    private var rateHistoryCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("实时速率曲线（最近 60 秒）", systemImage: "chart.xyaxis.line")
                    .font(.headline)
                Spacer()
                HStack(spacing: 12) {
                    Label("上传", systemImage: "circle.fill")
                        .font(.caption)
                        .foregroundStyle(.blue)
                    Label("下载", systemImage: "circle.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                }
            }
            RateSparklineView(samples: viewModel.status.traffic.history)
                .frame(height: 92)
        }
        .padding(16)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private var bottomGridSection: some View {
        HStack(alignment: .top, spacing: 14) {
            // Quick entries
            VStack(alignment: .leading, spacing: 10) {
                Text("常用快捷入口")
                    .font(.headline)
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 150), spacing: 10)], spacing: 10) {
                    QuickActionTile(
                        title: "6 套场景策略模板",
                        subtitle: "AI / 终端 / 企业 / 断网",
                        icon: "sparkles.rectangle.stack"
                    ) {
                        viewModel.selectedSection = .policies
                    }
                    QuickActionTile(
                        title: "新建流向策略",
                        subtitle: "App 拾取 + 祖先进程树",
                        icon: "plus.circle.fill"
                    ) {
                        viewModel.selectedSection = .policies
                        viewModel.openNewPolicySheet()
                    }
                    QuickActionTile(
                        title: "规则命中沙盒",
                        subtitle: "输入 App 与域名追踪决策",
                        icon: "magnifyingglass.circle.fill"
                    ) {
                        viewModel.selectedSection = .diagnostics
                    }
                    QuickActionTile(
                        title: "全通道批量体检",
                        subtitle: "DNS → TCP → 认证 → 出口",
                        icon: "bolt.shield.fill"
                    ) {
                        viewModel.selectedSection = .diagnostics
                        Task { await viewModel.diagnoseAllTunnels() }
                    }
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(Color.primary.opacity(0.08), lineWidth: 1)
            )

            // Active process traffic summary
            VStack(alignment: .leading, spacing: 10) {
                Text("进程流量排行")
                    .font(.headline)
                if viewModel.status.traffic.byProcess.isEmpty {
                    Text("尚无已统计的进程流量，开启代理或切换至 TUN 后将实时归因每个 App 的流量。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 90, alignment: .center)
                } else {
                    ForEach(viewModel.status.traffic.byProcess.prefix(5)) { proc in
                        HStack(spacing: 8) {
                            Image(systemName: "app.fill")
                                .foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(proc.bundleName?.isEmpty == false ? proc.bundleName! : proc.processName)
                                    .font(.callout.weight(.medium))
                                    .lineLimit(1)
                                Text("\(proc.activeConns) 活跃 / 累计 \(proc.totalConns) 连接")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            VStack(alignment: .trailing, spacing: 1) {
                                Text("↑\(FlowGateFormat.bytes(proc.txBytes))")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.blue)
                                Text("↓\(FlowGateFormat.bytes(proc.rxBytes))")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.green)
                            }
                        }
                        .padding(.vertical, 3)
                    }
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(Color.primary.opacity(0.08), lineWidth: 1)
            )
        }
    }
}

private struct GearOptionCard: View {
    let title: String
    let subtitle: String
    let detail: String
    let icon: String
    let selected: Bool
    let accent: Color
    let onTap: () -> Void

    var body: some View {
        Button(action: onTap) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Image(systemName: icon)
                        .font(.title3)
                        .foregroundStyle(selected ? accent : .secondary)
                    Spacer()
                    Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(selected ? accent : .secondary)
                }
                Text(title)
                    .font(.headline)
                    .foregroundStyle(.primary)
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Text(detail)
                    .font(.caption.monospaced())
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(accent.opacity(selected ? 0.16 : 0.07), in: Capsule())
                    .foregroundStyle(selected ? accent : .secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(selected ? accent.opacity(0.09) : Color.primary.opacity(0.03))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(selected ? accent : Color.primary.opacity(0.1), lineWidth: selected ? 1.5 : 1)
            )
        }
        .buttonStyle(.plain)
    }
}

private struct TelemetryKPICard: View {
    let title: String
    let value: String
    let footnote: String
    let icon: String
    let tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Spacer()
                Image(systemName: icon)
                    .foregroundStyle(tint)
            }
            Text(value)
                .font(.system(.title2, design: .monospaced).bold())
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            Text(footnote)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }
}

private struct QuickActionTile: View {
    let title: String
    let subtitle: String
    let icon: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 5) {
                Image(systemName: icon)
                    .font(.title3)
                    .foregroundStyle(Color.accentColor)
                Text(title)
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(.primary)
                Text(subtitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
    }
}

private struct RateSparklineView: View {
    let samples: [RateSample]

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width
            let h = geo.size.height
            let points = samples.isEmpty ? [RateSample(timestamp: Date(), txBytesPerSec: 0, rxBytesPerSec: 0, activeConns: 0)] : samples
            let maxRate = max(1024.0, Double(points.map { max($0.txBytesPerSec, $0.rxBytesPerSec) }.max() ?? 1024))

            ZStack {
                // Baseline grid lines
                Path { path in
                    for frac in [0.25, 0.5, 0.75, 1.0] as [CGFloat] {
                        let y = h * frac
                        path.move(to: CGPoint(x: 0, y: y))
                        path.addLine(to: CGPoint(x: w, y: y))
                    }
                }
                .stroke(Color.primary.opacity(0.06), style: StrokeStyle(lineWidth: 1, dash: [4, 4]))

                // Rx line (green)
                sparkPath(points: points.map { Double($0.rxBytesPerSec) }, maxVal: maxRate, width: w, height: h)
                    .stroke(Color.green, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))

                // Tx line (blue)
                sparkPath(points: points.map { Double($0.txBytesPerSec) }, maxVal: maxRate, width: w, height: h)
                    .stroke(Color.blue, style: StrokeStyle(lineWidth: 1.8, lineCap: .round, lineJoin: .round))

                VStack {
                    HStack {
                        Spacer()
                        Text("峰值标尺 \(FlowGateFormat.rate(UInt64(maxRate)))")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
            }
        }
    }

    private func sparkPath(points: [Double], maxVal: Double, width: CGFloat, height: CGFloat) -> Path {
        Path { path in
            guard !points.isEmpty else { return }
            let step = points.count > 1 ? width / CGFloat(points.count - 1) : width
            for (idx, val) in points.enumerated() {
                let x = points.count == 1 ? width : CGFloat(idx) * step
                let norm = min(1.0, max(0.0, val / maxVal))
                let y = height - CGFloat(norm) * (height - 10) - 4
                if idx == 0 {
                    path.move(to: CGPoint(x: x, y: y))
                } else {
                    path.addLine(to: CGPoint(x: x, y: y))
                }
            }
        }
    }
}
