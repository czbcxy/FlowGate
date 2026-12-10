import AppKit
import FlowGateCore
import SwiftUI

/// Independent `@ObservedObject` MenuBar label so live speed, gear, and online state update at 1Hz.
struct MenuBarStatusLabel: View {
    @ObservedObject var viewModel: FlowGateViewModel

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: viewModel.isEngineConnected ? "prism.fill" : "prism")
                .symbolRenderingMode(.hierarchical)
            if viewModel.isEngineConnected {
                Text(compactRateText)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
            }
        }
    }

    private var compactRateText: String {
        let down = viewModel.status.traffic.rxBytesPerSec
        let up = viewModel.status.traffic.txBytesPerSec
        if down == 0 && up == 0 {
            return viewModel.status.mode.shortName
        }
        return "↓\(FlowGateFormat.rate(down))"
    }
}

/// Independent `@ObservedObject` MenuBar popover panel with real-time gear/rate/connection readout.
struct MenuBarContentView: View {
    @ObservedObject var viewModel: FlowGateViewModel
    @Environment(\.openWindow) private var openWindow

    /// 「在线 · 很快」in simple mode; keeps the gear name in pro mode.
    private var statusLine: String {
        guard viewModel.isEngineConnected else {
            return viewModel.isSimpleMode ? "没连上" : "引擎未连接"
        }
        if viewModel.isSimpleMode {
            if let ms = viewModel.currentLineLatencyMS {
                return "在线 · \(SimpleCopy.latencyWord(ms))"
            }
            return "在线"
        }
        return "在线 · \(viewModel.status.mode.shortName)"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Header
            HStack(spacing: 10) {
                Image(nsImage: AppIconRenderer.makeNSImage(size: 32))
                    .resizable()
                    .frame(width: 28, height: 28)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                VStack(alignment: .leading, spacing: 2) {
                    Text("FlowGate")
                        .font(.headline)
                    HStack(spacing: 5) {
                        Circle()
                            .fill(viewModel.isEngineConnected ? Color.green : Color.orange)
                            .frame(width: 7, height: 7)
                        Text(statusLine)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if !viewModel.isSimpleMode {
                    Text("\(viewModel.status.traffic.activeConns) 流")
                        .font(.caption.monospacedDigit())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Color.accentColor.opacity(0.14), in: Capsule())
                }
            }

            Divider()

            if !viewModel.isSimpleMode {
                // Live speed telemetry
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Label("实时上传", systemImage: "arrow.up.circle.fill")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text(FlowGateFormat.rate(viewModel.status.traffic.txBytesPerSec))
                            .font(.system(.callout, design: .monospaced).weight(.semibold))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    VStack(alignment: .leading, spacing: 2) {
                        Label("实时下载", systemImage: "arrow.down.circle.fill")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text(FlowGateFormat.rate(viewModel.status.traffic.rxBytesPerSec))
                            .font(.system(.callout, design: .monospaced).weight(.semibold))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(8)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))

                // Quick Gear Switch
                VStack(alignment: .leading, spacing: 6) {
                    Text("运行挡位")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Picker("运行挡位", selection: Binding(
                        get: { viewModel.status.mode },
                        set: { newMode in
                            Task { await viewModel.switchGear(to: newMode) }
                        }
                    )) {
                        Text("本地网关").tag(EngineMode.localGateway)
                        Text("TUN 全局").tag(EngineMode.utunTun)
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                }

                // System proxy quick toggle (Gear 1 only)
                if viewModel.status.mode == .localGateway {
                    Toggle(isOn: Binding(
                        get: { viewModel.systemProxyEnabled },
                        set: { viewModel.setSystemProxy(enabled: $0) }
                    )) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text("接管系统代理")
                                .font(.subheadline)
                            Text(viewModel.status.gatewayAddr ?? viewModel.config.engine.localGateway.listenAddr)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)
                }

                Divider()
            }

            // Quick Actions
            VStack(spacing: 4) {
                Button {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                } label: {
                    Label("打开 FlowGate 主窗口", systemImage: "macwindow")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.regular)

                HStack(spacing: 8) {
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
                            viewModel.isEngineConnected
                                ? (viewModel.isSimpleMode ? "断开" : "停止引擎")
                                : (viewModel.isSimpleMode ? "连接" : "启动引擎"),
                            systemImage: viewModel.isEngineConnected ? "stop.circle" : "play.circle"
                        )
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)

                    Button(role: .destructive) {
                        viewModel.shutdownForApplicationExit()
                        NSApp.terminate(nil)
                    } label: {
                        Label("退出", systemImage: "power")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
        .padding(14)
        .frame(width: 286)
    }
}
