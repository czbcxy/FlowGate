import FlowGateCore
import SwiftUI

struct DiagnosticsView: View {
    @ObservedObject var viewModel: FlowGateViewModel

    // Left sandbox inputs
    @State private var processName: String = "git-remote-https"
    @State private var bundleName: String = ""
    @State private var ancestorAppName: String = "iTerm.app"
    @State private var domainInput: String = "api.openai.com"
    @State private var domainSource: String = "sni_tls"
    @State private var destIPInput: String = ""
    @State private var portInput: String = "443"
    @State private var protoInput: String = "tcp"

    // Right batch diagnostics
    @State private var probeTarget: String = "1.1.1.1:443"
    @State private var isBatchRunning: Bool = false

    var body: some View {
        HSplitView {
            explainSandboxPane
                .frame(minWidth: 380, idealWidth: 480)
            batchTunnelCheckPane
                .frame(minWidth: 360, idealWidth: 480)
        }
    }

    // MARK: - Left: Policy Hit Sandbox (Explain)

    private var explainSandboxPane: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 3) {
                    Label("规则命中沙盒（Explain）", systemImage: "magnifyingglass.circle.fill")
                        .font(.title3.bold())
                    Text("输入任意 App / 子进程、目标域名与端口，实时向内核发起 Explain，展示从策略 #1 到最终命中的完整决策轨迹。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                // Quick pick from running/installed apps
                if !viewModel.installedApps.isEmpty {
                    HStack(spacing: 8) {
                        Text("快捷填入 App：")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Menu("选择运行中或已安装应用") {
                            ForEach(viewModel.installedApps.prefix(24)) { app in
                                Button {
                                    processName = app.name
                                    bundleName = app.bundleName
                                    ancestorAppName = app.isMultiProcessContainer ? app.bundleName : ""
                                } label: {
                                    Text(app.isRunning ? "● \(app.name)" : app.name)
                                }
                            }
                        }
                        .frame(maxWidth: 220)
                    }
                }

                // Form inputs
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("发起进程名")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextField("如 git-remote-https / curl", text: $processName)
                                .textFieldStyle(.roundedBorder)
                        }
                        VStack(alignment: .leading, spacing: 3) {
                            Text("祖先 App（可选，测试子进程树）")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextField("如 iTerm.app / Cursor.app", text: $ancestorAppName)
                                .textFieldStyle(.roundedBorder)
                        }
                    }

                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("目标域名")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextField("如 api.openai.com", text: $domainInput)
                                .textFieldStyle(.roundedBorder)
                        }
                        VStack(alignment: .leading, spacing: 3) {
                            Text("域名来源标注")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Picker("", selection: $domainSource) {
                                Text("TLS SNI").tag("sni_tls")
                                Text("Fake-IP").tag("fake_ip")
                                Text("QUIC SNI").tag("sni_quic")
                                Text("HTTP Host").tag("http_host")
                                Text("请求域名").tag("request")
                            }
                            .labelsHidden()
                        }
                        .frame(width: 130)
                    }

                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("目标 IP（可选）")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextField("如 192.168.1.10", text: $destIPInput)
                                .textFieldStyle(.roundedBorder)
                        }
                        VStack(alignment: .leading, spacing: 3) {
                            Text("端口")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextField("443", text: $portInput)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 72)
                        }
                        VStack(alignment: .leading, spacing: 3) {
                            Text("协议")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Picker("", selection: $protoInput) {
                                Text("TCP").tag("tcp")
                                Text("UDP").tag("udp")
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .frame(width: 110)
                        }
                    }

                    Button {
                        runExplainSandbox()
                    } label: {
                        HStack {
                            if viewModel.isExplaining {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: "play.fill")
                            }
                            Text("立即评估流向轨迹")
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.isExplaining || !viewModel.isEngineConnected)
                }
                .padding(14)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))

                // Result Trace
                if let res = viewModel.explainResult {
                    ExplainTraceView(result: res, config: viewModel.config)
                } else {
                    Text("点击「立即评估流向轨迹」后，将在此展示每一条策略的逐条评估结果（跳过原因与命中依据）。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                }
            }
            .padding(18)
        }
    }

    private func runExplainSandbox() {
        let port = UInt16(portInput.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 443
        var ancestors: [AncestorInfo] = []
        let anc = ancestorAppName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !anc.isEmpty {
            ancestors.append(
                AncestorInfo(
                    pid: 1001,
                    name: anc.replacingOccurrences(of: ".app", with: ""),
                    path: "/Applications/\(anc)/Contents/MacOS/\(anc.replacingOccurrences(of: ".app", with: ""))",
                    bundleName: anc.hasSuffix(".app") ? anc : nil
                )
            )
        }
        let pname = processName.trimmingCharacters(in: .whitespacesAndNewlines)
        let proc: ProcessInfoSnapshot? = pname.isEmpty && ancestors.isEmpty ? nil : ProcessInfoSnapshot(
            pid: 2048,
            ppid: ancestors.first?.pid ?? 1,
            name: pname.isEmpty ? "client" : pname,
            path: "/usr/bin/\(pname.isEmpty ? "client" : pname)",
            bundleName: bundleName.isEmpty ? nil : bundleName,
            ancestors: ancestors.isEmpty ? nil : ancestors
        )

        let flow = FlowMetadata(
            protocolName: protoInput,
            domain: domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : domainInput.trimmingCharacters(in: .whitespacesAndNewlines),
            domainSource: domainSource,
            destIP: destIPInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : destIPInput.trimmingCharacters(in: .whitespacesAndNewlines),
            destPort: port,
            process: proc
        )
        Task { await viewModel.runExplain(flow) }
    }

    // MARK: - Right: All Tunnels Batch Speed & Troubleshooting Panel

    private var batchTunnelCheckPane: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 3) {
                        Label("全通道批量测速与排障", systemImage: "bolt.shield.fill")
                            .font(.title3.bold())
                        Text("并发对所有出口通道、串联链、通道组执行 DNS → TCP → TLS/认证 → 出口四级体检。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }

                HStack(spacing: 8) {
                    TextField("探测目标 (host:port)", text: $probeTarget)
                        .textFieldStyle(.roundedBorder)
                    Button {
                        isBatchRunning = true
                        Task {
                            await viewModel.diagnoseAllTunnels(probeTarget: probeTarget.trimmingCharacters(in: .whitespacesAndNewlines))
                            isBatchRunning = false
                        }
                    } label: {
                        if isBatchRunning {
                            HStack(spacing: 5) {
                                ProgressView().controlSize(.small)
                                Text("批量检测中")
                            }
                        } else {
                            Label("全部批量体检", systemImage: "play.circle.fill")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isBatchRunning || !viewModel.isEngineConnected)
                }

                // DIRECT + All Tunnels + All Groups
                VStack(spacing: 10) {
                    batchRow(id: "DIRECT", name: "DIRECT（物理网卡直连）", badge: "内置直连")
                    ForEach(viewModel.config.tunnels) { t in
                        batchRow(id: t.id, name: t.name, badge: t.type.displayName)
                    }
                    ForEach(viewModel.config.tunnelGroups ?? []) { g in
                        batchRow(id: g.id, name: g.name, badge: g.strategy.displayName)
                    }
                }
            }
            .padding(18)
        }
    }

    private func batchRow(id: String, name: String, badge: String) -> some View {
        let report = viewModel.diagnosticReports[id]
        let running = viewModel.diagnosingTunnelIDs.contains(id)

        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(name)
                    .font(.subheadline.weight(.semibold))
                Text(badge)
                    .font(.caption2)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.primary.opacity(0.06), in: Capsule())
                Spacer()
                Button {
                    Task { await viewModel.diagnoseTunnel(id: id, probeTarget: probeTarget) }
                } label: {
                    if running {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("测速", systemImage: "arrow.clockwise")
                            .font(.caption)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(running || !viewModel.isEngineConnected)
            }

            if let report {
                DiagnosticStageBar(report: report)
            } else {
                Text("尚未体检，点击「测速」或上方「全部批量体检」开始。")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }
}

/// Reusable Explain trace renderer shared by Diagnostics Sandbox & Live Flow Inspector.
struct ExplainTraceView: View {
    let result: ExplainResult
    let config: FlowGateConfig

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Final outcome banner
            HStack {
                Image(systemName: result.finalTarget == "REJECT" ? "hand.raised.fill" : "checkmark.seal.fill")
                    .foregroundStyle(finalColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("最终去向：\(config.displayName(forTarget: result.finalTarget)) (\(result.finalTarget))")
                        .font(.subheadline.bold())
                    Text(result.usedDefault ? "未命中任何显式策略，回落至默认出口" : "命中策略「\(result.matchedPolicyName ?? result.matchedPolicyID ?? "")」")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text(result.domainSourceBadge)
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(Color.blue.opacity(0.12), in: Capsule())
                    .foregroundStyle(.blue)
            }
            .padding(10)
            .background(finalColor.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))

            // Step-by-step evaluation trace
            if result.steps.isEmpty {
                Text("当前策略表为空，直接使用默认出口。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(result.steps) { step in
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: step.matched ? "checkmark.circle.fill" : (step.enabled ? "arrow.turn.down.right" : "pause.circle"))
                                .font(.caption)
                                .foregroundStyle(step.matched ? Color.green : Color.secondary)
                                .padding(.top, 2)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text("#\(step.index) \(step.policyName)")
                                        .font(.caption.weight(step.matched ? .bold : .medium))
                                    Text("→ \(step.target)")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Text(step.reason)
                                    .font(.caption2)
                                    .foregroundStyle(step.matched ? Color.primary : Color.secondary)
                            }
                            Spacer()
                        }
                        .padding(8)
                        .background(
                            RoundedRectangle(cornerRadius: 7)
                                .fill(step.matched ? Color.green.opacity(0.11) : Color.primary.opacity(0.03))
                        )
                    }
                }
            }
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private var finalColor: Color {
        if result.finalTarget == "REJECT" { return .red }
        if result.finalTarget == "DIRECT" { return .green }
        return .blue
    }
}
