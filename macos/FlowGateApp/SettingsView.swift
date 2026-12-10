import AppKit
import FlowGateCore
import SwiftUI

struct SettingsView: View {
    @ObservedObject var viewModel: FlowGateViewModel
    @State private var listenAddrDraft: String = ""
    @State private var proxyDNSServerDraft: String = ""
    @State private var bypassDomainsDraft: String = ""
    @State private var isHelperBusy: Bool = false
    @State private var showEmergencyRestoreConfirm: Bool = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("设置")
                        .font(.title2.bold())
                    Text("DNS 与 Fake-IP、QUIC 回退策略、TUN 提权 Helper 管理、配置导入/导出与开源合规声明")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                // 0. Interface Mode (小白 / 专业)
                GroupBox("界面模式") {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("专业模式")
                                .font(.subheadline.weight(.medium))
                            Text("关闭后回到小白模式：一屏三件事（连没连上、贴链接、什么 App 走哪条线）。只切换显示层，所有配置完全共享。")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Toggle("", isOn: Binding(
                            get: { viewModel.proModeEnabled },
                            set: { viewModel.proModeEnabled = $0 }
                        ))
                        .toggleStyle(.switch)
                        .labelsHidden()
                    }
                    .padding(10)
                }

                // 1. DNS & Fake-IP & Sniffing
                GroupBox("DNS 模式、Fake-IP 与只读协议嗅探") {
                    VStack(alignment: .leading, spacing: 12) {
                        Toggle("启用 Fake-IP 地址池（RFC 2544: \(viewModel.config.dns.fakeIP.cidr)）", isOn: Binding(
                            get: { viewModel.config.dns.fakeIP.enabled },
                            set: { on in
                                var cfg = viewModel.config
                                cfg.dns.fakeIP.enabled = on
                                Task { await viewModel.commitConfig(cfg, successMessage: on ? "已启用 Fake-IP。" : "已关闭 Fake-IP。") }
                            }
                        ))
                        .toggleStyle(.switch)

                        HStack(spacing: 12) {
                            Picker("远程 DNS over Proxy 模式", selection: Binding(
                                get: { viewModel.config.dns.upstreamProxy.mode },
                                set: { mode in
                                    var cfg = viewModel.config
                                    cfg.dns.upstreamProxy.mode = mode
                                    if mode == .doh && !cfg.dns.upstreamProxy.server.hasPrefix("https://") {
                                        cfg.dns.upstreamProxy.server = "https://1.1.1.1/dns-query"
                                        proxyDNSServerDraft = cfg.dns.upstreamProxy.server
                                    } else if mode == .tcp && cfg.dns.upstreamProxy.server.hasPrefix("https://") {
                                        cfg.dns.upstreamProxy.server = "1.1.1.1:53"
                                        proxyDNSServerDraft = cfg.dns.upstreamProxy.server
                                    }
                                    Task { await viewModel.commitConfig(cfg, successMessage: "已切换远程 DNS 模式。") }
                                }
                            )) {
                                ForEach(ProxyDNSMode.allCases) { m in
                                    Text(m.displayName).tag(m)
                                }
                            }

                            Picker("远程 DNS 经由通道", selection: Binding(
                                get: { viewModel.config.dns.upstreamProxy.tunnelID ?? "" },
                                set: { tid in
                                    var cfg = viewModel.config
                                    cfg.dns.upstreamProxy.tunnelID = tid.isEmpty ? nil : tid
                                    Task { await viewModel.commitConfig(cfg) }
                                }
                            )) {
                                Text("自动 / DIRECT").tag("")
                                ForEach(viewModel.config.tunnels) { t in
                                    Text(t.name).tag(t.id)
                                }
                            }
                        }

                        HStack(spacing: 8) {
                            Text("上游 DNS 服务器：")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextField("1.1.1.1:53 或 https://1.1.1.1/dns-query", text: $proxyDNSServerDraft)
                                .textFieldStyle(.roundedBorder)
                            Button("保存") {
                                var cfg = viewModel.config
                                cfg.dns.upstreamProxy.server = proxyDNSServerDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                                Task { await viewModel.commitConfig(cfg, successMessage: "已更新远程 DNS 地址。") }
                            }
                        }

                        HStack(spacing: 8) {
                            Text("Fake-IP 跳过域名：")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextField("localhost, *.local, *.lan", text: $bypassDomainsDraft)
                                .textFieldStyle(.roundedBorder)
                            Button("保存") {
                                var cfg = viewModel.config
                                cfg.dns.fakeIP.bypassDomains = bypassDomainsDraft
                                    .split(whereSeparator: { $0 == "," || $0 == "，" })
                                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                                    .filter { !$0.isEmpty }
                                Task { await viewModel.commitConfig(cfg, successMessage: "已更新 Fake-IP 跳过域名列表。") }
                            }
                        }

                        Divider()

                        HStack(spacing: 18) {
                            Toggle("启用首包只读嗅探", isOn: Binding(
                                get: { viewModel.config.dns.sniffing.enabled },
                                set: { on in
                                    var cfg = viewModel.config
                                    cfg.dns.sniffing.enabled = on
                                    Task { await viewModel.commitConfig(cfg) }
                                }
                            ))
                            Toggle("TLS SNI", isOn: Binding(
                                get: { viewModel.config.dns.sniffing.tlsSNI },
                                set: { on in
                                    var cfg = viewModel.config
                                    cfg.dns.sniffing.tlsSNI = on
                                    Task { await viewModel.commitConfig(cfg) }
                                }
                            ))
                            .disabled(!viewModel.config.dns.sniffing.enabled)
                            Toggle("QUIC SNI", isOn: Binding(
                                get: { viewModel.config.dns.sniffing.quicSNI },
                                set: { on in
                                    var cfg = viewModel.config
                                    cfg.dns.sniffing.quicSNI = on
                                    Task { await viewModel.commitConfig(cfg) }
                                }
                            ))
                            .disabled(!viewModel.config.dns.sniffing.enabled)
                            Toggle("HTTP Host", isOn: Binding(
                                get: { viewModel.config.dns.sniffing.httpHost },
                                set: { on in
                                    var cfg = viewModel.config
                                    cfg.dns.sniffing.httpHost = on
                                    Task { await viewModel.commitConfig(cfg) }
                                }
                            ))
                            .disabled(!viewModel.config.dns.sniffing.enabled)
                        }
                    }
                    .padding(10)
                }

                // 2. QUIC Fast-Reject & Local Gateway
                GroupBox("传输优化与本地混合网关") {
                    VStack(alignment: .leading, spacing: 12) {
                        Toggle(isOn: Binding(
                            get: { viewModel.globalQUICFastRejectEnabled },
                            set: { on in
                                Task { await viewModel.setGlobalQUICFastReject(on) }
                            }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("QUIC (UDP/443) 快拒回退 TCP")
                                    .font(.subheadline.weight(.medium))
                                Text("当所选出口通道或串联链不支持 UDP 时，立即快速拒绝 UDP/443 以促使浏览器平滑降级为 TCP HTTP/2，消除页面卡顿。")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .toggleStyle(.switch)

                        Divider()

                        HStack(spacing: 10) {
                            Text("本地混合网关监听地址：")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextField("127.0.0.1:7890", text: $listenAddrDraft)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 190)
                            Button("应用监听地址") {
                                var cfg = viewModel.config
                                cfg.engine.localGateway.listenAddr = listenAddrDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                                Task { await viewModel.commitConfig(cfg, successMessage: "已更新本地混合网关监听地址。") }
                            }
                            Spacer()
                            Toggle("允许局域网设备接入", isOn: Binding(
                                get: { viewModel.config.engine.localGateway.allowLAN },
                                set: { on in
                                    var cfg = viewModel.config
                                    cfg.engine.localGateway.allowLAN = on
                                    Task { await viewModel.commitConfig(cfg) }
                                }
                            ))
                        }
                    }
                    .padding(10)
                }

                // 3. TUN Privileged Helper Management
                GroupBox("TUN 提权 Helper 管理（仅 Gear 2 全局接管需要）") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 10) {
                            Image(systemName: viewModel.helperStatus == .installedRunning ? "checkmark.shield.fill" : "lock.shield")
                                .font(.title2)
                                .foregroundStyle(viewModel.helperStatus == .installedRunning ? .green : .secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("状态：\(viewModel.helperStatus.displayText)")
                                    .font(.subheadline.weight(.semibold))
                                Text("安装路径：/Library/PrivilegedHelperTools/local.flowgate.daemon · 控制通道：/var/run/flowgate.sock（0660 + macOS LOCAL_PEERCRED 同 UID 鉴权）")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                        }

                        HStack(spacing: 10) {
                            Button {
                                isHelperBusy = true
                                Task {
                                    await viewModel.installPrivilegedHelper()
                                    isHelperBusy = false
                                }
                            } label: {
                                Label(viewModel.helperStatus.isInstalled ? "重新安装 / 更新 Helper" : "安装 TUN Helper（输一次管理员密码）", systemImage: "key.fill")
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(isHelperBusy)

                            Button(role: .destructive) {
                                isHelperBusy = true
                                Task {
                                    await viewModel.uninstallPrivilegedHelper()
                                    isHelperBusy = false
                                }
                            } label: {
                                Label("卸载 Helper", systemImage: "trash")
                            }
                            .buttonStyle(.bordered)
                            .disabled(isHelperBusy || !viewModel.helperStatus.isInstalled)

                            Button("刷新状态") {
                                Task { await viewModel.refreshHelperStatus() }
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                    .padding(10)
                }

                // 4. Emergency Network Restore (断网自救)
                GroupBox("网络故障自救（一键紧急恢复网络）") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "lifepreserver")
                                .font(.title2)
                                .foregroundStyle(.orange)
                            VStack(alignment: .leading, spacing: 3) {
                                Text("当代理/TUN 接管异常导致断网时，一键终止 FlowGate 全部接管并还原系统网络。")
                                    .font(.subheadline.weight(.medium))
                                Text("将停止 FlowGate 与 flowgated 残留进程、按接管前快照逐项还原各网络服务的代理与 DNS、清理残留路由与 utun，并刷新系统 DNS 缓存。需要一次管理员授权；执行过程中本 App 会被一并退出。双击运行副本已放在 ~/Applications/FlowGate-网络紧急恢复.command。")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                        }

                        HStack(spacing: 10) {
                            Button(role: .destructive) {
                                showEmergencyRestoreConfirm = true
                            } label: {
                                Label("紧急恢复网络", systemImage: "exclamationmark.triangle.fill")
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.red)

                            Button {
                                let url = viewModel.emergencyRestoreScriptURL()
                                if FileManager.default.fileExists(atPath: url.path) {
                                    NSWorkspace.shared.activateFileViewerSelecting([url])
                                } else {
                                    viewModel.installEmergencyRestoreScript()
                                }
                            } label: {
                                Label("在访达中显示恢复脚本", systemImage: "folder")
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    .padding(10)
                }

                // 5. FlowGate Native JSON Config Import/Export
                GroupBox("FlowGate 原生配置导入与导出（JSON Schema v1.0）") {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("声明式 JSON 配置文件")
                                .font(.subheadline.weight(.medium))
                            Text("仅支持 FlowGate 原生 spec/flowgate-config.schema.json (v1.0) 格式，导出后可用于版本管理或跨设备同步。")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            Task { await viewModel.importConfigFromFile() }
                        } label: {
                            Label("导入 JSON 配置", systemImage: "square.and.arrow.down")
                        }
                        .buttonStyle(.bordered)

                        Button {
                            viewModel.exportConfigToFile()
                        } label: {
                            Label("导出 JSON 配置", systemImage: "square.and.arrow.up")
                        }
                        .buttonStyle(.bordered)
                    }
                    .padding(10)
                }

                // 6. Compliance & License Statement
                GroupBox("关于 FlowGate 与洁净室合规声明") {
                    HStack(alignment: .top, spacing: 14) {
                        Image(nsImage: AppIconRenderer.makeNSImage(size: 64))
                            .resizable()
                            .frame(width: 56, height: 56)
                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                        VStack(alignment: .leading, spacing: 6) {
                            Text("FlowGate · macOS 原创双挡流向路由与流量诊断引擎")
                                .font(.headline)
                            Text("100% 洁净室原创实现，零 GPL / AGPL 传染性依赖，所有协议客户端（SOCKS5/SOCKS4/4a/HTTP CONNECT）、Fake-IP 引擎、祖先进程树匹配与 macOS SwiftUI 客户端均基于公开 RFC 与 Apple 官方 SDK 独立编写。")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text("核心第三方开源许可审计：gVisor (Apache-2.0) · miekg/dns (BSD-3-Clause) · golang.org/x/net / sys / sync (BSD-3-Clause)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(10)
                }
            }
            .padding(20)
        }
        .onAppear {
            syncDrafts()
        }
        .onChange(of: viewModel.config) { _, _ in
            syncDrafts()
        }
        .alert("确认执行紧急网络恢复？", isPresented: $showEmergencyRestoreConfirm) {
            Button("取消", role: .cancel) {}
            Button("执行紧急恢复", role: .destructive) {
                Task { await viewModel.runEmergencyRestore() }
            }
        } message: {
            Text("将立即断开 FlowGate 的所有代理/TUN 接管：停止残留进程、按接管前快照还原系统代理与 DNS、清理残留路由并刷新 DNS 缓存。\n\n需要一次管理员授权；FlowGate App 与引擎进程会随之退出。如之后仍异常，可双击运行 ~/Applications/FlowGate-网络紧急恢复.command。")
        }
    }

    private func syncDrafts() {
        listenAddrDraft = viewModel.config.engine.localGateway.listenAddr
        proxyDNSServerDraft = viewModel.config.dns.upstreamProxy.server
        bypassDomainsDraft = (viewModel.config.dns.fakeIP.bypassDomains ?? []).joined(separator: ", ")
    }
}
