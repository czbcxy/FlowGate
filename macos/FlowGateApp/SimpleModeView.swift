import AppKit
import FlowGateCore
import SwiftUI

/// 小白模式主屏：一屏三件事 —— 连没连上、贴链接、什么 App 走哪条线。
/// 无侧栏、无时间线；所有藏掉的能力都在专业模式原样找回。
struct SimpleModeView: View {
    @ObservedObject var viewModel: FlowGateViewModel

    @State private var importInput: String = ""
    @State private var autoImportTask: Task<Void, Never>?
    @State private var lastAutoImportCandidate: String = ""
    @State private var isCheckingHealth: Bool = false
    @State private var showProModeConfirm: Bool = false
    @State private var extraAppTokens: Set<String> = []
    @State private var showAllServices: Bool = false
    @State private var showSimpleSettings: Bool = false
    @State private var showDiagnosis: Bool = false

    /// Other (non-active) services shown as mini status cards — 多订阅场景
    /// 「用这个」切换，最多露 2 张，超出收叠。
    private var otherSubscriptions: [SubscriptionConfig] {
        let subs = viewModel.config.subscriptions ?? []
        let rest = subs.filter { $0.id != viewModel.activeSubscriptionID }
        return showAllServices ? rest : Array(rest.prefix(2))
    }

    private var hiddenServiceCount: Int {
        max(0, (viewModel.config.subscriptions ?? []).count - 1 - otherSubscriptions.count)
    }

    private static let expireFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MM-dd"
        return f
    }()

    var body: some View {
        VStack(spacing: 0) {
            if let banner = viewModel.banner {
                BannerStrip(banner: banner) {
                    viewModel.dismissBanner()
                }
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    headerRow
                    statusCard
                    pasteCard
                    if !otherSubscriptions.isEmpty {
                        otherServicesSection
                    }
                    appRoutingSection
                    fixItRow
                    footerRow
                }
                .padding(.horizontal, 28)
                .padding(.vertical, 24)
                .frame(maxWidth: 640)
                .frame(maxWidth: .infinity)
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .onChange(of: importInput) { _, newValue in
            scheduleAutoImport(candidate: newValue)
        }
        .onDisappear {
            autoImportTask?.cancel()
        }
        .sheet(isPresented: $showSimpleSettings) {
            SimpleSettingsView(viewModel: viewModel)
        }
        .sheet(isPresented: $showDiagnosis) {
            SimpleDiagnosisSheet(viewModel: viewModel)
        }
        .alert("切换到专业模式？", isPresented: $showProModeConfirm) {
            Button("取消", role: .cancel) {}
            Button("切换") {
                UserDefaults.standard.set(true, forKey: Self.proModeHintDefaultsKey)
                viewModel.proModeEnabled = true
            }
        } message: {
            Text("专业模式是完整控制台：出口通道、流向策略、诊断沙盒、DNS 高级设置都在那里。给会折腾的人用的，随时可以从设置切回来。")
        }
    }

    private static let proModeHintDefaultsKey = "flowgate.proModeHintShown"

    /// 首次切专业模式弹一次提示，之后直接切。
    private func enterProMode() {
        if UserDefaults.standard.bool(forKey: Self.proModeHintDefaultsKey) {
            viewModel.proModeEnabled = true
        } else {
            showProModeConfirm = true
        }
    }

    // MARK: - Header

    private var headerRow: some View {
        HStack(spacing: 10) {
            Image(nsImage: AppIconRenderer.makeNSImage(size: 40))
                .resizable()
                .frame(width: 34, height: 34)
                .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            Text("FlowGate")
                .font(.title.bold())
            Spacer()
        }
    }

    // MARK: - 大状态卡

    private var statusCard: some View {
        let connected = viewModel.isEngineConnected && viewModel.status.running
        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Circle()
                    .fill(connected ? Color.green : Color.orange)
                    .frame(width: 12, height: 12)
                Text(connected ? "已连接" : "没连上")
                    .font(.title3.weight(.semibold))
                if connected {
                    Text("·")
                        .foregroundStyle(.tertiary)
                    Text(viewModel.currentLineLabel)
                        .font(.title3.weight(.medium))
                        .lineLimit(1)
                    if let latency = SimpleCopy.latencyText(viewModel.currentLineLatencyMS) {
                        Text("· \(latency)")
                            .font(.callout.monospacedDigit())
                            .foregroundStyle(latencyColor)
                    }
                }
                Spacer()
            }

            if let sub = viewModel.activeSubscription {
                HStack(spacing: 4) {
                    Text(sub.name)
                    if let remaining = sub.remainingTrafficPercent {
                        Text("· 剩余 \(remaining)%")
                            .foregroundStyle(remaining <= 20 ? Color.red : Color.secondary)
                    }
                    if let days = sub.daysUntilExpiry() {
                        let date = Date(timeIntervalSince1970: TimeInterval(sub.expireUnix))
                        Text("· \(Self.expireFormatter.string(from: date)) 到期")
                            .foregroundStyle(days <= 7 ? Color.orange : Color.secondary)
                    }
                    Spacer()
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            // 一句人话的错误 + 可点修复
            if connected, let report = viewModel.currentLineReport, !report.healthy {
                HStack(spacing: 8) {
                    Text(SimpleCopy.conclusion(for: report))
                        .font(.caption)
                        .foregroundStyle(.red)
                    Button("点这里换条最快的") {
                        Task { await viewModel.runSimpleHealthCheck() }
                    }
                    .buttonStyle(.link)
                    .font(.caption.weight(.medium))
                }
            }

            HStack(spacing: 10) {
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
                        viewModel.isEngineConnected ? "断开" : "连接",
                        systemImage: viewModel.isEngineConnected ? "stop.fill" : "play.fill"
                    )
                }
                .buttonStyle(.borderedProminent)
                .tint(viewModel.isEngineConnected ? .orange : .accentColor)
                .disabled(viewModel.isConnectingEngine)

                if connected, viewModel.activeSubscriptionID != nil {
                    Button {
                        Task { await viewModel.runSimpleHealthCheck() }
                    } label: {
                        Label("换条最快的", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .buttonStyle(.bordered)
                    .disabled(isCheckingHealth || viewModel.isBatchDiagnosing)
                }
                Spacer()
            }
        }
        .padding(18)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(connected ? Color.green.opacity(0.4) : Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private var latencyColor: Color {
        guard let ms = viewModel.currentLineLatencyMS else { return .secondary }
        switch SimpleCopy.latencyTier(ms) {
        case .fast: return .green
        case .normal: return .orange
        case .slow: return .red
        }
    }

    // MARK: - 粘贴框

    private var pasteCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("把机场发你的链接贴进来")
                .font(.callout.weight(.semibold))
            HStack(alignment: .top, spacing: 10) {
                TextField("粘贴链接，自动搞定", text: $importInput, axis: .vertical)
                    .textFieldStyle(.roundedBorder)
                    .lineLimit(1...3)
                    .font(.callout)
                    .disabled(viewModel.isImportingSubscription)

                if viewModel.isImportingSubscription {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("导入中")
                    }
                    .frame(minWidth: 76)
                } else if viewModel.isConnectingEngine {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("正在启动引擎…")
                    }
                    .frame(minWidth: 76)
                } else if !importInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Button {
                        runImport(input: importInput)
                    } label: {
                        Label("导入", systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.isConnectingEngine)
                    .help("识别不了时点这里手动导入，没连上会自动先启动引擎")
                }
            }
            HStack(spacing: 8) {
                Button {
                    if let file = viewModel.pickSubscriptionNodeFile() {
                        importInput = file.text
                    }
                } label: {
                    Label("从文件导入", systemImage: "doc.badge.plus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isConnectingEngine || viewModel.isImportingSubscription)

                Text("粘贴即导入，自动挑最快的线路")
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
              !viewModel.isImportingSubscription else { return }
        autoImportTask = Task { @MainActor in
            try? await Task.sleep(nanoseconds: 400_000_000)
            guard !Task.isCancelled else { return }
            guard importInput.trimmingCharacters(in: .whitespacesAndNewlines) == trimmed else { return }
            guard await viewModel.ensureEngineConnected() else { return }
            lastAutoImportCandidate = trimmed
            runImport(input: trimmed)
        }
    }

    private func runImport(input: String) {
        Task {
            guard await viewModel.ensureEngineConnected() else { return }
            let ok = await viewModel.importSubscriptionAuto(input: input)
            if ok {
                importInput = ""
            }
        }
    }

    // MARK: - 其他服务（多订阅）

    private var otherServicesSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(otherSubscriptions) { sub in
                let current = viewModel.currentTunnel(forSubscriptionID: sub.id)
                StatusCardView(
                    sub: sub,
                    isActive: false,
                    isConnected: viewModel.isEngineConnected && viewModel.status.running,
                    isProbing: viewModel.autoProbingSubscriptionIDs.contains(sub.id),
                    isRefreshing: viewModel.refreshingSubscriptionIDs.contains(sub.id),
                    currentNodeName: current.tunnel?.name,
                    currentReport: current.report,
                    topNodes: viewModel.topNodeChoices(forSubscriptionID: sub.id).map {
                        StatusCardView.NodeChoice(id: $0.id, name: $0.name, latencyMS: $0.latencyMS, healthy: $0.healthy)
                    },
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
                        viewModel.proModeEnabled = true
                        viewModel.selectedSection = .subscriptions
                    },
                    onDelete: {
                        Task { await viewModel.deleteSubscription(id: sub.id) }
                    }
                )
            }
            if hiddenServiceCount > 0 || showAllServices {
                Button {
                    withAnimation(.easeInOut(duration: 0.18)) { showAllServices.toggle() }
                } label: {
                    Label(
                        showAllServices ? "收起" : "还有 \(hiddenServiceCount) 个服务",
                        systemImage: showAllServices ? "chevron.up" : "chevron.down"
                    )
                }
                .buttonStyle(.borderless)
                .font(.caption.weight(.medium))
            }
        }
    }

    // MARK: - 什么 App 走哪条线

    /// Running apps + apps with explicit routes + apps added via 「+ 添加 App」.
    private var routingRows: [InstalledAppInfo] {
        var rows = viewModel.simpleRoutingApps
        var known = Set(rows.map(\.policyMatchToken))
        for token in extraAppTokens.sorted() where !known.contains(token) {
            if let app = viewModel.installedApps.first(where: { $0.policyMatchToken == token }) {
                rows.append(app)
                known.insert(token)
            }
        }
        return rows
    }

    /// Installed apps not yet listed, for the 「+ 添加 App」 picker.
    private var addableApps: [InstalledAppInfo] {
        let listed = Set(routingRows.map(\.policyMatchToken))
        return viewModel.installedApps.filter { !listed.contains($0.policyMatchToken) }
    }

    private var appRoutingSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("什么 App 走哪条线")
                    .font(.callout.weight(.semibold))
                Spacer()
                Menu {
                    ForEach(addableApps) { app in
                        Button {
                            extraAppTokens.insert(app.policyMatchToken)
                        } label: {
                            Text(app.name)
                        }
                    }
                    if addableApps.isEmpty {
                        Text("没有更多可添加的 App")
                    }
                } label: {
                    Label("添加 App", systemImage: "plus")
                        .font(.caption.weight(.medium))
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                Button {
                    Task { await viewModel.refreshInstalledApps() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("刷新正在运行的 App 列表")
            }

            if routingRows.isEmpty {
                Text("还没看到正在运行的 App。打开几个 App 后点右上角刷新。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(routingRows) { app in
                    appRouteRow(app)
                }
            }

            Text("不单独设置的 App 跟着默认走：\(viewModel.currentLineLabel)")
                .font(.caption2)
                .foregroundStyle(.tertiary)
        }
        .padding(16)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private func appRouteRow(_ app: InstalledAppInfo) -> some View {
        let route = viewModel.simpleRoute(forAppToken: app.policyMatchToken)
        return HStack(spacing: 10) {
            Image(nsImage: InstalledAppScanner.icon(for: app))
                .resizable()
                .frame(width: 22, height: 22)
            Text(app.name)
                .font(.callout.weight(.medium))
                .lineLimit(1)
            if route == nil {
                Text("跟随默认")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
            Spacer()
            if route != nil {
                Button {
                    Task { await viewModel.setSimpleRoute(forApp: app, choice: nil) }
                } label: {
                    Text("跟随默认")
                        .font(.caption2)
                }
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
            }
            Picker("", selection: Binding<SimpleRouteChoice?>(
                get: { viewModel.simpleRoute(forAppToken: app.policyMatchToken) },
                set: { newValue in
                    Task { await viewModel.setSimpleRoute(forApp: app, choice: newValue) }
                }
            )) {
                Text("走代理").tag(SimpleRouteChoice?.some(.proxy))
                Text("不走").tag(SimpleRouteChoice?.some(.direct))
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 150)
        }
        .padding(.vertical, 3)
    }

    // MARK: - 出问题了？

    private var fixItRow: some View {
        Button {
            showDiagnosis = true
            isCheckingHealth = true
            Task {
                await viewModel.runSimpleDiagnosis()
                isCheckingHealth = false
            }
        } label: {
            HStack(spacing: 8) {
                if isCheckingHealth || viewModel.isBatchDiagnosing {
                    ProgressView().controlSize(.small)
                    Text("正在帮你检查…")
                } else {
                    Image(systemName: "stethoscope")
                    Text("出问题了？点我检查一下")
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            .padding(14)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(Color.primary.opacity(0.08), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .disabled(isCheckingHealth)
    }

    // MARK: - Footer

    private var footerRow: some View {
        HStack {
            Spacer()
            Button {
                showSimpleSettings = true
            } label: {
                Label("设置", systemImage: "gearshape")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
            Button {
                enterProMode()
            } label: {
                Label("专业模式", systemImage: "ellipsis.circle")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
        }
    }
}

// MARK: - 小白设置（只露 3 项）

/// Simple-mode settings sheet: launch-at-login, notifications, pro mode.
/// Every other option lives in the pro settings page untouched.
private struct SimpleSettingsView: View {
    @ObservedObject var viewModel: FlowGateViewModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("设置")
                .font(.title2.bold())

            Toggle(isOn: Binding(
                get: { viewModel.launchAtLoginEnabled },
                set: { viewModel.setLaunchAtLogin($0) }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("开机自动启动")
                    Text("登录后自动帮你连上。")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .toggleStyle(.switch)

            Toggle(isOn: Binding(
                get: { viewModel.notificationsEnabled },
                set: { viewModel.notificationsEnabled = $0 }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("掉线时通知我")
                    Text("连接意外断开时弹一条系统通知。")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .toggleStyle(.switch)

            Toggle(isOn: Binding(
                get: { viewModel.proModeEnabled },
                set: { viewModel.proModeEnabled = $0 }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("专业模式")
                    Text("打开完整控制台：出口通道、流向策略、诊断沙盒、高级 DNS。给会折腾的人用的。")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .toggleStyle(.switch)

            Spacer()

            HStack {
                Spacer()
                Button("完成") { dismiss() }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(22)
        .frame(width: 380, height: 300)
    }
}

// MARK: - 一键诊断结果（出问题了？）

/// Shows the running check, then a one-sentence human conclusion plus a
/// tappable fix button (e.g. 「这条线路卡在认证 … 建议换到 X」[换到这条]).
private struct SimpleDiagnosisSheet: View {
    @ObservedObject var viewModel: FlowGateViewModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 8) {
                Image(systemName: "stethoscope")
                    .foregroundStyle(Color.accentColor)
                Text("检查这条线通不通")
                    .font(.title3.bold())
            }

            if viewModel.isSimpleDiagnosing {
                HStack(spacing: 10) {
                    ProgressView().controlSize(.small)
                    Text("正在逐条检查你的线路，通常几秒钟…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            } else if let d = viewModel.simpleDiagnosis {
                VStack(alignment: .leading, spacing: 10) {
                    Text(d.headline)
                        .font(.callout.weight(.semibold))
                        .fixedSize(horizontal: false, vertical: true)
                    if !d.detail.isEmpty {
                        Text(d.detail)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    HStack(spacing: 10) {
                        if d.fix != .none {
                            Button {
                                Task {
                                    await viewModel.applySimpleDiagnosisFix()
                                    dismiss()
                                }
                            } label: {
                                Text(d.fixLabel)
                            }
                            .buttonStyle(.borderedProminent)
                        }
                        Button("再查一次") {
                            Task { await viewModel.runSimpleDiagnosis() }
                        }
                        .buttonStyle(.bordered)
                    }
                }
            } else {
                Text("没有发现结果，再点一次「出问题了」试试。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Divider()
            HStack {
                Text("想看逐步排查细节？")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("去专业模式看") {
                    UserDefaults.standard.set(true, forKey: "flowgate.proModeHintShown")
                    viewModel.proModeEnabled = true
                    viewModel.selectedSection = .diagnostics
                    dismiss()
                }
                .buttonStyle(.link)
                .font(.caption)
            }
        }
        .padding(20)
        .frame(width: 420, height: 260)
    }
}
