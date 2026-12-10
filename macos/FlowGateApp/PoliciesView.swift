import AppKit
import FlowGateCore
import SwiftUI
import UniformTypeIdentifiers

struct PoliciesView: View {
    @ObservedObject var viewModel: FlowGateViewModel
    @State private var selectedTemplateForApply: TemplateInfo?
    @State private var templateProxyAddress: String = "127.0.0.1:1080"
    @State private var templateProxyType: TunnelType = .socks5

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Top bar
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("流向策略")
                        .font(.title2.bold())
                    Text("自上而下依次匹配，支持拖拽排序与祖先进程树自动覆盖子进程")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    viewModel.openNewPolicySheet()
                } label: {
                    Label("新建策略", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
            }
            .padding(.horizontal, 20)
            .padding(.top, 16)
            .padding(.bottom, 12)

            // 6 Built-in Scenario Templates Strip
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label("一键场景策略模板（6 套原生预设）", systemImage: "sparkles")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Text("点击卡片即可一键预览参数并热生效")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 20)

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 10) {
                        ForEach(displayedTemplates) { tpl in
                            TemplateScenarioCard(template: tpl) {
                                templateProxyAddress = viewModel.config.tunnels.first?.address ?? "127.0.0.1:1080"
                                selectedTemplateForApply = tpl
                            }
                        }
                    }
                    .padding(.horizontal, 20)
                    .padding(.vertical, 2)
                }
            }
            .padding(.bottom, 10)

            Divider()

            // Ordered Policy List (Drag-and-drop reorderable)
            if viewModel.config.policies.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "arrow.triangle.branch")
                        .font(.system(size: 34))
                        .foregroundStyle(.secondary)
                    Text("当前尚未配置自定义流向策略")
                        .font(.headline)
                    Text("点击上方 6 套场景模板快速起步，或点击右上角「新建策略」图形化选择运行中 App。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List {
                    ForEach(Array(viewModel.config.policies.enumerated()), id: \.element.id) { index, policy in
                        PolicyRowView(
                            index: index + 1,
                            policy: policy,
                            targetLabel: viewModel.config.displayName(forTarget: policy.target),
                            canMoveUp: index > 0,
                            canMoveDown: index < viewModel.config.policies.count - 1,
                            onToggle: { enabled in
                                Task { await viewModel.togglePolicy(id: policy.id, enabled: enabled) }
                            },
                            onMoveUp: {
                                Task { await viewModel.movePolicy(at: index, offset: -1) }
                            },
                            onMoveDown: {
                                Task { await viewModel.movePolicy(at: index, offset: 1) }
                            },
                            onEdit: {
                                viewModel.openNewPolicySheet(prefilled: policy)
                            },
                            onDelete: {
                                Task { await viewModel.deletePolicy(id: policy.id) }
                            }
                        )
                    }
                    .onMove { source, destination in
                        Task { await viewModel.movePolicies(from: source, to: destination) }
                    }
                }
                .listStyle(.inset)
            }

            Divider()

            // Fallback default_target bar
            HStack(spacing: 12) {
                Label("兜底默认出口（未命中上述任意策略时）", systemImage: "flag.checkered")
                    .font(.subheadline.weight(.medium))
                Spacer()
                Picker("默认出口", selection: Binding(
                    get: { viewModel.config.defaultTarget },
                    set: { newTarget in
                        var updated = viewModel.config
                        updated.defaultTarget = newTarget
                        Task { await viewModel.commitConfig(updated, successMessage: "已更新兜底默认出口。") }
                    }
                )) {
                    ForEach(viewModel.config.availableTargets, id: \.id) { item in
                        Text(item.label).tag(item.id)
                    }
                }
                .frame(width: 240)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 10)
            .background(Color(nsColor: .controlBackgroundColor))
        }
        .sheet(item: $selectedTemplateForApply) { tpl in
            TemplateApplySheet(
                template: tpl,
                proxyAddress: $templateProxyAddress,
                proxyType: $templateProxyType,
                onApply: { opts in
                    selectedTemplateForApply = nil
                    Task { await viewModel.applyTemplate(id: tpl.id, options: opts) }
                },
                onCancel: {
                    selectedTemplateForApply = nil
                }
            )
        }
    }

    private var displayedTemplates: [TemplateInfo] {
        if !viewModel.templates.isEmpty {
            return viewModel.templates
        }
        return [
            TemplateInfo(id: "ai_tools_routing", name: "AI 工具分流", description: "Cursor/Claude/OpenAI/Gemini 客户端与 API 走指定通道", category: "AI & 效率"),
            TemplateInfo(id: "dev_terminal_git", name: "开发终端与 Git 走指定通道", description: "终端及其派生 git/ssh/go/npm 子进程走开发通道", category: "开发工程"),
            TemplateInfo(id: "app_corp_tunnel", name: "指定 App 强制走公司通道", description: "指定企业应用及子进程强制路由到公司出口", category: "企业办公"),
            TemplateInfo(id: "app_block_network", name: "某 App 彻底拦截断网", description: "对指定应用及派生子进程立即执行 REJECT 断网", category: "安全控制"),
            TemplateInfo(id: "lan_local_direct_first", name: "内网与本地直连优先", description: "RFC 1918 私网与 .local/.lan 直连，公网走默认通道", category: "网络基础"),
            TemplateInfo(id: "browser_only_proxy", name: "仅浏览器走代理", description: "仅主流浏览器及其渲染进程走代理，其他直连", category: "轻量代理"),
        ]
    }
}

private struct TemplateScenarioCard: View {
    let template: TemplateInfo
    let onTap: () -> Void

    var body: some View {
        Button(action: onTap) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Image(systemName: iconName)
                        .foregroundStyle(Color.accentColor)
                    Spacer()
                    Text(template.category)
                        .font(.caption2.weight(.medium))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.12), in: Capsule())
                        .foregroundStyle(Color.accentColor)
                }
                Text(template.name)
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(template.description)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            .padding(10)
            .frame(width: 215, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(Color.primary.opacity(0.1), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    private var iconName: String {
        switch template.id {
        case "ai_tools_routing": return "sparkles"
        case "dev_terminal_git": return "terminal.fill"
        case "app_corp_tunnel": return "building.2.fill"
        case "app_block_network": return "hand.raised.slash.fill"
        case "lan_local_direct_first": return "house.and.flag.fill"
        case "browser_only_proxy": return "safari.fill"
        default: return "wand.and.stars"
        }
    }
}

private struct PolicyRowView: View {
    let index: Int
    let policy: PolicyConfig
    let targetLabel: String
    let canMoveUp: Bool
    let canMoveDown: Bool
    let onToggle: (Bool) -> Void
    let onMoveUp: () -> Void
    let onMoveDown: () -> Void
    let onEdit: () -> Void
    let onDelete: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Text("#\(index)")
                .font(.caption.monospacedDigit().bold())
                .foregroundStyle(.secondary)
                .frame(width: 28, alignment: .trailing)

            Toggle("", isOn: Binding(get: { policy.enabled }, set: { onToggle($0) }))
                .toggleStyle(.switch)
                .labelsHidden()
                .controlSize(.small)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(policy.name)
                        .font(.headline)
                        .foregroundStyle(policy.enabled ? .primary : .secondary)
                    if let desc = policy.description, !desc.isEmpty {
                        Text(desc)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                matchChipsRow
            }

            Spacer()

            targetBadge

            HStack(spacing: 4) {
                Button(action: onMoveUp) {
                    Image(systemName: "chevron.up")
                }
                .buttonStyle(.borderless)
                .disabled(!canMoveUp)
                .help("上移优先级")

                Button(action: onMoveDown) {
                    Image(systemName: "chevron.down")
                }
                .buttonStyle(.borderless)
                .disabled(!canMoveDown)
                .help("下移优先级")

                Button(action: onEdit) {
                    Image(systemName: "pencil")
                }
                .buttonStyle(.borderless)
                .help("编辑策略")

                Button(role: .destructive, action: onDelete) {
                    Image(systemName: "trash")
                }
                .buttonStyle(.borderless)
                .help("删除策略")
            }
        }
        .padding(.vertical, 6)
        .opacity(policy.enabled ? 1.0 : 0.65)
    }

    private var matchChipsRow: some View {
        HStack(spacing: 6) {
            if let procs = policy.match.processes, !procs.isEmpty {
                let suffix = policy.match.effectiveIncludeDescendants ? " (+子进程)" : ""
                PolicyChip(icon: "app.badge", text: "\(procs.prefix(3).joined(separator: ", "))\(procs.count > 3 ? " 等\(procs.count)项" : "")\(suffix)", tint: .indigo)
            }
            let domainCount = (policy.match.domains?.count ?? 0) + (policy.match.domainSuffixes?.count ?? 0) + (policy.match.domainWildcards?.count ?? 0)
            if domainCount > 0 {
                let preview = (policy.match.domainSuffixes ?? policy.match.domains ?? policy.match.domainWildcards ?? []).prefix(2).joined(separator: ", ")
                PolicyChip(icon: "globe", text: "\(preview)\(domainCount > 2 ? " +\(domainCount - 2)" : "")", tint: .blue)
            }
            if let cidrs = policy.match.cidrs, !cidrs.isEmpty {
                PolicyChip(icon: "network", text: "CIDR ×\(cidrs.count)", tint: .teal)
            }
            if let ports = policy.match.ports, !ports.isEmpty {
                PolicyChip(icon: "number", text: "端口 \(ports.joined(separator: ","))", tint: .orange)
            }
            if let protos = policy.match.protocols, !protos.isEmpty {
                PolicyChip(icon: "arrow.left.arrow.right", text: protos.joined(separator: "/").uppercased(), tint: .purple)
            }
        }
    }

    private var targetBadge: some View {
        let tint: Color = policy.target == "DIRECT" ? .green : (policy.target == "REJECT" ? .red : .blue)
        return Text(targetLabel)
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(tint.opacity(0.14), in: Capsule())
            .foregroundStyle(tint)
    }
}

private struct PolicyChip: View {
    let icon: String
    let text: String
    let tint: Color

    var body: some View {
        HStack(spacing: 3) {
            Image(systemName: icon)
                .font(.caption2)
            Text(text)
                .font(.caption2)
                .lineLimit(1)
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(tint.opacity(0.11), in: Capsule())
        .foregroundStyle(tint)
    }
}

// MARK: - Policy Editor Sheet with Running App Icon Picker & Drag-Drop

struct PolicyEditorSheet: View {
    let isEditingExisting: Bool
    let availableTargets: [(id: String, label: String)]
    let installedApps: [InstalledAppInfo]
    let onRefreshApps: () -> Void
    let onSave: (PolicyConfig) -> Void
    let onCancel: () -> Void

    @State private var policyID: String
    @State private var name: String
    @State private var descriptionText: String
    @State private var enabled: Bool
    @State private var target: String

    @State private var selectedProcesses: [String]
    @State private var customProcessInput: String = ""
    @State private var includeDescendants: Bool
    @State private var appSearchText: String = ""
    @State private var isDropTargeted: Bool = false

    @State private var domainSuffixesText: String
    @State private var exactDomainsText: String
    @State private var wildcardDomainsText: String
    @State private var cidrsText: String
    @State private var portsText: String
    @State private var matchTCP: Bool
    @State private var matchUDP: Bool

    init(
        initialPolicy: PolicyConfig,
        isEditingExisting: Bool,
        availableTargets: [(id: String, label: String)],
        installedApps: [InstalledAppInfo],
        onRefreshApps: @escaping () -> Void,
        onSave: @escaping (PolicyConfig) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.isEditingExisting = isEditingExisting
        self.availableTargets = availableTargets
        self.installedApps = installedApps
        self.onRefreshApps = onRefreshApps
        self.onSave = onSave
        self.onCancel = onCancel

        _policyID = State(initialValue: initialPolicy.id)
        _name = State(initialValue: initialPolicy.name)
        _descriptionText = State(initialValue: initialPolicy.description ?? "")
        _enabled = State(initialValue: initialPolicy.enabled)
        _target = State(initialValue: initialPolicy.target)
        _selectedProcesses = State(initialValue: initialPolicy.match.processes ?? [])
        _includeDescendants = State(initialValue: initialPolicy.match.effectiveIncludeDescendants)
        _domainSuffixesText = State(initialValue: (initialPolicy.match.domainSuffixes ?? []).joined(separator: ", "))
        _exactDomainsText = State(initialValue: (initialPolicy.match.domains ?? []).joined(separator: ", "))
        _wildcardDomainsText = State(initialValue: (initialPolicy.match.domainWildcards ?? []).joined(separator: ", "))
        _cidrsText = State(initialValue: (initialPolicy.match.cidrs ?? []).joined(separator: ", "))
        _portsText = State(initialValue: (initialPolicy.match.ports ?? []).joined(separator: ", "))
        let protos = Set((initialPolicy.match.protocols ?? []).map { $0.lowercased() })
        _matchTCP = State(initialValue: protos.contains("tcp"))
        _matchUDP = State(initialValue: protos.contains("udp"))
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(isEditingExisting ? "编辑流向策略" : "新建流向策略")
                    .font(.title3.bold())
                Spacer()
                Button("取消", action: onCancel)
                Button("保存并生效") {
                    savePolicy()
                }
                .buttonStyle(.borderedProminent)
                .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            .padding(16)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    // Basic info
                    GroupBox("基本信息与出口目标") {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack(spacing: 12) {
                                TextField("策略名称（例如：开发终端走代理）", text: $name)
                                    .textFieldStyle(.roundedBorder)
                                Toggle("启用", isOn: $enabled)
                                    .toggleStyle(.switch)
                            }
                            TextField("备注说明（可选）", text: $descriptionText)
                                .textFieldStyle(.roundedBorder)
                            Picker("命中后出口目标", selection: $target) {
                                ForEach(availableTargets, id: \.id) { item in
                                    Text(item.label).tag(item.id)
                                }
                            }
                        }
                        .padding(8)
                    }

                    // Visual App Picker + Ancestor Tree Toggle + Drag-drop .app
                    GroupBox {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Toggle(isOn: $includeDescendants) {
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text("同时匹配子进程（祖先树）")
                                            .font(.subheadline.weight(.semibold))
                                        Text("自动覆盖终端派生的 git/ssh/go/npm，以及浏览器与 Electron IDE 的所有 Helper 子进程。")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .toggleStyle(.switch)
                            }
                            .padding(8)
                            .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))

                            // Selected process tokens
                            if !selectedProcesses.isEmpty {
                                ScrollView(.horizontal, showsIndicators: false) {
                                    HStack(spacing: 6) {
                                        ForEach(selectedProcesses, id: \.self) { token in
                                            HStack(spacing: 4) {
                                                Text(token)
                                                    .font(.caption.monospaced())
                                                Button {
                                                    selectedProcesses.removeAll { $0 == token }
                                                } label: {
                                                    Image(systemName: "xmark.circle.fill")
                                                        .font(.caption)
                                                }
                                                .buttonStyle(.plain)
                                            }
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 4)
                                            .background(Color.indigo.opacity(0.14), in: Capsule())
                                        }
                                    }
                                }
                            }

                            // Manual CLI/binary input + Finder .app drag-and-drop zone
                            HStack(spacing: 8) {
                                TextField("手动添加进程名或路径通配符（如 git, ssh, Cursor.app）", text: $customProcessInput)
                                    .textFieldStyle(.roundedBorder)
                                    .onSubmit(addCustomProcess)
                                Button("添加", action: addCustomProcess)
                                    .disabled(customProcessInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            }

                            HStack {
                                Image(systemName: "magnifyingglass")
                                    .foregroundStyle(.secondary)
                                TextField("搜索运行中或 /Applications 下的 App...", text: $appSearchText)
                                    .textFieldStyle(.plain)
                                Button("刷新列表", action: onRefreshApps)
                                    .buttonStyle(.borderless)
                                    .font(.caption)
                            }
                            .padding(6)
                            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))

                            // Running & Installed App Icon Grid
                            ScrollView {
                                LazyVGrid(columns: [GridItem(.adaptive(minimum: 155), spacing: 8)], spacing: 8) {
                                    ForEach(filteredApps.prefix(48)) { app in
                                        let token = app.policyMatchToken
                                        let isPicked = selectedProcesses.contains(token)
                                        Button {
                                            toggleProcessToken(token, recommendDescendants: app.isMultiProcessContainer)
                                        } label: {
                                            HStack(spacing: 8) {
                                                Image(nsImage: InstalledAppScanner.icon(for: app))
                                                    .resizable()
                                                    .frame(width: 24, height: 24)
                                                VStack(alignment: .leading, spacing: 1) {
                                                    HStack(spacing: 4) {
                                                        Text(app.name)
                                                            .font(.caption.weight(.medium))
                                                            .lineLimit(1)
                                                        if app.isRunning {
                                                            Circle()
                                                                .fill(Color.green)
                                                                .frame(width: 6, height: 6)
                                                        }
                                                    }
                                                    if app.isMultiProcessContainer {
                                                        Text("多进程容器")
                                                            .font(.system(size: 9))
                                                            .foregroundStyle(.indigo)
                                                    } else {
                                                        Text(app.bundleName)
                                                            .font(.system(size: 9))
                                                            .foregroundStyle(.secondary)
                                                            .lineLimit(1)
                                                    }
                                                }
                                                Spacer()
                                                if isPicked {
                                                    Image(systemName: "checkmark.circle.fill")
                                                        .foregroundStyle(Color.accentColor)
                                                }
                                            }
                                            .padding(7)
                                            .background(
                                                RoundedRectangle(cornerRadius: 8)
                                                    .fill(isPicked ? Color.accentColor.opacity(0.14) : Color.primary.opacity(0.03))
                                            )
                                            .overlay(
                                                RoundedRectangle(cornerRadius: 8)
                                                    .stroke(isPicked ? Color.accentColor : Color.primary.opacity(0.08), lineWidth: 1)
                                            )
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                            .frame(height: 180)
                        }
                        .padding(8)
                    } label: {
                        HStack {
                            Label("运行中 App 图标拾取器（支持从访达直接拖入 .app）", systemImage: "square.grid.2x2.fill")
                            Spacer()
                            if isDropTargeted {
                                Text("松开以添加 .app")
                                    .font(.caption.bold())
                                    .foregroundStyle(Color.accentColor)
                            }
                        }
                    }
                    .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
                        handleAppDrop(providers: providers)
                    }

                    // Domain / CIDR / Port / Protocol rules
                    GroupBox("目标域名、网段、端口与协议（非空维度取交集 AND）") {
                        VStack(alignment: .leading, spacing: 10) {
                            LabeledField(label: "域名后缀（逗号分隔，如 openai.com, github.com）", text: $domainSuffixesText)
                            LabeledField(label: "精确域名（逗号分隔，如 api.example.com）", text: $exactDomainsText)
                            LabeledField(label: "通配域名（逗号分隔，如 *.internal, *.corp.local）", text: $wildcardDomainsText)
                            LabeledField(label: "目标 CIDR（逗号分隔，如 10.0.0.0/8, 192.168.0.0/16）", text: $cidrsText)
                            HStack(spacing: 12) {
                                LabeledField(label: "端口/范围（如 443, 8000-8999）", text: $portsText)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("协议限定（全不选表示 TCP+UDP）")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    HStack(spacing: 12) {
                                        Toggle("TCP", isOn: $matchTCP)
                                        Toggle("UDP", isOn: $matchUDP)
                                    }
                                }
                            }
                        }
                        .padding(8)
                    }
                }
                .padding(16)
            }
        }
        .frame(width: 700, height: 680)
    }

    private var filteredApps: [InstalledAppInfo] {
        let q = appSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return installedApps }
        return installedApps.filter {
            $0.name.lowercased().contains(q)
                || $0.bundleName.lowercased().contains(q)
                || ($0.bundleIdentifier?.lowercased().contains(q) ?? false)
        }
    }

    private func toggleProcessToken(_ token: String, recommendDescendants: Bool) {
        if let idx = selectedProcesses.firstIndex(of: token) {
            selectedProcesses.remove(at: idx)
        } else {
            selectedProcesses.append(token)
            if recommendDescendants {
                includeDescendants = true
            }
        }
    }

    private func addCustomProcess() {
        let cleaned = customProcessInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return }
        if !selectedProcesses.contains(cleaned) {
            selectedProcesses.append(cleaned)
        }
        customProcessInput = ""
    }

    private func handleAppDrop(providers: [NSItemProvider]) -> Bool {
        var accepted = false
        for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
            accepted = true
            provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                let url: URL?
                if let data = item as? Data {
                    url = URL(dataRepresentation: data, relativeTo: nil)
                } else if let direct = item as? URL {
                    url = direct
                } else {
                    url = nil
                }
                guard let url, let info = InstalledAppScanner.inspectAppBundle(at: url) else { return }
                Task { @MainActor in
                    let token = info.policyMatchToken
                    if !selectedProcesses.contains(token) {
                        selectedProcesses.append(token)
                    }
                    if info.isMultiProcessContainer {
                        includeDescendants = true
                    }
                }
            }
        }
        return accepted
    }

    private func parseCSV(_ raw: String) -> [String]? {
        let items = raw
            .split(whereSeparator: { $0 == "," || $0 == "\n" || $0 == "，" })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        return items.isEmpty ? nil : items
    }

    private func savePolicy() {
        var protos: [String] = []
        if matchTCP { protos.append("tcp") }
        if matchUDP { protos.append("udp") }

        let match = PolicyMatchConfig(
            processes: selectedProcesses.isEmpty ? nil : selectedProcesses,
            includeDescendants: includeDescendants,
            domains: parseCSV(exactDomainsText),
            domainSuffixes: parseCSV(domainSuffixesText),
            domainWildcards: parseCSV(wildcardDomainsText),
            cidrs: parseCSV(cidrsText),
            ports: parseCSV(portsText),
            protocols: protos.isEmpty ? nil : protos
        )

        let policy = PolicyConfig(
            id: policyID,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            enabled: enabled,
            description: descriptionText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : descriptionText.trimmingCharacters(in: .whitespacesAndNewlines),
            match: match,
            target: target
        )
        onSave(policy)
    }
}

private struct LabeledField: View {
    let label: String
    @Binding var text: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            TextField("", text: $text)
                .textFieldStyle(.roundedBorder)
        }
    }
}

private struct TemplateApplySheet: View {
    let template: TemplateInfo
    @Binding var proxyAddress: String
    @Binding var proxyType: TunnelType
    let onApply: (TemplateOptions) -> Void
    let onCancel: () -> Void

    @State private var appsCSV: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("应用模板：\(template.name)")
                .font(.title3.bold())
            Text(template.description)
                .font(.callout)
                .foregroundStyle(.secondary)

            if template.id != "app_block_network" {
                HStack(spacing: 10) {
                    Picker("出口协议", selection: $proxyType) {
                        ForEach(TunnelType.singleHopCases) { t in
                            Text(t.displayName).tag(t)
                        }
                    }
                    .frame(width: 170)

                    TextField("代理地址 (host:port)", text: $proxyAddress)
                        .textFieldStyle(.roundedBorder)
                }
            }

            if template.id == "app_corp_tunnel" || template.id == "app_block_network" {
                VStack(alignment: .leading, spacing: 4) {
                    Text(template.id == "app_block_network" ? "待断网拦截的应用（逗号分隔，留空使用示例）" : "目标企业应用（逗号分隔，留空使用默认集合）")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("例如：Slack.app, Lark.app", text: $appsCSV)
                        .textFieldStyle(.roundedBorder)
                }
            }

            HStack {
                Spacer()
                Button("取消", action: onCancel)
                Button("应用并热生效") {
                    let apps = appsCSV
                        .split(whereSeparator: { $0 == "," || $0 == "，" })
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .filter { !$0.isEmpty }
                    var opts = TemplateOptions(
                        proxyAddress: proxyAddress.trimmingCharacters(in: .whitespacesAndNewlines),
                        proxyType: proxyType.rawValue
                    )
                    if template.id == "app_corp_tunnel" {
                        opts.corpAddress = proxyAddress.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !apps.isEmpty { opts.targetApps = apps }
                    } else if template.id == "app_block_network" && !apps.isEmpty {
                        opts.blockedApps = apps
                    }
                    onApply(opts)
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}
