import FlowGateCore
import SwiftUI

struct MainSplitView: View {
    @ObservedObject var viewModel: FlowGateViewModel

    var body: some View {
        Group {
            if viewModel.isSimpleMode {
                SimpleModeView(viewModel: viewModel)
            } else {
                proSplitView
            }
        }
        .sheet(isPresented: $viewModel.isPolicyEditorPresented) {
            if let draft = viewModel.policyEditorDraft {
                PolicyEditorSheet(
                    initialPolicy: draft,
                    isEditingExisting: viewModel.isEditingExistingPolicy,
                    availableTargets: viewModel.config.availableTargets,
                    installedApps: viewModel.installedApps,
                    onRefreshApps: {
                        Task { await viewModel.refreshInstalledApps() }
                    },
                    onSave: { saved in
                        viewModel.isPolicyEditorPresented = false
                        Task { await viewModel.upsertPolicy(saved) }
                    },
                    onCancel: {
                        viewModel.isPolicyEditorPresented = false
                    }
                )
            }
        }
    }

    private var proSplitView: some View {
        NavigationSplitView {
            List(SidebarSection.allCases, selection: $viewModel.selectedSection) { section in
                Label(section.title, systemImage: section.iconName)
                    .tag(section)
                    .padding(.vertical, 2)
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 170, ideal: 196, max: 230)
            .safeAreaInset(edge: .bottom) {
                SidebarStatusFooter(viewModel: viewModel)
            }
        } detail: {
            VStack(spacing: 0) {
                if let banner = viewModel.banner {
                    BannerStrip(banner: banner) {
                        viewModel.dismissBanner()
                    }
                }

                // Active page content
                Group {
                    switch viewModel.selectedSection {
                    case .overview:
                        OverviewView(viewModel: viewModel)
                    case .subscriptions:
                        SubscriptionsView(viewModel: viewModel)
                    case .policies:
                        PoliciesView(viewModel: viewModel)
                    case .tunnels:
                        TunnelsView(viewModel: viewModel)
                    case .diagnostics:
                        DiagnosticsView(viewModel: viewModel)
                    case .settings:
                        SettingsView(viewModel: viewModel)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)

                Divider()

                // Collapsible bottom Live Flow Timeline
                LiveFlowTimelineView(viewModel: viewModel)
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .automatic) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(viewModel.isEngineConnected ? Color.green : Color.orange)
                        .frame(width: 8, height: 8)
                    Text(viewModel.isEngineConnected ? viewModel.status.mode.shortName : "离线")
                        .font(.caption.weight(.medium))
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(Color.primary.opacity(0.06), in: Capsule())

                Button {
                    withAnimation(.easeInOut(duration: 0.2)) {
                        viewModel.timelineExpanded.toggle()
                    }
                } label: {
                    Label(
                        viewModel.timelineExpanded ? "收起流向时间线" : "展开流向时间线",
                        systemImage: viewModel.timelineExpanded ? "rectangle.bottomhalf.inset.filled" : "rectangle.bottomhalf.filled"
                    )
                }
                .help("展开或收起底部实时流向时间线")
            }
        }
    }
}

private struct SidebarStatusFooter: View {
    @ObservedObject var viewModel: FlowGateViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Divider()
            HStack(spacing: 8) {
                Image(nsImage: AppIconRenderer.makeNSImage(size: 28))
                    .resizable()
                    .frame(width: 24, height: 24)
                    .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                VStack(alignment: .leading, spacing: 1) {
                    Text(viewModel.status.profileName)
                        .font(.caption.weight(.semibold))
                        .lineLimit(1)
                    Text("↑\(FlowGateFormat.rate(viewModel.status.traffic.txBytesPerSec)) · ↓\(FlowGateFormat.rate(viewModel.status.traffic.rxBytesPerSec))")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            .padding(.horizontal, 12)
            .padding(.bottom, 10)
        }
    }
}

struct BannerStrip: View {
    let banner: BannerMessage
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: iconName)
                .foregroundStyle(tintColor)
            Text(banner.text)
                .font(.callout)
                .lineLimit(2)
            Spacer()
            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(tintColor.opacity(0.12))
        .overlay(alignment: .bottom) { Divider() }
    }

    private var iconName: String {
        switch banner.level {
        case .info: return "info.circle.fill"
        case .success: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }

    private var tintColor: Color {
        switch banner.level {
        case .info: return .blue
        case .success: return .green
        case .warning: return .orange
        case .error: return .red
        }
    }
}
