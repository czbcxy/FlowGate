import AppKit
import FlowGateCore
import SwiftUI

@MainActor
final class FlowGateAppDelegate: NSObject, NSApplicationDelegate {
    weak var viewModel: FlowGateViewModel?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Set original clean-room prism icon at runtime for Dock & window switcher.
        NSApp.applicationIconImage = AppIconRenderer.makeNSImage(size: 512)
        // Keep standard readOnly window sharing so screen capture tools always work cleanly.
        for window in NSApp.windows {
            window.sharingType = .readOnly
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        viewModel?.shutdownForApplicationExit()
    }
}

@main
struct FlowGateDesktopApp: App {
    @NSApplicationDelegateAdaptor(FlowGateAppDelegate.self) private var appDelegate
    @StateObject private var viewModel = FlowGateViewModel()

    var body: some Scene {
        WindowGroup("FlowGate", id: "main") {
            MainSplitView(viewModel: viewModel)
                .frame(minWidth: 920, minHeight: 620)
                .onAppear {
                    appDelegate.viewModel = viewModel
                    NSApp.applicationIconImage = AppIconRenderer.makeNSImage(size: 512)
                    Task {
                        await viewModel.bootstrapIfNeeded()
                    }
                }
        }
        .defaultSize(width: 1180, height: 760)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("新建流向策略") {
                    viewModel.selectedSection = .policies
                    viewModel.openNewPolicySheet()
                }
                .keyboardShortcut("n", modifiers: [.command])
                .disabled(viewModel.isSimpleMode)
            }
        }

        MenuBarExtra {
            MenuBarContentView(viewModel: viewModel)
        } label: {
            MenuBarStatusLabel(viewModel: viewModel)
        }
        .menuBarExtraStyle(.window)
    }
}
