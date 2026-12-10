import SwiftUI

/// Root content view: the app lock screen while sensor content is hidden,
/// otherwise the setup flow or the dashboard.
///
/// The lock check comes first and the controller is evaluated before the
/// first frame, so no data view is ever built while the app is locked.
struct RootView: View {
    let appState: AppState
    let pairingManager: PairingManager
    let lockController: AppLockController
    var onPaired: ((PairingManager.PairedSensor) -> Void)?

    var body: some View {
        Group {
            switch RootContent.select(lock: lockController, appState: appState) {
            case .lockScreen:
                AppLockScreenView(lock: lockController, appState: appState)
            case .dashboard(let showCriticalPrompt):
                ZStack {
                    DashboardView(appState: appState)
                    if showCriticalPrompt {
                        CriticalAlertModal(appState: appState)
                    }
                }
            case .setup:
                SetupFlow(pairingManager: pairingManager) { sensor in
                    onPaired?(sensor)
                }
            }
        }
        .environment(lockController)
        .background(
            MainWindowPresentationReader(
                presentation: .forPairingState(
                    isPaired: appState.isPaired || lockController.sensor != nil
                )
            )
        )
    }
}

/// Which root the main window shows. The lock check is first: no state of
/// the pairing or the alerts can bring a data view forward while locked.
enum RootContent: Equatable {
    case lockScreen
    case dashboard(showCriticalPrompt: Bool)
    case setup

    @MainActor
    static func select(lock: AppLockController, appState: AppState) -> RootContent {
        guard lock.contentVisible else { return .lockScreen }
        if appState.isPaired {
            return .dashboard(showCriticalPrompt: appState.shouldPresentCriticalAlertModal)
        }
        return .setup
    }
}
