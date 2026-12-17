import AppKit
import Security
import SwiftUI

@main
struct SquirrelOpsHomeApp: App {
    @Environment(\.openWindow) private var openWindow
    @State private var didPresentDashboard = false
    @State private var appState = AppState()
    @State private var connectionOwner = SensorConnectionOwner()
    @State private var pairingManager = PairingManager(
        client: SensorClient(
            pairingBaseURL: URL(string: "https://localhost")!
        )
    )
    @State private var helpGuideNavigation = HelpGuideNavigation()
    // Evaluated synchronously here, before any scene renders, so the first
    // frame of the window and the menu bar already knows whether to lock.
    @State private var lockController = AppLockController.launch()
    @State private var lockEvents = AppLockSystemEvents()
    @AppStorage("appearanceMode") private var appearanceMode: String = "system"
    private let notificationService = MacNotificationService.shared

    init() {
        // Before anything can reach the network. An upgrade from 2.0.x still
        // has plaintext /config responses in the on-disk URL cache, and
        // redaction on the sensor does not reach a file already written.
        ResponseCacheHygiene.purgeLegacyResponseCacheIfNeeded()
        FontRegistration.registerAllFonts()
    }

    var body: some Scene {
        Window("SquirrelOps Home", id: "main") {
            RootView(
                appState: appState,
                pairingManager: pairingManager,
                lockController: lockController,
                onPaired: { sensor in
                    lockController.didPair(sensor)
                    connectToSensor(sensor)
                }
            )
            .id(ObjectIdentifier(appState))
            .preferredColorScheme(AppearanceMode.resolvedColorScheme(for: appearanceMode))
            .onAppear {
                didPresentDashboard = true
                NSApp.setActivationPolicy(.regular)
                NSApp.activate(ignoringOtherApps: true)
            }
            .task(id: ObjectIdentifier(appState)) {
                installAppLockHandlers()
                notificationService.onOpenAlerts = { [appState, lockController] in
                    if lockController.contentVisible, appState.pairedSensor != nil {
                        appState.selectedDashboardSection = .alerts
                    }
                    WindowActivationController.present(.dashboard) {}
                }
                appState.onAlertNotificationsRequested = {
                    [notificationService, appState, lockController] alerts in
                    Task { @MainActor in
                        guard appState.pairedSensor != nil else { return }
                        await notificationService.deliver(
                            alerts,
                            isSilenced: appState.isSilenced,
                            isLocked: { appState.pairedSensor == nil || !lockController.contentVisible }
                        )
                    }
                }

                // Wire up repair action for auth-failed banner
                appState.onRepairRequested = {
                    forgetPairing()
                }

                // The lock controller read and verified the persisted pairing
                // at launch. Locked apps still connect so monitoring and alert
                // delivery continue; tampered or unreadable states do not.
                if appState.pairedSensor == nil, let sensor = lockController.sensorToConnect {
                    connectToSensor(sensor)
                }
                await notificationService.start()
            }
            .onChange(of: lockController.sensorToConnect) { _, sensor in
                // A later evaluation (Try Again after an unreadable Keychain)
                // can produce a pairing to connect to. Connecting an already
                // connected pairing is a no-op in the connection owner.
                if let sensor, appState.pairedSensor == nil {
                    connectToSensor(sensor)
                }
            }
        }
        .defaultSize(
            width: MainWindowPresentation.setup.contentSize.width,
            height: MainWindowPresentation.setup.contentSize.height
        )
        .commands {
            SquirrelOpsHelpCommands(navigation: helpGuideNavigation)
            DecoyRefreshCommands()
        }

        MenuBarExtra {
            MenuBarView(appState: appState, lockController: lockController)
        } label: {
            MenuBarIcon(status: appState.menuBarStatus, isLocked: !lockController.contentVisible)
                .onAppear {
                    // Restoring only the menu bar leaves the connection and
                    // lock screen uninitialized. Open the unique window once.
                    guard !didPresentDashboard else { return }
                    didPresentDashboard = true
                    openWindow(id: AppWindow.dashboard.rawValue)
                }
        }
        .menuBarExtraStyle(.window)

        Window("SquirrelOps Home Help", id: AppWindow.help.rawValue) {
            HelpGuideView(navigation: helpGuideNavigation)
                .onAppear {
                    NSApp.setActivationPolicy(.regular)
                    NSApp.activate(ignoringOtherApps: true)
                }
        }
        .defaultSize(width: 980, height: 720)
    }

    private func installAppLockHandlers() {
        lockController.onLocked = { [notificationService] in
            Task { await notificationService.removeDetailedAlertNotifications() }
            LockSurfaceSweeper.dismissTransientSurfaces()
        }
        lockController.onReset = {
            connectionOwner.disconnect()
            appState.onRepairRequested = nil
            appState.onAlertNotificationsRequested = nil
            appState.clearSensorSession()
            notificationService.onOpenAlerts = nil
            Task { await notificationService.removeDetailedAlertNotifications() }
            // In-flight view requests keep their old state, never the new dashboard.
            appState = AppState()
            pairingManager = PairingManager(
                client: SensorClient(pairingBaseURL: URL(string: "https://localhost")!)
            )
            if let sensor = lockController.sensorToConnect { connectToSensor(sensor) }
        }
        lockEvents.start { [lockController] trigger in
            lockController.lock(trigger)
        }
        // Notification Center may still hold detailed notifications from
        // the last unlocked session.
        if !lockController.contentVisible {
            Task { await notificationService.removeDetailedAlertNotifications() }
        }
    }

    /// Delete this Mac's pairing (and with it any app lock configuration)
    /// so the setup flow can pair again.
    private func forgetPairing() {
        do {
            try lockController.resetThisMac()
        } catch {
            // Keep the previous repair behaviour if the Keychain refuses:
            // drop the in-memory session regardless.
            let alert = NSAlert(error: error)
            alert.messageText = "Couldn’t remove this pairing"
            alert.runModal()
        }
    }

    private func connectToSensor(_ sensor: PairingManager.PairedSensor) {
        appState.pairedSensor = sensor
        do {
            try connectionOwner.connect(to: sensor) {
                try makeConnection(to: sensor)
            }
        } catch {
            // Missing or unreadable paired credentials are an authentication
            // failure. Never reinterpret them as pairing-time TOFU.
            appState.sensorClient = nil
            appState.connectionState = .authFailed
            return
        }
    }

    private func makeConnection(to sensor: PairingManager.PairedSensor) throws -> SensorConnectionService {
        let caCertData = try PairingManager.loadCACertificateData(for: sensor)
        let clientIdentity = try PairingManager.loadClientIdentity(for: sensor)

        let client = SensorClient(
            baseURL: sensor.baseURL,
            certFingerprint: sensor.certFingerprint,
            caCertData: caCertData,
            clientIdentity: clientIdentity
        )
        appState.sensorClient = client
        // WebSocket requires wss:// scheme instead of https://
        var wsComponents = URLComponents(url: sensor.baseURL.appendingPathComponent("ws/events"), resolvingAgainstBaseURL: false)!
        wsComponents.scheme = "wss"
        let wsURL = wsComponents.url!
        let wsDelegate = TLSPinningDelegate(
            serverTrustMode: .pinnedCA(caCertData),
            clientIdentity: clientIdentity
        )
        let wsSession = URLSession(configuration: .default, delegate: wsDelegate, delegateQueue: nil)
        let wsManager = WebSocketManager(url: wsURL, session: wsSession)

        return SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            appState: appState,
            localSensorProbe: { [pairingManager] in
                await pairingManager.detectLocalSensor() != nil
            },
            offlineDelivery: { [appState] alert in
                guard await MainActor.run(body: { appState.pairedSensor == sensor }) else { return }
                await OfflineAlertDispatcher.shared.deliver(
                    alert,
                    detail: "The SquirrelOps Home app has not been able to reach the sensor for five minutes."
                )
            },
            onEvent: { [appState] frame in
                Task { @MainActor in
                    guard appState.pairedSensor == sensor else { return }
                    WSEventProcessor.process(frame, into: appState)
                }
            }
        )
    }
}
