import Foundation
import Testing

@testable import SquirrelOpsHome

/// While locked, nothing outside the lock screen may carry sensor data.
@Suite("App lock redaction")
@MainActor
struct AppLockRedactionTests {
    private let alert = AlertSummary(
        id: 812,
        alertType: "decoy.credential_trip",
        severity: "critical",
        title: "Credential used on Office NAS",
        sourceIp: "192.0.2.77",
        createdAt: "2026-12-05T10:00:00Z",
        alertCount: 3
    )

    @Test("A locked notification carries only the fixed notice")
    func lockedNotification() {
        let content = MacNotificationContent.make(for: alert, locked: true)
        #expect(content.title.isEmpty)
        #expect(content.subtitle.isEmpty)
        #expect(content.body == "SquirrelOps Home: alert received. Unlock to view.")
        #expect(content.userInfo.isEmpty)
        #expect(content.identifier == "squirrelops.alert.locked")
        let everything = [content.title, content.subtitle, content.body, content.identifier].joined(separator: " ")
        for secret in ["Credential", "Office", "192.0.2.77", "critical", "Critical", "812", "decoy"] {
            #expect(!everything.contains(secret), "leaked \(secret)")
        }
    }

    @Test("An unlocked notification keeps today's detail")
    func unlockedNotification() {
        let content = MacNotificationContent.make(for: alert, locked: false)
        #expect(content.title == "SquirrelOps Critical Alert")
        #expect(content.body == "Credential used on Office NAS • 192.0.2.77")
        #expect(content.userInfo["alert_id"] as? Int == 812)
        #expect(content.identifier == "squirrelops.alert.812.3")
    }

    @Test("The lock screen shows the critical alert notice without detail")
    func criticalNotice() {
        let state = AppState()
        #expect(LockedPresentation.criticalAlertNotice(for: state) == nil)
        state.alerts = [alert]
        #expect(state.shouldPresentCriticalAlertModal)
        #expect(LockedPresentation.criticalAlertNotice(for: state) == "SquirrelOps Home: alert received. Unlock to view.")
    }

    @Test("The menu bar shows only a lock state while locked", arguments: [
        (AppLockState.locked, "SquirrelOps Home is locked"),
        (AppLockState.evaluating, "SquirrelOps Home is locked"),
        (AppLockState.tampered(.lockRecordMissing), "SquirrelOps Home needs attention"),
        (AppLockState.unavailable("x"), "SquirrelOps Home needs attention"),
    ])
    func menuBarStatus(state: AppLockState, expected: String) {
        #expect(LockedPresentation.menuBarStatus(for: state) == expected)
        #expect(LockedPresentation.menuBarIconName == "lock.shield")
    }

    @Test("Tamper reasons explain themselves without blaming the user")
    func tamperText() {
        for reason in [
            AppLockTamperReason.lockRecordMissing, .lockRecordInvalid, .lockRecordWithoutSeal,
            .pairingSealInvalid, .pairingRecordUnverifiable, .identityUnavailable,
        ] {
            #expect(!LockedPresentation.tamperExplanation(reason).isEmpty)
        }
    }

    @Test("Resetting the pairing clears every sensor-derived value")
    func clearSensorSession() {
        let state = AppState()
        state.pairedSensor = AppLockFixtures.sensor
        state.connectionState = .live
        state.alerts = [alert]
        state.devices = [DeviceSummary(
            id: 1, ipAddress: "192.0.2.5", macAddress: "00:00:5e:00:53:01", hostname: nil, vendor: nil,
            deviceType: "unknown", customName: nil, trustStatus: "unknown",
            trustedScanner: false, isOnline: true, firstSeen: "2026-12-05T00:00:00Z", lastSeen: "2026-12-05T00:00:00Z"
        )]
        state.selectedDashboardSection = .alerts
        state.clearSensorSession()
        #expect(state.pairedSensor == nil)
        #expect(state.connectionState == .disconnected)
        #expect(state.alerts.isEmpty)
        #expect(state.devices.isEmpty)
        #expect(!state.shouldPresentCriticalAlertModal)
        #expect(state.selectedDashboardSection == .dashboard)
    }
}

@Suite("Security key prompt model")
@MainActor
struct SecurityKeyPromptModelTests {
    @Test("A cancelled run that unwinds late does not reset the next run")
    func lateUnwind() async throws {
        let model = SecurityKeyPromptModel()
        model.run { _ in
            // Ignores cancellation for a while, like a CTAPHID cancel drain.
            try? await Task.sleep(for: .milliseconds(200))
            try? await Task.sleep(for: .milliseconds(200))
        }
        model.cancel()
        model.run { model in
            _ = try? await model.requestPIN(.init(attemptsRemaining: 8, minimumLength: 4, previousAttemptWasWrong: false))
        }
        try await Task.sleep(for: .milliseconds(500))
        #expect(model.isActive)
        #expect(model.pinRequest != nil)
        model.pinEntry = "2468"
        model.submitPIN()
        try await Task.sleep(for: .milliseconds(50))
        #expect(!model.isActive)
    }

    @Test("A PIN that breaks the composition rules cannot be submitted")
    func pinValidation() async throws {
        let model = SecurityKeyPromptModel()
        model.run { model in
            _ = try? await model.requestPIN(.init(attemptsRemaining: 8, minimumLength: 6, previousAttemptWasWrong: false))
        }
        try await Task.sleep(for: .milliseconds(50))
        model.pinEntry = "12345"
        #expect(!model.canSubmitPIN)
        model.pinEntry = "123456"
        #expect(model.canSubmitPIN)
        model.cancel()
    }
}

/// Withdrawing detailed notifications runs when the app locks, including at
/// launch. The selection must not depend on the main actor: 2.3.0 crashed on
/// launch when Notification Center answered on its own queue.
@Suite("Detailed notification withdrawal")
struct DetailedNotificationWithdrawalTests {
    @Test("Only detailed alert notifications are withdrawn")
    func selectsDetailedOnly() {
        let delivered = [
            "squirrelops.alert.812.3",
            "squirrelops.alert.locked",
            "squirrelops.alert.9.1",
            "com.example.other",
        ]
        #expect(MacNotificationContent.detailedIdentifiers(in: delivered) == [
            "squirrelops.alert.812.3",
            "squirrelops.alert.9.1",
        ])
    }

    @Test("The selection runs off the main actor")
    func selectsOffMainActor() async {
        let selected = await Task.detached {
            MacNotificationContent.detailedIdentifiers(in: ["squirrelops.alert.1.1"])
        }.value
        #expect(selected == ["squirrelops.alert.1.1"])
    }
}
