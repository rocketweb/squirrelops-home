import Foundation
import Testing

@testable import SquirrelOpsHome

final class FakeBiometrics: BiometricAuthenticating, @unchecked Sendable {
    private let lock = NSLock()
    private var _domainState = Data([0xD1])
    private var _result: Result<Void, BiometricError> = .success(())
    private var _prompts = 0
    var delay: Duration?
    var availabilityValue: BiometricAvailability = .available

    var domainState: Data {
        get { lock.withLock { _domainState } }
        set { lock.withLock { _domainState = newValue } }
    }
    var result: Result<Void, BiometricError> {
        get { lock.withLock { _result } }
        set { lock.withLock { _result = newValue } }
    }
    var prompts: Int { lock.withLock { _prompts } }

    func availability() -> BiometricAvailability { availabilityValue }

    func currentDomainState() -> Data? { domainState }

    func authenticate(reason: String) async throws -> Data {
        lock.withLock { _prompts += 1 }
        if let delay { try await Task.sleep(for: delay) }
        try result.get()
        return domainState
    }
}

@Suite("App lock state machine", .serialized)
@MainActor
struct AppLockControllerTests {
    let keychain = InMemoryAppLockKeychain()
    let identity = SoftwareIdentity()
    let biometrics = FakeBiometrics()
    let sensor = AppLockFixtures.sensor

    private func makeStore() -> AppLockStore {
        let keychain = self.keychain
        let identity = self.identity
        return AppLockStore(
            keychain: keychain,
            identityProvider: { _ in identity },
            deletePairingCredentials: { _ in try keychain.deletePairingRecord() }
        )
    }

    private func makeController(keys: [SoftwareAuthenticator] = [], clock: TestClock = TestClock()) -> AppLockController {
        AppLockController(
            store: makeStore(),
            biometrics: biometrics,
            securityKeys: SecurityKeyAuthenticator(source: FakeDeviceSource(keys), keyWaitTimeout: .milliseconds(300)),
            now: { clock.now }
        )
    }

    /// Pair, enrol Touch ID, and turn the lock on, as a user would.
    private func lockedWithTouchID() async throws -> AppLockController {
        try makeStore().sealNewPairing(sensor)
        let setup = makeController()
        setup.evaluate()
        try await setup.enrollTouchID()
        try await setup.setEnabled(true)
        let controller = makeController()
        controller.evaluate()
        return controller
    }

    // MARK: Launch

    @Test("Before evaluation nothing is visible")
    func startsHidden() {
        let controller = makeController()
        #expect(controller.state == .evaluating)
        #expect(!controller.contentVisible)
        #expect(controller.sensorToConnect == nil)
    }

    @Test("Without a lock the content is visible and the sensor connects")
    func openLaunch() throws {
        try makeStore().sealNewPairing(sensor)
        let controller = makeController()
        controller.evaluate()
        #expect(controller.state == .open)
        #expect(controller.contentVisible)
        #expect(controller.sensorToConnect == sensor)
    }

    @Test("With the lock on, launch is locked but the sensor still connects")
    func lockedLaunch() async throws {
        let controller = try await lockedWithTouchID()
        #expect(controller.state == .locked)
        #expect(!controller.contentVisible)
        #expect(controller.sensorToConnect == sensor)
        #expect(controller.unlockMethods == [.touchID])
    }

    @Test("Tampering hides everything and does not connect")
    func tamperedLaunch() async throws {
        _ = try await lockedWithTouchID()
        keychain.setLockRecord(nil, for: sensor.credentialIdentifier)
        let controller = makeController()
        controller.evaluate()
        #expect(controller.state == .tampered(.lockRecordMissing))
        #expect(!controller.contentVisible)
        #expect(controller.sensorToConnect == nil)
    }

    @Test("The window shows the lock screen for every hidden state, whatever the data")
    func rootContentGate() async throws {
        let appState = AppState()
        appState.pairedSensor = sensor
        appState.alerts = [AlertSummary(
            id: 1, alertType: "decoy.trip", severity: "critical", title: "Decoy tripped",
            sourceIp: "192.0.2.9", createdAt: "2026-12-05T00:00:00Z"
        )]
        let fresh = makeController()
        #expect(RootContent.select(lock: fresh, appState: appState) == .lockScreen)

        let controller = try await lockedWithTouchID()
        #expect(RootContent.select(lock: controller, appState: appState) == .lockScreen)
        await controller.unlockWithTouchID()
        #expect(RootContent.select(lock: controller, appState: appState) == .dashboard(showCriticalPrompt: true))
        controller.lock(.sleep)
        #expect(RootContent.select(lock: controller, appState: appState) == .lockScreen)

        keychain.setLockRecord(nil, for: sensor.credentialIdentifier)
        controller.evaluate()
        #expect(RootContent.select(lock: controller, appState: appState) == .lockScreen)
    }

    // MARK: Unlock

    @Test("Touch ID unlocks when the biometry set is unchanged")
    func touchIDUnlock() async throws {
        let controller = try await lockedWithTouchID()
        await controller.unlockWithTouchID()
        #expect(controller.state == .unlocked)
        #expect(controller.contentVisible)
        #expect(controller.lastError == nil)
    }

    @Test("Automatic Touch ID waits for focus and offers once per lock, even after cancellation")
    func automaticTouchID() async throws {
        let controller = try await lockedWithTouchID()
        #expect(controller.takeAutomaticUnlock(isActive: false) == nil)
        #expect(controller.takeAutomaticUnlock(isActive: true) == .touchID)
        biometrics.result = .failure(.cancelled)
        await controller.unlockWithTouchID()
        #expect(controller.state == .locked)
        #expect(controller.takeAutomaticUnlock(isActive: false) == nil)
        #expect(controller.takeAutomaticUnlock(isActive: true) == nil)
        biometrics.result = .success(())
        await controller.unlockWithTouchID()
        #expect(controller.state == .unlocked)
        #expect(controller.takeAutomaticUnlock(isActive: true) == nil)
        controller.lock(.manual)
        #expect(controller.takeAutomaticUnlock(isActive: true) == .touchID)
    }

    @Test("No automatic method for unpaired, tampered or unavailable lock state")
    func automaticPromptRequiresValidLock() async throws {
        let empty = makeController()
        empty.evaluate()
        #expect(empty.takeAutomaticUnlock(isActive: true) == nil)
        let controller = try await lockedWithTouchID()
        keychain.setLockRecord(nil, for: sensor.credentialIdentifier)
        controller.evaluate()
        #expect(controller.takeAutomaticUnlock(isActive: true) == nil)
        keychain.failReads = -25308
        controller.evaluate()
        #expect(controller.takeAutomaticUnlock(isActive: true) == nil)
    }

    @Test("A failed or cancelled Touch ID prompt leaves the app locked")
    func touchIDFailure() async throws {
        let controller = try await lockedWithTouchID()
        biometrics.result = .failure(.failed("no match"))
        await controller.unlockWithTouchID()
        #expect(controller.state == .locked)
        #expect(controller.lastError != nil)
        biometrics.result = .failure(.cancelled)
        await controller.unlockWithTouchID()
        #expect(controller.state == .locked)
    }

    @Test("Changed fingerprints stop Touch ID without prompting")
    func biometryChanged() async throws {
        let controller = try await lockedWithTouchID()
        let promptsBefore = biometrics.prompts
        biometrics.domainState = Data([0xD2])
        await controller.unlockWithTouchID()
        #expect(controller.state == .locked)
        #expect(controller.touchIDInvalidated)
        #expect(biometrics.prompts == promptsBefore)
        #expect(controller.unlockMethods.isEmpty)
    }

    @Test("Sleep, screen lock, and session switch lock an unlocked app", arguments: [
        AppLockTrigger.sleep, .screenLocked, .sessionResignedActive, .manual,
    ])
    func lockTriggers(trigger: AppLockTrigger) async throws {
        let controller = try await lockedWithTouchID()
        var lockedCount = 0
        controller.onLocked = { lockedCount += 1 }
        await controller.unlockWithTouchID()
        controller.lock(trigger)
        #expect(controller.state == .locked)
        #expect(lockedCount == 1)
    }

    @Test("A lock trigger during an unlock attempt wins")
    func lockDuringUnlock() async throws {
        let controller = try await lockedWithTouchID()
        biometrics.delay = .milliseconds(200)
        let attempt = Task { await controller.unlockWithTouchID() }
        try await Task.sleep(for: .milliseconds(50))
        controller.lock(.sleep)
        await attempt.value
        #expect(controller.state == .locked)
        #expect(controller.lastError != nil)
    }

    @Test("A lock during enrolment stops the change from being saved")
    func lockDuringEnrolment() async throws {
        try makeStore().sealNewPairing(sensor)
        let controller = makeController()
        controller.evaluate()
        biometrics.delay = .milliseconds(200)
        let attempt = Task { try await controller.enrollTouchID() }
        try await Task.sleep(for: .milliseconds(50))
        controller.lock(.screenLocked)
        await #expect(throws: AppLockControllerError.confirmationRequired) {
            try await attempt.value
        }
        #expect(controller.configuration?.touchID == nil)
    }

    @Test("Lock triggers do nothing when the lock is off")
    func triggersWithoutLock() throws {
        try makeStore().sealNewPairing(sensor)
        let controller = makeController()
        controller.evaluate()
        controller.lock(.sleep)
        #expect(controller.state == .open)
    }

    @Test("A security key unlock verifies the assertion and stores the new counter")
    func securityKeyUnlock() async throws {
        try makeStore().sealNewPairing(sensor)
        let key = SoftwareAuthenticator()
        let setup = makeController(keys: [key])
        setup.evaluate()
        try await setup.addSecurityKey(name: "Desk key", interaction: ScriptedInteraction())
        try await setup.setEnabled(true)
        #expect(setup.configuration?.securityKeys.first?.signCount == 2)

        let controller = makeController(keys: [key])
        controller.evaluate()
        #expect(controller.state == .locked)
        #expect(controller.takeAutomaticUnlock(isActive: true) == .securityKey)
        #expect(controller.takeAutomaticUnlock(isActive: true) == nil)
        await controller.unlockWithSecurityKey(interaction: ScriptedInteraction())
        #expect(controller.state == .unlocked)
        #expect(try makeStore().loadConfiguration(for: sensor)?.securityKeys.first?.signCount == 3)
    }

    @Test("A security key that is not enrolled does not unlock")
    func strangerKey() async throws {
        try makeStore().sealNewPairing(sensor)
        let setup = makeController(keys: [SoftwareAuthenticator()])
        setup.evaluate()
        try await setup.addSecurityKey(name: "Desk key", interaction: ScriptedInteraction())
        try await setup.setEnabled(true)

        let controller = makeController(keys: [SoftwareAuthenticator()])
        controller.evaluate()
        await controller.unlockWithSecurityKey(interaction: ScriptedInteraction())
        #expect(controller.state == .locked)
        #expect(controller.lastError == SecurityKeyError.notEnrolledOnThisKey.errorDescription)
    }

    // MARK: Protected changes

    @Test("The lock cannot be turned on without an enrolled method")
    func enableNeedsMethod() async throws {
        try makeStore().sealNewPairing(sensor)
        let controller = makeController()
        controller.evaluate()
        await #expect(throws: AppLockControllerError.noEnrolledMethod) {
            try await controller.setEnabled(true)
        }
    }

    @Test("Turning the lock off needs a fresh confirmation")
    func disableNeedsConfirmation() async throws {
        let clock = TestClock()
        try makeStore().sealNewPairing(sensor)
        let controller = makeController(clock: clock)
        controller.evaluate()
        try await controller.enrollTouchID()
        try await controller.setEnabled(true)
        clock.advance(by: 600)
        await #expect(throws: AppLockControllerError.confirmationRequired) {
            try await controller.setEnabled(false)
        }
        #expect(controller.configuration?.enabled == true)

        biometrics.result = .failure(.cancelled)
        await #expect(throws: (any Error).self) {
            try await controller.confirmIdentity(with: .touchID, interaction: nil)
        }
        await #expect(throws: AppLockControllerError.confirmationRequired) {
            try await controller.setEnabled(false)
        }

        biometrics.result = .success(())
        try await controller.confirmIdentity(with: .touchID, interaction: nil)
        try await controller.setEnabled(false)
        #expect(controller.state == .open)
        #expect(controller.configuration?.enabled == false)
    }

    @Test("Locking discards an earlier confirmation")
    func lockClearsConfirmation() async throws {
        let controller = try await lockedWithTouchID()
        await controller.unlockWithTouchID()
        try await controller.confirmIdentity(with: .touchID, interaction: nil)
        controller.lock(.screenLocked)
        await controller.unlockWithTouchID()
        await #expect(throws: AppLockControllerError.confirmationRequired) {
            try await controller.setEnabled(false)
        }
    }

    @Test("Adding a second method needs confirmation with the first")
    func addNeedsConfirmation() async throws {
        let clock = TestClock()
        try makeStore().sealNewPairing(sensor)
        let key = SoftwareAuthenticator()
        let controller = makeController(keys: [key], clock: clock)
        controller.evaluate()
        try await controller.enrollTouchID()
        clock.advance(by: 600)
        await #expect(throws: AppLockControllerError.confirmationRequired) {
            try await controller.addSecurityKey(name: "Desk key", interaction: ScriptedInteraction())
        }
        #expect(key.credentialCount == 0)
        try await controller.confirmIdentity(with: .touchID, interaction: nil)
        try await controller.addSecurityKey(name: "Desk key", interaction: ScriptedInteraction())
        #expect(controller.configuration?.securityKeys.map(\.name) == ["Desk key"])
    }

    @Test("Removing the last method while the lock is on is refused")
    func removeLastMethod() async throws {
        let controller = try await lockedWithTouchID()
        await controller.unlockWithTouchID()
        try await controller.confirmIdentity(with: .touchID, interaction: nil)
        await #expect(throws: AppLockControllerError.lastMethod) {
            try await controller.removeTouchID()
        }
    }

    @Test("Re-enrolling Touch ID after a fingerprint change restores it")
    func reenrollTouchID() async throws {
        try makeStore().sealNewPairing(sensor)
        let key = SoftwareAuthenticator()
        let setup = makeController(keys: [key])
        setup.evaluate()
        try await setup.enrollTouchID()
        try await setup.addSecurityKey(name: "Desk key", interaction: ScriptedInteraction())
        try await setup.setEnabled(true)

        let choice = makeController(keys: [key])
        choice.evaluate()
        #expect(choice.unlockMethods == [.touchID, .securityKey])
        #expect(choice.takeAutomaticUnlock(isActive: true) == nil)
        #expect(choice.singleMethod == nil)

        biometrics.domainState = Data([0xD9])
        let controller = makeController(keys: [key])
        controller.evaluate()
        await controller.unlockWithTouchID()
        #expect(controller.state == .locked)
        #expect(controller.unlockMethods == [.securityKey])
        #expect(controller.takeAutomaticUnlock(isActive: true) == nil)
        await controller.unlockWithSecurityKey(interaction: ScriptedInteraction())
        #expect(controller.state == .unlocked)
        try await controller.confirmIdentity(with: .securityKey, interaction: ScriptedInteraction())
        try await controller.enrollTouchID()
        #expect(!controller.touchIDInvalidated)
        controller.lock(.manual)
        await controller.unlockWithTouchID()
        #expect(controller.state == .unlocked)
    }

    // MARK: Sensor selection

    private func other(_ host: String) -> PairingManager.PairedSensor {
        .init(id: sensor.id, name: sensor.name, baseURL: URL(string: "https://\(host):8443")!,
              certFingerprint: "sha256:test", credentialIdentifier: "test-\(host)")
    }

    @Test("A LAN move preserves lock state, credentials, port and the other saved sensor")
    func movePairedSensor() async throws {
        let store = makeStore()
        let other = other("10.16.8.42")
        let start = PairingManager.PairedSensor(
            id: 7, name: "10.16.8.40", baseURL: URL(string: "https://10.16.8.40:8443")!,
            certFingerprint: "sha256:test", credentialIdentifier: PairingManager.credentialIdentifier(for: "lab")
        )
        try store.sealNewPairing(other)
        try store.activate(start, from: other, adding: true)
        let controller = makeController()
        controller.evaluate()
        try await controller.enrollTouchID()
        try await controller.setEnabled(true)
        for bad in ["10.16.8.40", "10.16.8.42", "10.16.8.43:443", "100.88.1.1", "localhost", "192.0.2.1"] {
            #expect(throws: PairingError.self) { try store.moveActiveSensor(start, to: bad) }
        }
        #expect(try store.savedSensors() == [start, other])
        let moved = try start.movingToLANHost("10.16.8.43")
        try store.moveActiveSensor(start, to: "10.16.8.43")
        #expect(moved.baseURL.port == start.baseURL.port && moved.name == "10.16.8.43")
        #expect(moved.credentialIdentifier == start.credentialIdentifier && moved.id == start.id)
        #expect(try store.savedSensors() == [moved, other])
        let next = makeController()
        next.evaluate()
        #expect(next.state == .locked)
        #expect(throws: AppLockStoreError.self) { try store.moveActiveSensor(start, to: "10.16.8.44") }
        keychain.setLockRecord(nil, for: moved.credentialIdentifier)
        #expect(throws: AppLockStoreError.self) { try store.moveActiveSensor(moved, to: "10.16.8.44") }
    }

    @Test("Local and remote pairings survive repeated switches and relaunch with colliding IDs")
    func switchAndRelaunch() throws {
        let store = makeStore()
        let local = other("localhost")
        let remote = other("second.example")
        try store.sealNewPairing(local)
        try store.activate(sensor, from: local, adding: true)
        try store.activate(remote, from: sensor, adding: true)
        let controller = makeController()
        controller.evaluate()
        #expect(controller.savedSensors == [remote, sensor, local])
        var resets = 0
        controller.onReset = { resets += 1 }
        try controller.switchSensor(to: local)
        try controller.switchSensor(to: local)
        try controller.switchSensor(to: sensor)
        #expect(resets == 2)
        let relaunched = makeController()
        relaunched.evaluate()
        #expect(relaunched.sensorToConnect == sensor)
        #expect(relaunched.savedSensors == [sensor, local, remote])
        try relaunched.switchSensor(to: remote)
        #expect(relaunched.sensorToConnect == remote)
    }

    @Test("Lock changes preserve all pairings and a switch clears prior confirmation")
    func switchRelocks() async throws {
        let store = makeStore()
        let local = other("localhost")
        try store.sealNewPairing(local)
        try store.activate(sensor, from: local, adding: true)
        let controller = makeController()
        controller.evaluate()
        try await controller.enrollTouchID()
        try await controller.setEnabled(true)
        #expect(controller.hasFreshConfirmation)
        try controller.switchSensor(to: local)
        #expect(controller.state == .open)
        #expect(!controller.hasFreshConfirmation)
        #expect(!controller.isLockEnabled)
        try controller.switchSensor(to: sensor)
        #expect(controller.state == .locked)
        #expect(controller.takeAutomaticUnlock(isActive: true) == .touchID)
        #expect(throws: AppLockControllerError.self) { try controller.switchSensor(to: local) }
        #expect(controller.sensorToConnect == sensor)
        await controller.unlockWithTouchID()
        #expect(controller.state == .unlocked)
    }

    @Test("A missing lock on an inactive pairing blocks selection without dropping the active sensor")
    func refuseBrokenTarget() async throws {
        let controller = try await lockedWithTouchID()
        let local = other("localhost")
        await controller.unlockWithTouchID()
        try makeStore().activate(local, from: sensor, adding: true)
        controller.evaluate()
        keychain.setLockRecord(nil, for: sensor.credentialIdentifier)
        #expect(throws: AppLockStoreError.lockRecordInvalid) { try controller.switchSensor(to: sensor) }
        #expect(controller.sensorToConnect == local)
        #expect(makeStore().evaluate() == .open(local))
    }

    @Test("Failed Keychain replacement restores the active record and saved pairings")
    func failedSwitch() throws {
        let store = makeStore()
        let local = other("localhost")
        try store.sealNewPairing(sensor)
        try store.activate(local, from: sensor, adding: true)
        keychain.interruptNextPairingWrite = true
        #expect(throws: AppLockStoreError.self) { try store.activate(sensor, from: local, adding: false) }
        #expect(try store.savedSensors() == [local, sensor])
        #expect(store.evaluate() == .open(local))
    }

    @Test("Aliased and duplicate enrollment cannot overwrite saved keys")
    func duplicatePairings() throws {
        let local = other("localhost")
        #expect(throws: PairingError.self) {
            try PairingManager.checkNewSensor(self.other("127.0.0.1").baseURL, against: [local])
        }
        #expect(throws: PairingError.self) {
            try PairingManager.checkNewSensor(
                self.other("alias.example").baseURL, identifier: self.sensor.credentialIdentifier,
                against: [self.sensor]
            )
        }
        let store = makeStore()
        try store.sealNewPairing(local)
        try store.activate(sensor, from: local, adding: true)
        #expect(throws: PairingError.self) { try store.activate(local, from: self.sensor, adding: true) }
        #expect(try store.savedSensors() == [sensor, local])
    }

    @Test("Reset removes only the active identity and rechecks the remaining lock")
    func resetOne() async throws {
        let controller = try await lockedWithTouchID()
        let local = other("localhost")
        await controller.unlockWithTouchID()
        try makeStore().activate(local, from: sensor, adding: true)
        controller.evaluate()
        try controller.resetThisMac()
        #expect(controller.savedSensors == [sensor])
        #expect(controller.sensorToConnect == sensor)
        #expect(controller.state == .locked)
    }

    // MARK: Reset

    @Test("Reset deletes the pairing and the lock and reports it")
    func reset() async throws {
        let controller = try await lockedWithTouchID()
        var resets = 0
        controller.onReset = { resets += 1 }
        try controller.resetThisMac()
        #expect(resets == 1)
        #expect(controller.state == .open)
        #expect(controller.sensorToConnect == nil)
        #expect(keychain.pairingRecord == nil)
        #expect(keychain.lockRecord(sensor.credentialIdentifier) == nil)
    }

    @Test("Reset is available from the tamper screen")
    func resetFromTamper() async throws {
        _ = try await lockedWithTouchID()
        keychain.setLockRecord(nil, for: sensor.credentialIdentifier)
        let controller = makeController()
        controller.evaluate()
        try controller.resetThisMac()
        #expect(controller.state == .open)
        #expect(keychain.pairingRecord == nil)
    }

    @Test("A new pairing after reset starts unlocked with no lock")
    func pairAfterReset() async throws {
        let controller = try await lockedWithTouchID()
        try controller.resetThisMac()
        try makeStore().sealNewPairing(sensor)
        controller.didPair(sensor)
        #expect(controller.state == .open)
        #expect(controller.sensorToConnect == sensor)
        #expect(controller.configuration == nil)
    }
}

final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var _now = Date(timeIntervalSince1970: 1_800_000_500)
    var now: Date { lock.withLock { _now } }
    func advance(by seconds: TimeInterval) { lock.withLock { _now = _now.addingTimeInterval(seconds) } }
}
