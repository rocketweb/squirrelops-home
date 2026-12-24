import Foundation
import Observation
import SquirrelOpsLocalEnrollment

enum AppLockState: Equatable, Sendable {
    /// Launch evaluation has not run yet. Nothing is shown.
    case evaluating
    /// No lock is configured (or the app is not paired). Content is shown.
    case open
    case locked
    case unlocked
    /// The lock binding failed verification. Nothing is shown and the
    /// sensor is not contacted; only "Reset this Mac" is offered.
    case tampered(AppLockTamperReason)
    /// The Keychain could not be read. Nothing is shown; the user may retry.
    case unavailable(String)
}

enum AppLockTrigger: String, Sendable, CaseIterable {
    case sleep
    case screenLocked
    case sessionResignedActive
    case manual
}

enum AppLockMethod: Equatable, Sendable {
    case touchID
    case securityKey
}

enum AppLockControllerError: Error, Equatable, Sendable, LocalizedError {
    case notPaired
    case noEnrolledMethod
    case confirmationRequired
    case lastMethod
    case methodNotEnrolled
    case touchIDUnavailable(String)
    case biometryChanged
    case storage(String)
    case removal(String)

    var errorDescription: String? {
        switch self {
        case .notPaired:
            return "Pair this Mac with a sensor before setting up the app lock."
        case .noEnrolledMethod:
            return "Add Touch ID or a security key before turning the lock on."
        case .confirmationRequired:
            return "Confirm it is you with Touch ID or a security key first."
        case .lastMethod:
            return "Turn the lock off before removing its last unlock method."
        case .methodNotEnrolled:
            return "That unlock method is not set up."
        case .touchIDUnavailable(let reason):
            return reason
        case .biometryChanged:
            return "The fingerprints on this Mac changed after Touch ID was set up for SquirrelOps Home, so Touch ID no longer unlocks it. Unlock with a security key and set up Touch ID again, or reset this Mac."
        case .removal(let detail):
            return detail
        case .storage(let detail):
            return "The app lock settings could not be saved (\(detail))."
        }
    }
}

/// The app lock state machine.
///
/// Launch evaluation decides between open, locked, tampered, and
/// unavailable. Sleep, screen lock, and session switches lock an unlocked
/// app. Unlocking needs Touch ID with an unchanged biometry set or a
/// verified security-key assertion. Turning the lock off and adding or
/// removing a method need a confirmation made in Settings within the last
/// minute; a lock-screen unlock does not count, and locking discards it.
@MainActor
@Observable
final class AppLockController {
    /// How long a confirmation made in Settings authorises changes.
    static let confirmationLifetime: TimeInterval = 60

    private(set) var state: AppLockState = .evaluating
    private(set) var configuration: AppLockConfiguration?
    private(set) var sensor: PairingManager.PairedSensor?
    private(set) var touchIDInvalidated = false
    private(set) var isBusy = false
    var lastError: String?

    /// Called after the app locks, to clear anything that outlives the view
    /// swap (delivered notifications, sheets, modal panels).
    @ObservationIgnored var onLocked: (() -> Void)?
    /// Disconnect the previous session after a switch, enrollment or reset.
    @ObservationIgnored var onReset: (() -> Void)?
    private(set) var savedSensors: [PairingManager.PairedSensor] = []

    @ObservationIgnored private let store: AppLockStore
    @ObservationIgnored private let biometrics: any BiometricAuthenticating
    @ObservationIgnored private let securityKeys: SecurityKeyAuthenticator
    @ObservationIgnored private let now: @Sendable () -> Date
    @ObservationIgnored private var confirmedAt: Date?
    /// Bumped by every lock trigger, so an authentication that started
    /// before the Mac slept or the screen locked cannot complete after it.
    @ObservationIgnored private var lockEpoch = 0
    @ObservationIgnored private var offeredAutomaticUnlock = false

    init(
        store: AppLockStore,
        biometrics: any BiometricAuthenticating,
        securityKeys: SecurityKeyAuthenticator,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.store = store
        self.biometrics = biometrics
        self.securityKeys = securityKeys
        self.now = now
    }

    // MARK: - Derived state

    var contentVisible: Bool {
        state == .open || state == .unlocked
    }

    /// The pairing to connect to. Locked apps keep monitoring; tampered and
    /// unreadable states do not touch the sensor.
    var sensorToConnect: PairingManager.PairedSensor? {
        switch state {
        case .open, .locked, .unlocked: return sensor
        case .evaluating, .tampered, .unavailable: return nil
        }
    }

    var isLockEnabled: Bool { configuration?.enabled == true }

    /// Methods offered on the lock screen.
    var unlockMethods: [AppLockMethod] {
        var methods: [AppLockMethod] = []
        if configuration?.touchID != nil && !touchIDInvalidated { methods.append(.touchID) }
        if configuration?.securityKeys.isEmpty == false { methods.append(.securityKey) }
        return methods
    }

    /// Several enrolled keys share a single security-key prompt. When
    /// both kinds were enrolled, keep the choice, even after a biometric change.
    var singleMethod: AppLockMethod? {
        let methods = unlockMethods
        guard !touchIDInvalidated, methods.count == 1 else { return nil }
        return methods.first
    }

    /// A system prompt can take and restore focus. Consume the offer
    /// before starting it so cancelling never opens another prompt.
    func takeAutomaticUnlock(isActive: Bool) -> AppLockMethod? {
        guard isActive, state == .locked, !isBusy, !offeredAutomaticUnlock,
              let method = singleMethod else { return nil }
        offeredAutomaticUnlock = true
        return method
    }

    var hasFreshConfirmation: Bool {
        guard let confirmedAt else { return false }
        let age = now().timeIntervalSince(confirmedAt)
        return age >= 0 && age <= Self.confirmationLifetime
    }

    /// Whether a change in Settings must be confirmed first.
    var changeNeedsConfirmation: Bool {
        configuration?.hasEnrolledMethod == true && !hasFreshConfirmation
    }

    // MARK: - Launch

    func evaluate() {
        lastError = nil
        defer { savedSensors = (try? store.savedSensors()) ?? [] }
        switch store.evaluate() {
        case .unpaired:
            sensor = nil
            configuration = nil
            state = .open
        case .open(let paired):
            sensor = paired
            configuration = try? store.loadConfiguration(for: paired)
            state = .open
        case .locked(let paired, let loaded):
            offeredAutomaticUnlock = false
            sensor = paired
            configuration = loaded
            refreshTouchIDValidity()
            state = .locked
        case .tampered(let reason, let paired):
            sensor = paired
            configuration = nil
            state = .tampered(reason)
        case .unavailable(let message):
            sensor = nil
            configuration = nil
            state = .unavailable(message)
        }
    }

    /// A pairing completed in the setup flow; its record is already sealed.
    func didPair(_ paired: PairingManager.PairedSensor) {
        sensor = paired
        savedSensors = [paired]
        configuration = nil
        touchIDInvalidated = false
        confirmedAt = nil
        lastError = nil
        state = .open
    }

    func switchSensor(to target: PairingManager.PairedSensor) throws {
        let current = try requirePairing()
        guard !isBusy, current != target else { return }
        try store.activate(target, from: current, adding: false)
        reloadSession()
    }

    func changeLocalAddress(_ host: String, for current: PairingManager.PairedSensor) async throws {
        let epoch = lockEpoch
        guard !isBusy, try requirePairing() == current else { throw CancellationError() }
        let moved = try current.movingToLANHost(host)
        try PairingManager.checkNewSensor(moved.baseURL, against: savedSensors)
        isBusy = true
        defer { isBusy = false }
        try await moved.verifyLANMove()
        try Task.checkCancellation()
        try requireUninterrupted(since: epoch)
        guard sensor == current else { throw CancellationError() }
        try store.moveActiveSensor(current, to: host)
        reloadSession()
    }

    /// Bind enrollment to this unlocked session. A late response must never
    /// change the selection after a lock, reset, or another selection.
    func enrollmentManager() throws -> PairingManager {
        let current = try requirePairing()
        let epoch = lockEpoch
        let saved = try store.savedSensors()
        guard saved.first == current else { throw AppLockControllerError.notPaired }
        return PairingManager(
            client: SensorClient(pairingBaseURL: URL(string: "https://localhost")!),
            existingSensors: saved
        ) { [weak self] target in
            guard let self, !self.isBusy, self.sensor == current else { throw CancellationError() }
            try self.requireUninterrupted(since: epoch)
            try self.store.activate(target, from: current, adding: true)
            self.reloadSession()
        }
    }

    func localInvitation() async throws -> SquirrelOpsLocalEnrollment.DeviceInvitation {
        let current = try requirePairing()
        let epoch = lockEpoch
        guard SensorWaitStatus.isLocal(current.baseURL), !isBusy else {
            throw AppLockControllerError.notPaired
        }
        try await PairingAuthorization.confirm()
        try requireUninterrupted(since: epoch)
        guard sensor == current, !Task.isCancelled else { throw CancellationError() }
        let value = try await PrivilegedLocalEnrollmentProvider().invitation()
        try requireUninterrupted(since: epoch)
        guard sensor == current, !Task.isCancelled else { throw CancellationError() }
        return value
    }

    private func reloadSession() {
        lockEpoch &+= 1
        touchIDInvalidated = false
        confirmedAt = nil
        evaluate()
        onReset?()
    }

    // MARK: - Locking

    func lock(_ trigger: AppLockTrigger) {
        confirmedAt = nil
        lockEpoch &+= 1
        guard isLockEnabled, state == .unlocked else { return }
        offeredAutomaticUnlock = false
        state = .locked
        lastError = nil
        refreshTouchIDValidity()
        onLocked?()
    }

    // MARK: - Unlocking

    func unlockWithTouchID() async {
        guard state == .locked, !isBusy else { return }
        offeredAutomaticUnlock = true
        isBusy = true
        defer { isBusy = false }
        let epoch = lockEpoch
        do {
            try await authenticateWithTouchID(reason: "unlock SquirrelOps Home")
            guard epoch == lockEpoch else {
                lastError = Self.lockedDuringAttempt
                return
            }
            lastError = nil
            state = .unlocked
        } catch BiometricError.cancelled {
            lastError = nil
        } catch {
            lastError = Self.describe(error)
        }
    }

    func unlockWithSecurityKey(interaction: any SecurityKeyInteraction) async {
        guard state == .locked, !isBusy else { return }
        offeredAutomaticUnlock = true
        isBusy = true
        defer { isBusy = false }
        let epoch = lockEpoch
        do {
            try await authenticateWithSecurityKey(interaction: interaction)
            guard epoch == lockEpoch else {
                lastError = Self.lockedDuringAttempt
                return
            }
            lastError = nil
            state = .unlocked
        } catch is CancellationError {
            lastError = nil
        } catch {
            lastError = Self.describe(error)
        }
    }

    // MARK: - Confirmation for changes

    /// Prove presence again before a protected change in Settings.
    func confirmIdentity(with method: AppLockMethod, interaction: (any SecurityKeyInteraction)?) async throws {
        guard contentVisible else { throw AppLockControllerError.confirmationRequired }
        let epoch = lockEpoch
        switch method {
        case .touchID:
            try await authenticateWithTouchID(reason: "change the SquirrelOps Home app lock")
        case .securityKey:
            guard let interaction else { throw AppLockControllerError.methodNotEnrolled }
            try await authenticateWithSecurityKey(interaction: interaction)
        }
        try requireUninterrupted(since: epoch)
        confirmedAt = now()
    }

    // MARK: - Changes

    func enrollTouchID() async throws {
        let sensor = try requirePairing()
        try requireConfirmationIfNeeded()
        switch biometrics.availability() {
        case .available: break
        case .notEnrolled:
            throw AppLockControllerError.touchIDUnavailable("Add a fingerprint in System Settings > Touch ID & Password first.")
        case .lockedOut:
            throw AppLockControllerError.touchIDUnavailable("Touch ID is locked. Unlock your Mac with its password, then try again.")
        case .unavailable(let reason):
            throw AppLockControllerError.touchIDUnavailable(reason)
        }
        let epoch = lockEpoch
        let state = try await biometrics.authenticate(reason: "set up Touch ID for SquirrelOps Home")
        try requireUninterrupted(since: epoch)
        var next = configuration ?? AppLockConfiguration()
        next.touchID = .init(domainState: state, enrolledAt: now())
        try save(next, for: sensor)
        touchIDInvalidated = false
        confirmedAt = now()
    }

    func addSecurityKey(name: String, interaction: any SecurityKeyInteraction) async throws {
        let sensor = try requirePairing()
        try requireConfirmationIfNeeded()
        let existing = configuration?.securityKeys.map(\.credentialId) ?? []
        let epoch = lockEpoch
        let enrollment = try await securityKeys.enroll(excluding: existing, interaction: interaction)
        try requireUninterrupted(since: epoch)
        var next = configuration ?? AppLockConfiguration()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        next.securityKeys.append(.init(
            id: UUID(),
            name: trimmed.isEmpty ? "Security key \(next.securityKeys.count + 1)" : String(trimmed.prefix(64)),
            credentialId: enrollment.credentialId,
            publicKey: enrollment.publicKey,
            signCount: enrollment.signCount,
            requiresUserVerification: enrollment.requiresUserVerification,
            aaguid: enrollment.aaguid,
            enrolledAt: now()
        ))
        try save(next, for: sensor)
        confirmedAt = now()
    }

    func removeTouchID() async throws {
        let sensor = try requirePairing()
        guard var next = configuration, next.touchID != nil else { throw AppLockControllerError.methodNotEnrolled }
        try requireConfirmationIfNeeded()
        next.touchID = nil
        if next.enabled && !next.hasEnrolledMethod { throw AppLockControllerError.lastMethod }
        try save(next, for: sensor)
        touchIDInvalidated = false
    }

    func removeSecurityKey(id: UUID) async throws {
        let sensor = try requirePairing()
        guard var next = configuration, next.securityKeys.contains(where: { $0.id == id }) else {
            throw AppLockControllerError.methodNotEnrolled
        }
        try requireConfirmationIfNeeded()
        next.securityKeys.removeAll { $0.id == id }
        if next.enabled && !next.hasEnrolledMethod { throw AppLockControllerError.lastMethod }
        try save(next, for: sensor)
    }

    func setEnabled(_ enabled: Bool) async throws {
        let sensor = try requirePairing()
        guard var next = configuration, next.hasEnrolledMethod else {
            throw AppLockControllerError.noEnrolledMethod
        }
        guard next.enabled != enabled else { return }
        guard hasFreshConfirmation else { throw AppLockControllerError.confirmationRequired }
        next.enabled = enabled
        try save(next, for: sensor)
        state = enabled ? .unlocked : .open
    }

    // MARK: - Recovery

    /// Delete this Mac's pairing identity and lock configuration.
    func resetThisMac() throws {
        do {
            try store.resetThisMac(sensor: sensor)
        } catch {
            // A cleanup error after selecting the next pairing must not
            // leave the old session connected to a different Keychain record.
            if let saved = try? store.savedSensors(), saved.first != sensor {
                reloadSession()
            }
            switch error {
            case AppLockStoreError.notPaired:
                throw AppLockControllerError.removal("The saved sensor changed. Reopen SquirrelOps and check which sensor is selected.")
            default:
                throw AppLockControllerError.removal(error.localizedDescription)
            }
        }
        reloadSession()
    }

    // MARK: - Private

    private func requirePairing() throws -> PairingManager.PairedSensor {
        guard let sensor, contentVisible else { throw AppLockControllerError.notPaired }
        return sensor
    }

    private static let lockedDuringAttempt = "SquirrelOps Home locked again while unlocking. Try again."

    /// Refuse to finish a change if the app locked while it was waiting for
    /// the user's finger or key.
    private func requireUninterrupted(since epoch: Int) throws {
        guard epoch == lockEpoch, contentVisible else {
            throw AppLockControllerError.confirmationRequired
        }
    }

    private func requireConfirmationIfNeeded() throws {
        if changeNeedsConfirmation { throw AppLockControllerError.confirmationRequired }
    }

    private func save(_ next: AppLockConfiguration, for sensor: PairingManager.PairedSensor) throws {
        do {
            configuration = try store.save(next, for: sensor)
        } catch let error as AppLockStoreError where error == .noEnrolledMethod {
            throw AppLockControllerError.noEnrolledMethod
        } catch {
            throw AppLockControllerError.storage(error.localizedDescription)
        }
    }

    private func refreshTouchIDValidity() {
        guard let enrolled = configuration?.touchID else {
            touchIDInvalidated = false
            return
        }
        if let current = biometrics.currentDomainState(), current != enrolled.domainState {
            touchIDInvalidated = true
        }
    }

    private func authenticateWithTouchID(reason: String) async throws {
        guard let enrolled = configuration?.touchID else { throw AppLockControllerError.methodNotEnrolled }
        refreshTouchIDValidity()
        guard !touchIDInvalidated else { throw AppLockControllerError.biometryChanged }
        let state = try await biometrics.authenticate(reason: reason)
        guard state == enrolled.domainState else {
            touchIDInvalidated = true
            throw AppLockControllerError.biometryChanged
        }
    }

    private func authenticateWithSecurityKey(interaction: any SecurityKeyInteraction) async throws {
        guard let current = configuration, let sensor, !current.securityKeys.isEmpty else {
            throw AppLockControllerError.methodNotEnrolled
        }
        let verified = try await securityKeys.authenticate(
            enrolled: current.securityKeys.map(\.enrolledCredential),
            interaction: interaction
        )
        var next = current
        if let index = next.securityKeys.firstIndex(where: { $0.credentialId == verified.credentialId }) {
            next.securityKeys[index].signCount = verified.signCount
        }
        // The new counter must be stored for clone detection to mean
        // anything, so a failed write fails the unlock.
        try save(next, for: sensor)
    }

    private static func describe(_ error: any Error) -> String {
        switch error {
        case let error as LocalizedError:
            return error.errorDescription ?? "Unlock failed."
        case BiometricError.lockedOut:
            return "Touch ID is locked after too many attempts. Unlock your Mac with its password to reset it, or use a security key."
        case BiometricError.notAvailable:
            return "Touch ID is not available right now. Use a security key."
        case BiometricError.failed(let detail):
            return detail
        default:
            return "Unlock failed."
        }
    }
}
