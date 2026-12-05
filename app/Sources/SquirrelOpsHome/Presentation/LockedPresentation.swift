import Foundation

/// The only text any surface shows about sensor activity while the app lock
/// is engaged. Nothing here may depend on alert, device, or network content
/// beyond whether an alert arrived.
enum LockedPresentation {
    static let alertNotice = "SquirrelOps Home: alert received. Unlock to view."
    static let menuBarIconName = "lock.shield"

    /// The lock screen's stand-in for the critical alert prompt.
    @MainActor
    static func criticalAlertNotice(for appState: AppState) -> String? {
        appState.shouldPresentCriticalAlertModal ? alertNotice : nil
    }

    static func menuBarStatus(for state: AppLockState) -> String {
        switch state {
        case .tampered, .unavailable:
            return "SquirrelOps Home needs attention"
        case .evaluating, .locked, .open, .unlocked:
            return "SquirrelOps Home is locked"
        }
    }

    static func tamperExplanation(_ reason: AppLockTamperReason) -> String {
        switch reason {
        case .lockRecordMissing:
            return "The app lock settings for this Mac are missing, although the lock was set up. They may have been deleted from the Keychain."
        case .lockRecordInvalid:
            return "The app lock settings for this Mac do not verify against this Mac's pairing. They may have been changed or replaced."
        case .lockRecordWithoutSeal:
            return "This Mac's pairing record does not match its app lock settings. It may have been replaced."
        case .pairingSealInvalid:
            return "This Mac's pairing record does not verify. It may have been changed or replaced."
        case .pairingRecordUnverifiable:
            return "This Mac's pairing record was written after the pairing and cannot be verified. It may have been replaced."
        case .identityUnavailable:
            return "This Mac's pairing identity is missing from the Keychain, although the app lock was set up."
        }
    }
}
