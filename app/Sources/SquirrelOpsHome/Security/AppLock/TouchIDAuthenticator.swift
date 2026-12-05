import Foundation
import LocalAuthentication

enum BiometricAvailability: Equatable, Sendable {
    case available
    case notEnrolled
    case lockedOut
    case unavailable(String)
}

enum BiometricError: Error, Equatable, Sendable {
    case cancelled
    case lockedOut
    case notAvailable
    case failed(String)
}

protocol BiometricAuthenticating: Sendable {
    func availability() -> BiometricAvailability
    /// The current biometry domain state, read without prompting.
    func currentDomainState() -> Data?
    /// Prompt for Touch ID and return the domain state it was evaluated with.
    func authenticate(reason: String) async throws -> Data
}

/// Touch ID through LocalAuthentication with the biometrics-only policy:
/// no device passcode or login password fallback.
///
/// The domain state is an opaque value that changes whenever fingerprints
/// are added or removed. The app stores it at enrolment and refuses Touch
/// ID when it changes, so a fingerprint added later by someone who knows
/// the login password cannot unlock the app.
struct TouchIDAuthenticator: BiometricAuthenticating {
    func availability() -> BiometricAvailability {
        let context = LAContext()
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            return .available
        }
        switch (error as? LAError)?.code {
        case .biometryNotEnrolled: return .notEnrolled
        case .biometryLockout: return .lockedOut
        default: return .unavailable(error?.localizedDescription ?? "Touch ID is not available on this Mac.")
        }
    }

    func currentDomainState() -> Data? {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return nil
        }
        return Self.domainState(of: context)
    }

    func authenticate(reason: String) async throws -> Data {
        let context = LAContext()
        // An empty fallback title removes the "Use Password" button.
        context.localizedFallbackTitle = ""
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            if (error as? LAError)?.code == .biometryLockout { throw BiometricError.lockedOut }
            throw BiometricError.notAvailable
        }
        do {
            _ = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        } catch let laError as LAError {
            switch laError.code {
            case .userCancel, .appCancel, .systemCancel, .userFallback:
                throw BiometricError.cancelled
            case .biometryLockout:
                throw BiometricError.lockedOut
            case .biometryNotAvailable, .biometryNotEnrolled:
                throw BiometricError.notAvailable
            default:
                throw BiometricError.failed(laError.localizedDescription)
            }
        }
        guard let state = Self.domainState(of: context) else {
            throw BiometricError.failed("Touch ID did not report its fingerprint set.")
        }
        return state
    }

    private static func domainState(of context: LAContext) -> Data? {
        if #available(macOS 15.0, *) {
            return context.domainState.biometry.stateHash
        }
        return context.evaluatedPolicyDomainState
    }
}
