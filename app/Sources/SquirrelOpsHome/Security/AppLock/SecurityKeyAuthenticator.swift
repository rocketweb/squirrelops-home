import CryptoKit
import Foundation
import Security

// Security-key enrolment and unlock on top of CTAP2: device discovery and
// selection, PIN or built-in user verification, makeCredential with an
// immediate confirming assertion, and getAssertion with full verification.

struct FIDODeviceDescriptor: Hashable, Sendable {
    let id: UInt64
    let name: String?
    let vendorID: Int?
    let productID: Int?
}

/// Lists attached FIDO HID devices and opens them.
protocol FIDODeviceSource: Sendable {
    func devices() -> [FIDODeviceDescriptor]
    func open(_ device: FIDODeviceDescriptor) throws -> any FIDOHIDConnection
}

enum SecurityKeyStatus: Equatable, Sendable {
    case waitingForKey
    case choosingKey(count: Int)
    case touchKey
    case touchAgainToConfirm
    case working
}

struct SecurityKeyPINRequest: Equatable, Sendable {
    let attemptsRemaining: Int?
    let minimumLength: Int
    let previousAttemptWasWrong: Bool
}

/// The UI side of a security-key operation.
@MainActor
protocol SecurityKeyInteraction: AnyObject, Sendable {
    func update(_ status: SecurityKeyStatus)
    /// Return the PIN, or throw `CancellationError` if the user dismisses.
    func requestPIN(_ request: SecurityKeyPINRequest) async throws -> String
}

enum SecurityKeyError: Error, Equatable, Sendable, LocalizedError {
    case noKeyFound
    case keyRemoved
    case pinBlocked
    case pinAuthBlocked
    case uvBlocked
    case unsupportedKey(String)
    case notEnrolledOnThisKey
    case alreadyEnrolled
    case userDeclined
    case timedOut
    case verificationFailed(AssertionVerificationError)
    case deviceError(String)

    var errorDescription: String? {
        switch self {
        case .noKeyFound:
            return "No security key was found. Insert your key and try again."
        case .keyRemoved:
            return "The security key was removed before it finished."
        case .pinBlocked:
            return "This security key's PIN is blocked after too many wrong attempts. The key must be reset with its maker's tool, which erases its credentials."
        case .pinAuthBlocked:
            return "Too many wrong PINs in a row. Remove the security key, insert it again, and retry."
        case .uvBlocked:
            return "The security key's built-in verification is blocked. Use its PIN instead."
        case .unsupportedKey(let reason):
            return "This security key cannot be used: \(reason)."
        case .notEnrolledOnThisKey:
            return "This security key is not enrolled for SquirrelOps Home on this Mac."
        case .alreadyEnrolled:
            return "This security key is already enrolled."
        case .userDeclined:
            return "The security key reported that the request was declined."
        case .timedOut:
            return "The security key was not touched in time."
        case .verificationFailed(let reason):
            switch reason {
            case .counterDidNotAdvance:
                return "The security key's signature counter went backwards. The key may have been cloned, so it was refused."
            default:
                return "The security key's response did not verify, so it was refused."
            }
        case .deviceError(let detail):
            return "The security key reported an error (\(detail))."
        }
    }
}

struct SecurityKeyEnrollmentResult: Equatable, Sendable {
    let credentialId: Data
    let publicKey: COSEKey
    let signCount: UInt32
    let requiresUserVerification: Bool
    let aaguid: Data
}

enum AppLockConstants {
    /// A fixed, local-only relying party ID. It is never resolved; it only
    /// scopes the credentials this app creates on a security key.
    static let relyingPartyID = "squirrelops-home.local"
    static let relyingPartyName = "SquirrelOps Home"
}

struct SecurityKeyAuthenticator: Sendable {
    let source: any FIDODeviceSource
    var rpId = AppLockConstants.relyingPartyID
    var keyWaitTimeout: Duration = .seconds(60)

    init(source: any FIDODeviceSource, keyWaitTimeout: Duration = .seconds(60)) {
        self.source = source
        self.keyWaitTimeout = keyWaitTimeout
    }

    // MARK: - Enrolment

    /// Create a credential on the key the user chooses, then prove it works
    /// with a getAssertion that must verify before anything is stored.
    /// `existing` is every credential already enrolled on this Mac; a key
    /// that holds any of them is refused as already enrolled.
    func enroll(
        excluding existing: [Data],
        interaction: any SecurityKeyInteraction
    ) async throws -> SecurityKeyEnrollmentResult {
        try await withSelectedKey(interaction: interaction) { session in
            let info = session.info
            guard info.supportsES256 else {
                throw SecurityKeyError.unsupportedKey("it does not support ES256 credentials")
            }
            let excludeList = try await preflightExcludeList(existing, session: session)
            let verification = try await userVerification(
                session: session, permissions: [.makeCredential, .getAssertion], interaction: interaction
            )
            let status = StatusRelay(interaction)
            let clientDataHash = try Self.random(32)
            var request = MakeCredentialRequest(
                clientDataHash: clientDataHash,
                rpId: rpId,
                rpName: AppLockConstants.relyingPartyName,
                userId: try Self.random(32),
                userName: "app-lock",
                userDisplayName: "SquirrelOps Home app lock",
                excludeCredentialIds: excludeList,
                pinUvAuthParam: verification?.authenticate(clientDataHash),
                pinUvAuthProtocol: verification?.protocolVersion
            )
            request.userVerification = verification?.usesBuiltInOption ?? false

            await status.send(.touchKey)
            let created: MakeCredentialResponse
            do {
                created = try await session.client.makeCredential(request, onKeepalive: status.keepaliveHandler(.touchKey))
            } catch {
                throw Self.map(error, excluded: true)
            }
            guard let attested = created.authenticatorData.attestedCredential,
                  created.authenticatorData.rpIdHash == Self.rpIdHash(rpId),
                  created.authenticatorData.flags.contains(.userPresent) else {
                throw SecurityKeyError.deviceError("the new credential did not match this app")
            }
            let requiresUV = verification != nil && created.authenticatorData.flags.contains(.userVerified)
            if verification != nil && !requiresUV {
                throw SecurityKeyError.deviceError("the key did not confirm user verification")
            }

            // The confirming assertion: a second touch proves the stored
            // public key and credential ID really unlock.
            await status.send(.touchAgainToConfirm)
            let credential = EnrolledCredential(
                credentialId: attested.credentialId,
                publicKey: attested.publicKey,
                signCount: created.authenticatorData.signCount,
                requiresUserVerification: requiresUV
            )
            let confirming: UserVerification?
            do {
                confirming = try await verification?.renewed()
            } catch {
                throw Self.map(error, excluded: false)
            }
            let verified = try await assert(
                session: session,
                credentials: [credential],
                verification: confirming,
                status: status,
                touchStatus: .touchAgainToConfirm
            )
            return SecurityKeyEnrollmentResult(
                credentialId: attested.credentialId,
                publicKey: attested.publicKey,
                signCount: verified.signCount,
                requiresUserVerification: requiresUV,
                aaguid: attested.aaguid
            )
        }
    }

    // MARK: - Unlock

    func authenticate(
        enrolled: [EnrolledCredential],
        interaction: any SecurityKeyInteraction
    ) async throws -> VerifiedAssertion {
        try await withSelectedKey(interaction: interaction) { session in
            let verification = try await userVerification(
                session: session, permissions: [.getAssertion], interaction: interaction
            )
            let status = StatusRelay(interaction)
            await status.send(.touchKey)
            return try await assert(
                session: session,
                credentials: enrolled,
                verification: verification,
                status: status,
                touchStatus: .touchKey
            )
        }
    }

    // MARK: - Exclude list

    /// Check every enrolled credential against the key before creating one.
    ///
    /// makeCredential's excludeList is no help past the key's
    /// maxCredentialCountInList (6.4, key 0x07): sent in batches, a batch
    /// without a match creates the credential, because only a match stops it
    /// (6.1.2 step 12). CTAP 2.1 instead lets the platform "pre-flight" an
    /// exclude list with getAssertion (6.1.1 step 1.1.1): "up" false, which
    /// needs no touch and returns an assertion only if the key holds one of
    /// the allowList's credentials, otherwise CTAP2_ERR_NO_CREDENTIALS
    /// (section 5, "pre-flight"; 6.2.2 steps 7.6 and 9). This app's
    /// credentials are made without credProtect, so they have the default
    /// userVerificationOptional policy (6.1.3) and are found without a PIN.
    ///
    /// Throws `alreadyEnrolled` when the key holds one. Otherwise returns the
    /// excludeList for makeCredential: every credential if they fit in one
    /// list, as a second check by the key itself, else none.
    private func preflightExcludeList(_ existing: [Data], session: KeySession) async throws -> [Data] {
        guard !existing.isEmpty else { return [] }
        let limit = max(1, session.info.maxCredentialCountInList ?? existing.count)
        for batch in Self.batches(existing, size: limit) {
            var request = GetAssertionRequest(
                rpId: rpId,
                clientDataHash: try Self.random(32),
                allowCredentialIds: batch
            )
            request.userPresence = false
            do {
                _ = try await session.client.getAssertion(request, onKeepalive: { _ in })
            } catch CTAP2Error.status(.noCredentials) {
                continue
            } catch {
                throw Self.map(error, excluded: false)
            }
            throw SecurityKeyError.alreadyEnrolled
        }
        return existing.count <= limit ? existing : []
    }

    // MARK: - Assertion

    private func assert(
        session: KeySession,
        credentials: [EnrolledCredential],
        verification: UserVerification?,
        status: StatusRelay,
        touchStatus: SecurityKeyStatus
    ) async throws -> VerifiedAssertion {
        guard !credentials.isEmpty else { throw SecurityKeyError.notEnrolledOnThisKey }
        let batchSize = max(1, session.info.maxCredentialCountInList ?? credentials.count)
        for batch in Self.batches(credentials, size: batchSize) {
            let clientDataHash = try Self.random(32)
            var request = GetAssertionRequest(
                rpId: rpId,
                clientDataHash: clientDataHash,
                allowCredentialIds: batch.map(\.credentialId),
                pinUvAuthParam: verification?.authenticate(clientDataHash),
                pinUvAuthProtocol: verification?.protocolVersion
            )
            request.userVerification = verification?.usesBuiltInOption ?? false
            let response: GetAssertionResponse
            do {
                response = try await session.client.getAssertion(request, onKeepalive: status.keepaliveHandler(touchStatus))
            } catch CTAP2Error.status(.noCredentials) {
                continue
            } catch {
                throw Self.map(error, excluded: false)
            }
            await status.send(.working)
            do {
                return try SecurityKeyAssertionVerifier.verify(
                    response,
                    enrolled: batch,
                    rpId: rpId,
                    clientDataHash: clientDataHash,
                    userVerificationRequired: verification != nil
                )
            } catch let error as AssertionVerificationError {
                throw SecurityKeyError.verificationFailed(error)
            }
        }
        throw SecurityKeyError.notEnrolledOnThisKey
    }

    // MARK: - User verification

    /// How this operation proves the user, if the key can.
    struct UserVerification: Sendable {
        let pinProtocol: (any PinUvAuthProtocol)?
        let token: Data?
        /// Obtains a fresh token for getAssertion. CTAP 2.1 clears a token's
        /// permissions once makeCredential or getAssertion has collected user
        /// presence (sections 6.1.2 step 14.4 and 6.2.2 step 9.4), so the
        /// confirming assertion after enrolment needs a new one.
        var renew: (@Sendable () async throws -> Data)?

        func renewed() async throws -> UserVerification {
            guard let renew else { return self }
            return UserVerification(pinProtocol: pinProtocol, token: try await renew(), renew: self.renew)
        }

        var usesBuiltInOption: Bool { token == nil }
        var protocolVersion: Int? { token == nil ? nil : pinProtocol?.version }

        func authenticate(_ clientDataHash: Data) -> Data? {
            guard let token, let pinProtocol else { return nil }
            return pinProtocol.authenticate(key: token, message: clientDataHash)
        }
    }

    /// A key with a PIN set always needs it (CTAP 2.1 section 6.5); a key
    /// with built-in verification and no PIN uses that; otherwise the app
    /// relies on user presence alone.
    private func userVerification(
        session: KeySession,
        permissions: PinUvAuthPermissions,
        interaction: any SecurityKeyInteraction
    ) async throws -> UserVerification? {
        let info = session.info
        if info.clientPinIsSet {
            guard let version = info.preferredPinUvAuthProtocol, let pinProtocol = Self.pinProtocol(version) else {
                throw SecurityKeyError.unsupportedKey("it has a PIN but no supported PIN protocol")
            }
            var previousWrong = false
            while true {
                let (retries, powerCycle): (Int, Bool)
                do {
                    (retries, powerCycle) = try await session.client.pinRetries(protocolVersion: version)
                } catch {
                    throw Self.map(error, excluded: false)
                }
                if retries <= 0 { throw SecurityKeyError.pinBlocked }
                if powerCycle { throw SecurityKeyError.pinAuthBlocked }
                let minimum = info.minPINLength ?? 4
                let entered = try await interaction.requestPIN(SecurityKeyPINRequest(
                    attemptsRemaining: retries,
                    minimumLength: minimum,
                    previousAttemptWasWrong: previousWrong
                ))
                try Task.checkCancellation()
                guard let pin = try? PINPolicy.normalized(entered, minimumLength: minimum) else {
                    // Refused before it reaches the key, so no retry is spent.
                    previousWrong = true
                    continue
                }
                do {
                    let token = try await session.client.pinUvAuthToken(
                        normalizedPIN: pin,
                        pinProtocol: pinProtocol,
                        permissions: permissions,
                        rpId: rpId,
                        useScopedToken: info.supportsPinUvAuthToken
                    )
                    // The PIN stays in memory only for this operation, to
                    // renew the token without asking again.
                    let client = session.client
                    let rpId = self.rpId
                    let scoped = info.supportsPinUvAuthToken
                    return UserVerification(pinProtocol: pinProtocol, token: token, renew: {
                        try await client.pinUvAuthToken(
                            normalizedPIN: pin,
                            pinProtocol: pinProtocol,
                            permissions: [.getAssertion],
                            rpId: rpId,
                            useScopedToken: scoped
                        )
                    })
                } catch CTAP2Error.status(.pinInvalid) {
                    previousWrong = true
                } catch {
                    throw Self.map(error, excluded: false)
                }
            }
        }
        if info.supportsBuiltInUserVerification {
            if info.supportsPinUvAuthToken,
               let version = info.preferredPinUvAuthProtocol,
               let pinProtocol = Self.pinProtocol(version) {
                let status = StatusRelay(interaction)
                await status.send(.touchKey)
                do {
                    let token = try await session.client.uvAuthToken(
                        pinProtocol: pinProtocol,
                        permissions: permissions,
                        rpId: rpId,
                        onKeepalive: status.keepaliveHandler(.touchKey)
                    )
                    let client = session.client
                    let rpId = self.rpId
                    return UserVerification(pinProtocol: pinProtocol, token: token, renew: {
                        try await client.uvAuthToken(
                            pinProtocol: pinProtocol,
                            permissions: [.getAssertion],
                            rpId: rpId,
                            onKeepalive: status.keepaliveHandler(.touchAgainToConfirm)
                        )
                    })
                } catch {
                    throw Self.map(error, excluded: false)
                }
            }
            // CTAP 2.0 built-in UV: the "uv" option on the request itself.
            return UserVerification(pinProtocol: nil, token: nil)
        }
        return nil
    }

    // MARK: - Device acquisition and selection

    struct KeySession: Sendable {
        let client: CTAP2Client
        let info: CTAP2GetInfo
    }

    private struct OpenedKey: Sendable {
        let connection: any FIDOHIDConnection
        let client: CTAP2Client
        let info: CTAP2GetInfo
    }

    private func withSelectedKey<T: Sendable>(
        interaction: any SecurityKeyInteraction,
        _ body: (KeySession) async throws -> T
    ) async throws -> T {
        let descriptors = try await waitForDevices(interaction: interaction)
        var opened: [OpenedKey] = []
        for descriptor in descriptors {
            guard let connection = try? source.open(descriptor) else { continue }
            do {
                let channel = CTAPHIDChannel(connection: connection)
                _ = try await channel.open()
                let client = CTAP2Client(transport: CTAPHIDCTAP2Transport(channel: channel))
                let info = try await client.getInfo()
                opened.append(OpenedKey(connection: connection, client: client, info: info))
            } catch is CancellationError {
                connection.close()
                opened.forEach { $0.connection.close() }
                throw CancellationError()
            } catch {
                connection.close()
            }
        }
        defer { opened.forEach { $0.connection.close() } }
        guard !opened.isEmpty else {
            throw SecurityKeyError.deviceError("no attached security key answered")
        }

        let chosen: OpenedKey
        if opened.count == 1 {
            chosen = opened[0]
        } else {
            await interaction.update(.choosingKey(count: opened.count))
            chosen = try await select(among: opened)
            // Refresh: selection may have changed nothing, but a fresh
            // getInfo keeps PIN state current for the chosen key.
        }
        let info = try await chosen.client.getInfo()
        return try await body(KeySession(client: chosen.client, info: info))
    }

    /// Ask every key for a touch and keep the first that answers; the rest
    /// are cancelled (CTAP 2.1 section 6.9: "the platform SHOULD send a
    /// cancel to all other authenticators").
    private func select(among keys: [OpenedKey]) async throws -> OpenedKey {
        try await withThrowingTaskGroup(of: Int?.self) { group in
            for (index, key) in keys.enumerated() {
                group.addTask {
                    do {
                        if key.info.supportsAuthenticatorSelection {
                            try await key.client.selection(onKeepalive: { _ in })
                        } else {
                            try await key.client.legacySelection(onKeepalive: { _ in })
                        }
                        return index
                    } catch is CancellationError {
                        throw CancellationError()
                    } catch {
                        return nil
                    }
                }
            }
            var remaining = keys.count
            while remaining > 0 {
                guard let result = try await group.next() else { break }
                remaining -= 1
                if let index = result {
                    // The others send CTAPHID_CANCEL and drain their replies;
                    // the group waits for them before it returns.
                    group.cancelAll()
                    return keys[index]
                }
            }
            throw SecurityKeyError.userDeclined
        }
    }

    private func waitForDevices(interaction: any SecurityKeyInteraction) async throws -> [FIDODeviceDescriptor] {
        var devices = source.devices()
        if !devices.isEmpty { return devices }
        await interaction.update(.waitingForKey)
        let deadline = ContinuousClock.now + keyWaitTimeout
        while ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(250))
            devices = source.devices()
            if !devices.isEmpty {
                // Give a just-inserted key a moment to enumerate fully.
                try await Task.sleep(for: .milliseconds(250))
                return source.devices()
            }
        }
        throw SecurityKeyError.noKeyFound
    }

    // MARK: - Helpers

    static func pinProtocol(_ version: Int) -> (any PinUvAuthProtocol)? {
        switch version {
        case 2: return PinUvAuthProtocolTwo()
        case 1: return PinUvAuthProtocolOne()
        default: return nil
        }
    }

    /// Consecutive slices of at most `size` elements, in order.
    static func batches<Element>(_ elements: [Element], size: Int) -> [[Element]] {
        stride(from: 0, to: elements.count, by: size).map {
            Array(elements[$0..<min($0 + size, elements.count)])
        }
    }

    static func rpIdHash(_ rpId: String) -> Data {
        Data(SHA256.hash(data: Data(rpId.utf8)))
    }

    static func random(_ count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        guard SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess else {
            throw SecurityKeyError.deviceError("random generator failed")
        }
        return Data(bytes)
    }

    static func map(_ error: any Error, excluded: Bool) -> any Error {
        switch error {
        case is CancellationError, is SecurityKeyError:
            return error
        case let error as CTAP2Error:
            switch error {
            case .status(.credentialExcluded) where excluded: return SecurityKeyError.alreadyEnrolled
            case .status(.noCredentials): return SecurityKeyError.notEnrolledOnThisKey
            case .status(.pinBlocked): return SecurityKeyError.pinBlocked
            case .status(.pinAuthBlocked): return SecurityKeyError.pinAuthBlocked
            case .status(.uvBlocked): return SecurityKeyError.uvBlocked
            case .status(.operationDenied): return SecurityKeyError.userDeclined
            case .status(.userActionTimeout), .status(.actionTimeout), .status(.timeout): return SecurityKeyError.timedOut
            case .status(.unsupportedAlgorithm): return SecurityKeyError.unsupportedKey("it does not support ES256 credentials")
            case .status(.pinUvAuthTokenRequired): return SecurityKeyError.unsupportedKey("it requires a PIN that is not set")
            case .status(.keyStoreFull): return SecurityKeyError.unsupportedKey("its credential storage is full")
            case .status(let status): return SecurityKeyError.deviceError("\(status)")
            default: return SecurityKeyError.deviceError("unexpected response")
            }
        case FIDOTransportError.deviceRemoved:
            return SecurityKeyError.keyRemoved
        case CTAPHIDError.timeout:
            return SecurityKeyError.timedOut
        default:
            return SecurityKeyError.deviceError("\(error)")
        }
    }
}

/// Posts status to the MainActor interaction from any context, collapsing
/// repeated keepalives into one update.
private final class StatusRelay: @unchecked Sendable {
    private let lock = NSLock()
    private weak var interaction: (any SecurityKeyInteraction)?
    private var last: SecurityKeyStatus?

    init(_ interaction: any SecurityKeyInteraction) {
        self.interaction = interaction
    }

    func post(_ status: SecurityKeyStatus) {
        let changed: Bool = lock.withLock {
            guard last != status else { return false }
            last = status
            return true
        }
        guard changed else { return }
        Task { @MainActor [weak interaction] in
            interaction?.update(status)
        }
    }

    /// Update in order, from the operation itself.
    func send(_ status: SecurityKeyStatus) async {
        lock.withLock { last = status }
        await MainActor.run { [weak interaction] in
            interaction?.update(status)
        }
    }

    func keepaliveHandler(_ touchStatus: SecurityKeyStatus) -> @Sendable (CTAPHIDKeepaliveStatus) -> Void {
        { [weak self] keepalive in
            if keepalive == .userPresenceNeeded {
                self?.post(touchStatus)
            }
        }
    }
}
