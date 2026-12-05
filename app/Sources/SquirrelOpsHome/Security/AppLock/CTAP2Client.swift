import Foundation

/// Sends one CTAP2 command and returns the decoded CBOR body.
protocol CTAP2Transport: Sendable {
    func send(
        _ command: CTAP2Command,
        _ parameters: CBOR?,
        timeout: Duration,
        onKeepalive: @escaping @Sendable (CTAPHIDKeepaliveStatus) -> Void
    ) async throws -> CBOR?
}

/// CTAP2 over CTAPHID_CBOR: the request is the command byte followed by the
/// CBOR parameters; the response is a status byte followed by an optional
/// CBOR body (CTAP 2.1 sections 8 and 11.2.9.1.2).
struct CTAPHIDCTAP2Transport: CTAP2Transport {
    let channel: CTAPHIDChannel

    func send(
        _ command: CTAP2Command,
        _ parameters: CBOR?,
        timeout: Duration,
        onKeepalive: @escaping @Sendable (CTAPHIDKeepaliveStatus) -> Void
    ) async throws -> CBOR? {
        var payload = Data([command.rawValue])
        if let parameters {
            payload.append(CBOREncoder.encode(parameters))
        }
        let response = try await channel.transact(
            command: .cbor, payload: payload, timeout: timeout, onKeepalive: onKeepalive
        )
        guard let status = response.first else { throw CTAP2Error.emptyResponse }
        guard status == 0 else {
            if CTAP2Status(status) == .keepaliveCancel { throw CancellationError() }
            throw CTAP2Error.status(CTAP2Status(status))
        }
        let body = response.dropFirst()
        guard !body.isEmpty else { return nil }
        do {
            return try CBORDecoder.decode(Data(body))
        } catch {
            throw CTAP2Error.malformedResponse("CBOR: \(error)")
        }
    }
}

/// pinUvAuthToken permissions, CTAP 2.1 section 6.5.5.7.
struct PinUvAuthPermissions: OptionSet, Sendable {
    let rawValue: Int
    static let makeCredential = PinUvAuthPermissions(rawValue: 0x01)
    static let getAssertion = PinUvAuthPermissions(rawValue: 0x02)
}

/// authenticatorClientPIN subcommands, CTAP 2.1 section 6.5.5.
private enum ClientPINSubcommand: Int {
    case getPINRetries = 0x01
    case getKeyAgreement = 0x02
    case getPinToken = 0x05
    case getPinUvAuthTokenUsingUvWithPermissions = 0x06
    case getUVRetries = 0x07
    case getPinUvAuthTokenUsingPinWithPermissions = 0x09
}

/// The CTAP2 operations the app lock needs, over any transport.
struct CTAP2Client: Sendable {
    /// Operations that wait for a touch. Authenticators time out user
    /// presence themselves at about 30 seconds; this leaves room above that.
    static let userPresenceTimeout: Duration = .seconds(45)
    static let quickTimeout: Duration = .seconds(5)

    let transport: any CTAP2Transport

    func getInfo() async throws -> CTAP2GetInfo {
        guard let body = try await transport.send(.getInfo, nil, timeout: Self.quickTimeout, onKeepalive: { _ in }) else {
            throw CTAP2Error.emptyResponse
        }
        return try CTAP2GetInfo(cbor: body)
    }

    /// getPINRetries, section 6.5.5.2.
    func pinRetries(protocolVersion: Int) async throws -> (retries: Int, powerCycleRequired: Bool) {
        let body = try await clientPIN(.getPINRetries, protocolVersion: protocolVersion)
        guard let retries = body[0x03]?.unsignedValue(in: CTAP2Bounds.retries) else {
            throw CTAP2Error.malformedResponse("getPINRetries has no valid pinRetries")
        }
        return (retries, body[0x04]?.boolValue ?? false)
    }

    /// getUVRetries, section 6.5.5.6.
    func uvRetries(protocolVersion: Int) async throws -> Int {
        let body = try await clientPIN(.getUVRetries, protocolVersion: protocolVersion)
        guard let retries = body[0x05]?.unsignedValue(in: CTAP2Bounds.retries) else {
            throw CTAP2Error.malformedResponse("getUVRetries has no valid uvRetries")
        }
        return retries
    }

    /// getKeyAgreement, section 6.5.5.4.
    func keyAgreement(protocolVersion: Int) async throws -> COSEKey {
        let body = try await clientPIN(.getKeyAgreement, protocolVersion: protocolVersion)
        guard let key = body[0x01] else {
            throw CTAP2Error.malformedResponse("getKeyAgreement has no keyAgreement")
        }
        return try COSEKey(cbor: key)
    }

    /// Exchange a PIN for a pinUvAuthToken.
    ///
    /// CTAP 2.1 authenticators that report "pinUvAuthToken" get
    /// getPinUvAuthTokenUsingPinWithPermissions (0x09, section 6.5.5.7.2)
    /// scoped to the permissions and RP ID; CTAP 2.0 authenticators get the
    /// superseded getPinToken (0x05, section 6.5.5.7.1).
    func pinUvAuthToken(
        normalizedPIN: Data,
        pinProtocol: any PinUvAuthProtocol,
        permissions: PinUvAuthPermissions,
        rpId: String,
        useScopedToken: Bool
    ) async throws -> Data {
        let peer = try await keyAgreement(protocolVersion: pinProtocol.version)
        let (platformKey, sharedSecret) = try pinProtocol.encapsulate(peer: peer)
        let pinHashEnc = try pinProtocol.encrypt(key: sharedSecret, plaintext: PINPolicy.pinHash(normalizedPIN))
        var parameters: [CBOR: CBOR] = [
            .unsigned(0x01): .int(pinProtocol.version),
            .unsigned(0x03): platformKey.cbor,
            .unsigned(0x06): .bytes(pinHashEnc),
        ]
        if useScopedToken {
            parameters[.unsigned(0x02)] = .int(ClientPINSubcommand.getPinUvAuthTokenUsingPinWithPermissions.rawValue)
            parameters[.unsigned(0x09)] = .int(permissions.rawValue)
            parameters[.unsigned(0x0A)] = .text(rpId)
        } else {
            parameters[.unsigned(0x02)] = .int(ClientPINSubcommand.getPinToken.rawValue)
        }
        let body = try await send(.clientPIN, .map(parameters), timeout: Self.quickTimeout)
        return try decryptToken(body, pinProtocol: pinProtocol, sharedSecret: sharedSecret)
    }

    /// getPinUvAuthTokenUsingUvWithPermissions (0x06, section 6.5.5.7.3),
    /// for keys with built-in user verification such as a fingerprint reader.
    func uvAuthToken(
        pinProtocol: any PinUvAuthProtocol,
        permissions: PinUvAuthPermissions,
        rpId: String,
        onKeepalive: @escaping @Sendable (CTAPHIDKeepaliveStatus) -> Void
    ) async throws -> Data {
        let peer = try await keyAgreement(protocolVersion: pinProtocol.version)
        let (platformKey, sharedSecret) = try pinProtocol.encapsulate(peer: peer)
        let parameters: CBOR = .map([
            .unsigned(0x01): .int(pinProtocol.version),
            .unsigned(0x02): .int(ClientPINSubcommand.getPinUvAuthTokenUsingUvWithPermissions.rawValue),
            .unsigned(0x03): platformKey.cbor,
            .unsigned(0x09): .int(permissions.rawValue),
            .unsigned(0x0A): .text(rpId),
        ])
        let body = try await send(.clientPIN, parameters, timeout: Self.userPresenceTimeout, onKeepalive: onKeepalive)
        return try decryptToken(body, pinProtocol: pinProtocol, sharedSecret: sharedSecret)
    }

    func makeCredential(
        _ request: MakeCredentialRequest,
        onKeepalive: @escaping @Sendable (CTAPHIDKeepaliveStatus) -> Void
    ) async throws -> MakeCredentialResponse {
        let body = try await send(.makeCredential, request.cbor, timeout: Self.userPresenceTimeout, onKeepalive: onKeepalive)
        return try MakeCredentialResponse(cbor: body)
    }

    func getAssertion(
        _ request: GetAssertionRequest,
        onKeepalive: @escaping @Sendable (CTAPHIDKeepaliveStatus) -> Void
    ) async throws -> GetAssertionResponse {
        let body = try await send(.getAssertion, request.cbor, timeout: Self.userPresenceTimeout, onKeepalive: onKeepalive)
        return try GetAssertionResponse(cbor: body)
    }

    /// authenticatorSelection (0x0B, section 6.9): wait for a touch.
    func selection(onKeepalive: @escaping @Sendable (CTAPHIDKeepaliveStatus) -> Void) async throws {
        _ = try await transport.send(.selection, nil, timeout: Self.userPresenceTimeout, onKeepalive: onKeepalive)
    }

    /// The CTAP 2.0 way to select an authenticator (section 6.2.2 step 1):
    /// a zero-length pinUvAuthParam makes the key wait for a touch and then
    /// answer PIN_NOT_SET or PIN_INVALID, both of which mean "touched".
    func legacySelection(onKeepalive: @escaping @Sendable (CTAPHIDKeepaliveStatus) -> Void) async throws {
        let request = GetAssertionRequest(
            rpId: AppLockConstants.relyingPartyID,
            clientDataHash: Data(count: 32),
            allowCredentialIds: [],
            pinUvAuthParam: Data(),
            pinUvAuthProtocol: 1
        )
        do {
            _ = try await transport.send(.getAssertion, request.cbor, timeout: Self.userPresenceTimeout, onKeepalive: onKeepalive)
        } catch CTAP2Error.status(.pinNotSet), CTAP2Error.status(.pinInvalid) {
            return
        }
    }

    // MARK: Private

    private func clientPIN(_ subcommand: ClientPINSubcommand, protocolVersion: Int) async throws -> CBOR {
        try await send(.clientPIN, .map([
            .unsigned(0x01): .int(protocolVersion),
            .unsigned(0x02): .int(subcommand.rawValue),
        ]), timeout: Self.quickTimeout)
    }

    private func send(
        _ command: CTAP2Command,
        _ parameters: CBOR,
        timeout: Duration,
        onKeepalive: @escaping @Sendable (CTAPHIDKeepaliveStatus) -> Void = { _ in }
    ) async throws -> CBOR {
        guard let body = try await transport.send(command, parameters, timeout: timeout, onKeepalive: onKeepalive) else {
            throw CTAP2Error.emptyResponse
        }
        return body
    }

    private func decryptToken(_ body: CBOR, pinProtocol: any PinUvAuthProtocol, sharedSecret: Data) throws -> Data {
        guard let encrypted = body[0x02]?.bytesValue else {
            throw CTAP2Error.malformedResponse("no pinUvAuthToken")
        }
        let token = try pinProtocol.decrypt(key: sharedSecret, ciphertext: encrypted)
        // Section 6.5.6: 16 or 32 bytes for protocol one; section 6.5.7: 32 for two.
        let validLengths: Set<Int> = pinProtocol.version == 2 ? [32] : [16, 32]
        guard validLengths.contains(token.count) else {
            throw CTAP2Error.malformedResponse("pinUvAuthToken length \(token.count)")
        }
        return token
    }
}
