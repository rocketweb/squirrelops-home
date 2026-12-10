import CryptoKit
import Foundation
import Testing

@testable import SquirrelOpsHome

/// CTAP 2.1 request encoding and response parsing (sections 6.1, 6.2, 6.4)
/// plus the WebAuthn authenticator data layout (WebAuthn Level 2 section 6.1).
@Suite("CTAP2 messages")
struct CTAP2MessageTests {
    static let aaguid = Data((0..<16).map { UInt8(0xA0 + $0) })
    static let rpId = "squirrelops-home.local"

    // The ES256 credential key and signature below were produced with the
    // Python `cryptography` package, independently of this code.
    static let credentialKey = COSEKey(
        x: Data(hexString: "19962c1db43584d71435d1b44224dd62a00c0359c0a53875179e71ad38eaf6d8")!,
        y: Data(hexString: "e2dc1be2ece6323dc4dd5fe6ce7dcebf7d03d3671032cb20dc9f84ef5c7d652b")!,
        algorithm: COSEKey.es256
    )
    static let clientDataHash = Data(hexString: "27dc2f03524810f1cec5377c8b31d66bb31a93419e8cf9d731620dd1a4e229a4")!
    static let assertionAuthData = Data(hexString: "61c26831ea10b20151504c38979b8bc74ca6d824d3dac9b43f2fbe040dd70ba50500000007")!
    static let assertionSignature = Data(hexString: "304402202ea88e3e93fab0752e0c176a154e24d88070ce888696a319fb8362e36e4d41e302201a5d70121166b068d155d246f13767b020018c0b3430f9da4c1655c6e1a2e5d0")!

    // MARK: getInfo

    @Test("getInfo response members are parsed by their integer keys")
    func parsesGetInfo() throws {
        let response: CBOR = .map([
            .unsigned(0x01): .array([.text("U2F_V2"), .text("FIDO_2_0"), .text("FIDO_2_1")]),
            .unsigned(0x02): .array([.text("credProtect"), .text("hmac-secret")]),
            .unsigned(0x03): .bytes(Self.aaguid),
            .unsigned(0x04): .map([
                .text("rk"): .bool(true), .text("up"): .bool(true), .text("plat"): .bool(false),
                .text("clientPin"): .bool(true), .text("pinUvAuthToken"): .bool(true),
                .text("makeCredUvNotRqd"): .bool(true),
            ]),
            .unsigned(0x05): .unsigned(1200),
            .unsigned(0x06): .array([.unsigned(2), .unsigned(1)]),
            .unsigned(0x07): .unsigned(8),
            .unsigned(0x08): .unsigned(128),
            .unsigned(0x09): .array([.text("nfc"), .text("usb")]),
            .unsigned(0x0A): .array([
                .map([.text("alg"): .int(-7), .text("type"): .text("public-key")]),
                .map([.text("alg"): .int(-8), .text("type"): .text("public-key")]),
            ]),
            .unsigned(0x0D): .unsigned(4),
            .unsigned(0x0E): .unsigned(328_966),
        ])
        let info = try CTAP2GetInfo(cbor: response)
        #expect(info.versions == ["U2F_V2", "FIDO_2_0", "FIDO_2_1"])
        #expect(info.extensions == ["credProtect", "hmac-secret"])
        #expect(info.aaguid == Self.aaguid)
        #expect(info.options["clientPin"] == true)
        #expect(info.clientPinIsSet)
        #expect(!info.supportsBuiltInUserVerification)
        #expect(info.supportsPinUvAuthToken)
        #expect(info.supportsAuthenticatorSelection)
        #expect(info.supportsES256)
        #expect(info.maxMessageSize == 1200)
        #expect(info.pinUvAuthProtocols == [2, 1])
        #expect(info.preferredPinUvAuthProtocol == 2)
        #expect(info.maxCredentialCountInList == 8)
        #expect(info.maxCredentialIdLength == 128)
        #expect(info.transports == ["nfc", "usb"])
        #expect(info.minPINLength == 4)
        #expect(info.firmwareVersion == 328_966)
    }

    @Test("A CTAP 2.0 key with only protocol one and no PIN set is described correctly")
    func parsesLegacyGetInfo() throws {
        let info = try CTAP2GetInfo(cbor: .map([
            .unsigned(0x01): .array([.text("FIDO_2_0")]),
            .unsigned(0x03): .bytes(Self.aaguid),
            .unsigned(0x04): .map([.text("clientPin"): .bool(false)]),
        ]))
        #expect(!info.clientPinIsSet)
        #expect(info.pinUvAuthProtocols.isEmpty)
        #expect(info.preferredPinUvAuthProtocol == 1)
        #expect(!info.supportsAuthenticatorSelection)
        #expect(info.supportsES256) // algorithms absent means ES256 per section 6.4
    }

    /// A getInfo with the required members and the given extra members.
    private static func getInfo(_ extra: [CBOR: CBOR]) throws -> CTAP2GetInfo {
        var map: [CBOR: CBOR] = [
            .unsigned(0x01): .array([.text("FIDO_2_1")]),
            .unsigned(0x03): .bytes(aaguid),
        ]
        map.merge(extra) { _, new in new }
        return try CTAP2GetInfo(cbor: .map(map))
    }

    @Test(
        "getInfo counts, lengths and sizes outside their range are treated as absent",
        arguments: [CBOR.int(-1), .int(-9_000), .unsigned(0), .unsigned(70_000), .unsigned(UInt64.max), .text("8")]
    )
    func ignoresOutOfRangeCounts(value: CBOR) throws {
        let info = try Self.getInfo([
            .unsigned(0x05): value,
            .unsigned(0x07): value,
            .unsigned(0x08): value,
            .unsigned(0x0D): value,
        ])
        #expect(info.maxMessageSize == nil)
        #expect(info.maxCredentialCountInList == nil)
        #expect(info.maxCredentialIdLength == nil)
        #expect(info.minPINLength == nil)
    }

    @Test("getInfo counts at the edges of their range are kept")
    func keepsCountsAtTheirBounds() throws {
        let low = try Self.getInfo([
            .unsigned(0x05): .unsigned(1),
            .unsigned(0x07): .unsigned(1),
            .unsigned(0x08): .unsigned(1),
            .unsigned(0x0D): .unsigned(4),
        ])
        #expect(low.maxMessageSize == 1)
        #expect(low.maxCredentialCountInList == 1)
        #expect(low.maxCredentialIdLength == 1)
        #expect(low.minPINLength == 4)
        let high = try Self.getInfo([
            .unsigned(0x05): .unsigned(65_535),
            .unsigned(0x07): .unsigned(65_535),
            .unsigned(0x08): .unsigned(65_535),
            .unsigned(0x0D): .unsigned(63),
        ])
        #expect(high.maxMessageSize == 65_535)
        #expect(high.maxCredentialCountInList == 65_535)
        #expect(high.maxCredentialIdLength == 65_535)
        #expect(high.minPINLength == 63)
    }

    @Test("A minimum PIN length no PIN can meet is treated as absent", arguments: [UInt64(0), 3, 64, 1_000])
    func ignoresUnmeetableMinimumPINLength(value: UInt64) throws {
        #expect(try Self.getInfo([.unsigned(0x0D): .unsigned(value)]).minPINLength == nil)
    }

    @Test("getInfo without the required members is rejected")
    func rejectsIncompleteGetInfo() {
        #expect(throws: CTAP2Error.self) {
            _ = try CTAP2GetInfo(cbor: .map([.unsigned(0x01): .array([.text("FIDO_2_0")])]))
        }
        #expect(throws: CTAP2Error.self) {
            _ = try CTAP2GetInfo(cbor: .array([]))
        }
    }

    // MARK: makeCredential

    @Test("makeCredential encodes the section 6.1 parameters")
    func encodesMakeCredential() throws {
        let request = MakeCredentialRequest(
            clientDataHash: Self.clientDataHash,
            rpId: Self.rpId,
            rpName: "SquirrelOps Home",
            userId: Data(repeating: 7, count: 32),
            userName: "app-lock",
            userDisplayName: "SquirrelOps Home app lock",
            excludeCredentialIds: [Data([1, 2, 3])],
            pinUvAuthParam: Data(repeating: 9, count: 32),
            pinUvAuthProtocol: 2
        )
        let map = request.cbor
        #expect(map[0x01] == .bytes(Self.clientDataHash))
        #expect(map[0x02]?["id"] == .text(Self.rpId))
        #expect(map[0x02]?["name"] == .text("SquirrelOps Home"))
        #expect(map[0x03]?["id"] == .bytes(Data(repeating: 7, count: 32)))
        #expect(map[0x03]?["name"] == .text("app-lock"))
        #expect(map[0x03]?["displayName"] == .text("SquirrelOps Home app lock"))
        #expect(map[0x04] == .array([.map([.text("alg"): .int(-7), .text("type"): .text("public-key")])]))
        #expect(map[0x05] == .array([.map([.text("id"): .bytes(Data([1, 2, 3])), .text("type"): .text("public-key")])]))
        #expect(map[0x07] == .map([.text("rk"): .bool(false)]))
        #expect(map[0x08] == .bytes(Data(repeating: 9, count: 32)))
        #expect(map[0x09] == .unsigned(2))
        #expect(map[0x06] == nil)

        let minimal = MakeCredentialRequest(
            clientDataHash: Self.clientDataHash, rpId: Self.rpId, rpName: "SquirrelOps Home",
            userId: Data([1]), userName: "a", userDisplayName: "a",
            excludeCredentialIds: [], pinUvAuthParam: nil, pinUvAuthProtocol: nil
        ).cbor
        #expect(minimal[0x05] == nil)
        #expect(minimal[0x08] == nil)
        #expect(minimal[0x09] == nil)
    }

    @Test("makeCredential response yields the credential ID and COSE public key")
    func parsesMakeCredentialResponse() throws {
        let credentialId = Data((0..<48).map { UInt8($0) })
        var authData = Data(SHA256.hash(data: Data(Self.rpId.utf8)))
        authData.append(0x45) // UP | UV | AT
        authData.append(contentsOf: [0, 0, 0, 3])
        authData.append(Self.aaguid)
        authData.append(contentsOf: [0, UInt8(credentialId.count)])
        authData.append(credentialId)
        authData.append(CBOREncoder.encode(Self.credentialKey.cbor))

        let response: CBOR = .map([
            .unsigned(0x01): .text("packed"),
            .unsigned(0x02): .bytes(authData),
            .unsigned(0x03): .map([.text("alg"): .int(-7), .text("sig"): .bytes(Data([1]))]),
        ])
        let parsed = try MakeCredentialResponse(cbor: response)
        #expect(parsed.format == "packed")
        #expect(parsed.authenticatorData.flags.contains(.userPresent))
        #expect(parsed.authenticatorData.flags.contains(.userVerified))
        #expect(parsed.authenticatorData.signCount == 3)
        let attested = try #require(parsed.authenticatorData.attestedCredential)
        #expect(attested.aaguid == Self.aaguid)
        #expect(attested.credentialId == credentialId)
        #expect(attested.publicKey == Self.credentialKey)
    }

    @Test("Attested data followed by extensions parses both, trailing junk does not")
    func authDataWithExtensions() throws {
        var authData = Data(SHA256.hash(data: Data(Self.rpId.utf8)))
        authData.append(0xC1) // UP | AT | ED
        authData.append(contentsOf: [0, 0, 0, 0])
        authData.append(Self.aaguid)
        authData.append(contentsOf: [0, 2, 0xCA, 0xFE])
        authData.append(CBOREncoder.encode(Self.credentialKey.cbor))
        authData.append(CBOREncoder.encode(.map([.text("credProtect"): .unsigned(2)])))
        let parsed = try AuthenticatorData(authData)
        #expect(parsed.attestedCredential?.credentialId == Data([0xCA, 0xFE]))
        #expect(parsed.extensions?["credProtect"] == .unsigned(2))

        #expect(throws: CTAP2Error.self) {
            _ = try AuthenticatorData(authData + Data([0x00]))
        }
    }

    @Test("Short, truncated, or inconsistent authenticator data is rejected")
    func rejectsBadAuthData() {
        #expect(throws: CTAP2Error.self) { _ = try AuthenticatorData(Data(count: 36)) }
        var claimsAttested = Data(count: 32)
        claimsAttested.append(0x41)
        claimsAttested.append(contentsOf: [0, 0, 0, 0])
        claimsAttested.append(Data(count: 10))
        #expect(throws: CTAP2Error.self) { _ = try AuthenticatorData(claimsAttested) }
        var noFlagsButBytes = Data(count: 32)
        noFlagsButBytes.append(0x01)
        noFlagsButBytes.append(contentsOf: [0, 0, 0, 0, 0xFF])
        #expect(throws: CTAP2Error.self) { _ = try AuthenticatorData(noFlagsButBytes) }
    }

    @Test("A credential key that is not ES256 on P-256 is rejected")
    func rejectsWrongCredentialKey() {
        let ed25519: CBOR = .map([
            .unsigned(1): .unsigned(1), .unsigned(3): .int(-8), .int(-1): .unsigned(6),
            .int(-2): .bytes(Data(count: 32)),
        ])
        #expect(throws: CTAP2Error.self) { _ = try COSEKey(cbor: ed25519, requiredAlgorithm: COSEKey.es256) }
        let shortX: CBOR = .map([
            .unsigned(1): .unsigned(2), .unsigned(3): .int(-7), .int(-1): .unsigned(1),
            .int(-2): .bytes(Data(count: 31)), .int(-3): .bytes(Data(count: 32)),
        ])
        #expect(throws: CTAP2Error.self) { _ = try COSEKey(cbor: shortX, requiredAlgorithm: COSEKey.es256) }
    }

    // MARK: getAssertion

    @Test("getAssertion encodes the section 6.2 parameters")
    func encodesGetAssertion() {
        let request = GetAssertionRequest(
            rpId: Self.rpId,
            clientDataHash: Self.clientDataHash,
            allowCredentialIds: [Data([1]), Data([2])],
            pinUvAuthParam: Data(repeating: 4, count: 32),
            pinUvAuthProtocol: 2
        )
        let map = request.cbor
        #expect(map[0x01] == .text(Self.rpId))
        #expect(map[0x02] == .bytes(Self.clientDataHash))
        #expect(map[0x03]?.arrayValue?.count == 2)
        #expect(map[0x03]?.arrayValue?.first?["type"] == .text("public-key"))
        #expect(map[0x05] == .map([.text("up"): .bool(true)]))
        #expect(map[0x06] == .bytes(Data(repeating: 4, count: 32)))
        #expect(map[0x07] == .unsigned(2))

        let builtInUV = GetAssertionRequest(
            rpId: Self.rpId, clientDataHash: Self.clientDataHash,
            allowCredentialIds: [Data([1])], userVerification: true
        ).cbor
        #expect(builtInUV[0x05] == .map([.text("up"): .bool(true), .text("uv"): .bool(true)]))
        #expect(builtInUV[0x06] == nil)

        var preflight = GetAssertionRequest(
            rpId: Self.rpId, clientDataHash: Self.clientDataHash, allowCredentialIds: [Data([1])]
        )
        preflight.userPresence = false
        #expect(preflight.cbor[0x05] == .map([.text("up"): .bool(false)]))
        #expect(preflight.cbor[0x06] == nil)
    }

    @Test("getAssertion response members are parsed")
    func parsesGetAssertionResponse() throws {
        let response: CBOR = .map([
            .unsigned(0x01): .map([.text("id"): .bytes(Data([9, 9])), .text("type"): .text("public-key")]),
            .unsigned(0x02): .bytes(Self.assertionAuthData),
            .unsigned(0x03): .bytes(Self.assertionSignature),
            .unsigned(0x05): .unsigned(1),
        ])
        let parsed = try GetAssertionResponse(cbor: response)
        #expect(parsed.credentialId == Data([9, 9]))
        #expect(parsed.rawAuthenticatorData == Self.assertionAuthData)
        #expect(parsed.authenticatorData.signCount == 7)
        #expect(parsed.signature == Self.assertionSignature)
        #expect(parsed.numberOfCredentials == 1)
    }

    @Test("A getAssertion credential count outside its range is treated as absent", arguments: [CBOR.int(-1), .unsigned(0), .unsigned(70_000)])
    func ignoresOutOfRangeNumberOfCredentials(value: CBOR) throws {
        let parsed = try GetAssertionResponse(cbor: .map([
            .unsigned(0x02): .bytes(Self.assertionAuthData),
            .unsigned(0x03): .bytes(Self.assertionSignature),
            .unsigned(0x05): value,
        ]))
        #expect(parsed.numberOfCredentials == nil)
    }

    // MARK: Status codes

    @Test("Status bytes map to CTAP 2.1 section 8.2 names")
    func statusCodes() {
        #expect(CTAP2Status(0x00) == .ok)
        #expect(CTAP2Status(0x2E) == .noCredentials)
        #expect(CTAP2Status(0x31) == .pinInvalid)
        #expect(CTAP2Status(0x32) == .pinBlocked)
        #expect(CTAP2Status(0x34) == .pinAuthBlocked)
        #expect(CTAP2Status(0x35) == .pinNotSet)
        #expect(CTAP2Status(0x36) == .pinUvAuthTokenRequired)
        #expect(CTAP2Status(0x27) == .operationDenied)
        #expect(CTAP2Status(0x2D) == .keepaliveCancel)
        #expect(CTAP2Status(0x2F) == .userActionTimeout)
        #expect(CTAP2Status(0x19) == .credentialExcluded)
        #expect(CTAP2Status(0x3C) == .uvBlocked)
        #expect(CTAP2Status(0xF3) == .other(0xF3))
    }

    // MARK: ES256 and assertion checks

    @Test("ES256 signatures from an independent implementation verify")
    func es256Verification() {
        let message = Self.assertionAuthData + Self.clientDataHash
        #expect(ES256.verify(signature: Self.assertionSignature, message: message, publicKey: Self.credentialKey))
        var tampered = message
        tampered[33] ^= 0x01
        #expect(!ES256.verify(signature: Self.assertionSignature, message: tampered, publicKey: Self.credentialKey))
        #expect(!ES256.verify(signature: Data([0x30, 0x00]), message: message, publicKey: Self.credentialKey))
    }

    private static func assertion(
        credentialId: Data? = Data([9, 9]),
        authData: Data = assertionAuthData,
        signature: Data = assertionSignature
    ) throws -> GetAssertionResponse {
        var map: [CBOR: CBOR] = [
            .unsigned(0x02): .bytes(authData),
            .unsigned(0x03): .bytes(signature),
        ]
        if let credentialId {
            map[.unsigned(0x01)] = .map([.text("id"): .bytes(credentialId), .text("type"): .text("public-key")])
        }
        return try GetAssertionResponse(cbor: .map(map))
    }

    private static func enrolled(signCount: UInt32 = 0, requiresUV: Bool = false, id: Data = Data([9, 9])) -> EnrolledCredential {
        EnrolledCredential(credentialId: id, publicKey: credentialKey, signCount: signCount, requiresUserVerification: requiresUV)
    }

    @Test("A valid assertion verifies and returns the new counter")
    func verifiesAssertion() throws {
        let result = try SecurityKeyAssertionVerifier.verify(
            try Self.assertion(), enrolled: [Self.enrolled(signCount: 6)], rpId: Self.rpId,
            clientDataHash: Self.clientDataHash, userVerificationRequired: true
        )
        #expect(result.credentialId == Data([9, 9]))
        #expect(result.signCount == 7)
    }

    @Test("The credential may be omitted only when exactly one was allowed")
    func omittedCredential() throws {
        let one = try SecurityKeyAssertionVerifier.verify(
            try Self.assertion(credentialId: nil), enrolled: [Self.enrolled()], rpId: Self.rpId,
            clientDataHash: Self.clientDataHash, userVerificationRequired: false
        )
        #expect(one.credentialId == Data([9, 9]))
        #expect(throws: AssertionVerificationError.missingCredential) {
            _ = try SecurityKeyAssertionVerifier.verify(
                try Self.assertion(credentialId: nil),
                enrolled: [Self.enrolled(), Self.enrolled(id: Data([1]))],
                rpId: Self.rpId, clientDataHash: Self.clientDataHash, userVerificationRequired: false
            )
        }
    }

    @Test("Assertions that fail a check are refused")
    func refusesBadAssertions() throws {
        let verify = { (response: GetAssertionResponse, enrolled: [EnrolledCredential], rpId: String, hash: Data, uv: Bool) in
            try SecurityKeyAssertionVerifier.verify(
                response, enrolled: enrolled, rpId: rpId, clientDataHash: hash, userVerificationRequired: uv
            )
        }
        #expect(throws: AssertionVerificationError.unknownCredential) {
            _ = try verify(try Self.assertion(credentialId: Data([1])), [Self.enrolled()], Self.rpId, Self.clientDataHash, false)
        }
        #expect(throws: AssertionVerificationError.rpIdMismatch) {
            _ = try verify(try Self.assertion(), [Self.enrolled()], "example.com", Self.clientDataHash, false)
        }
        #expect(throws: AssertionVerificationError.signatureInvalid) {
            _ = try verify(try Self.assertion(), [Self.enrolled()], Self.rpId, Data(count: 32), false)
        }
        #expect(throws: AssertionVerificationError.counterDidNotAdvance(stored: 7, received: 7)) {
            _ = try verify(try Self.assertion(), [Self.enrolled(signCount: 7)], Self.rpId, Self.clientDataHash, false)
        }
        #expect(throws: AssertionVerificationError.counterDidNotAdvance(stored: 90, received: 7)) {
            _ = try verify(try Self.assertion(), [Self.enrolled(signCount: 90)], Self.rpId, Self.clientDataHash, false)
        }

        // Flags without UV (0x01) fail when the enrolment requires UV, and
        // flags without UP fail always. Flags are checked before the
        // signature, so these fail on flags although the signature no
        // longer matches.
        var upOnly = Self.assertionAuthData
        upOnly[32] = 0x01
        #expect(throws: AssertionVerificationError.userVerificationMissing) {
            _ = try verify(try Self.assertion(authData: upOnly), [Self.enrolled(requiresUV: true)], Self.rpId, Self.clientDataHash, false)
        }
        #expect(throws: AssertionVerificationError.userVerificationMissing) {
            _ = try verify(try Self.assertion(authData: upOnly), [Self.enrolled()], Self.rpId, Self.clientDataHash, true)
        }
        var noUP = Self.assertionAuthData
        noUP[32] = 0x04
        #expect(throws: AssertionVerificationError.userPresenceMissing) {
            _ = try verify(try Self.assertion(authData: noUP), [Self.enrolled()], Self.rpId, Self.clientDataHash, false)
        }
    }

    @Test("A key that never reports a counter is accepted at zero")
    func zeroCounter() throws {
        let key = P256.Signing.PrivateKey()
        let publicKey = COSEKey(p256SigningKey: key.publicKey)
        var authData = Data(SHA256.hash(data: Data(Self.rpId.utf8)))
        authData.append(0x01)
        authData.append(contentsOf: [0, 0, 0, 0])
        let signature = try key.signature(for: authData + Self.clientDataHash).derRepresentation
        let response = try Self.assertion(authData: authData, signature: signature)
        let result = try SecurityKeyAssertionVerifier.verify(
            response,
            enrolled: [EnrolledCredential(credentialId: Data([9, 9]), publicKey: publicKey, signCount: 0, requiresUserVerification: false)],
            rpId: Self.rpId, clientDataHash: Self.clientDataHash, userVerificationRequired: false
        )
        #expect(result.signCount == 0)
    }
}
