import CryptoKit
import Foundation

// CTAP2 commands, status codes, and the request and response shapes the app
// lock uses. Integer keys and names follow the CTAP 2.1 Proposed Standard
// (2021-06-15); section numbers are cited next to each structure.

/// Authenticator API command bytes, CTAP 2.1 section 6.
enum CTAP2Command: UInt8, Sendable {
    case makeCredential = 0x01
    case getAssertion = 0x02
    case getInfo = 0x04
    case clientPIN = 0x06
    case reset = 0x07
    case getNextAssertion = 0x08
    case selection = 0x0B
}

/// Status codes, CTAP 2.1 section 8.2.
enum CTAP2Status: Equatable, Sendable {
    case ok
    case invalidCommand
    case invalidParameter
    case invalidLength
    case invalidSequence
    case timeout
    case channelBusy
    case invalidCBOR
    case missingParameter
    case limitExceeded
    case credentialExcluded
    case processing
    case invalidCredential
    case userActionPending
    case operationPending
    case unsupportedAlgorithm
    case operationDenied
    case keyStoreFull
    case unsupportedOption
    case invalidOption
    case keepaliveCancel
    case noCredentials
    case userActionTimeout
    case notAllowed
    case pinInvalid
    case pinBlocked
    case pinAuthInvalid
    case pinAuthBlocked
    case pinNotSet
    case pinUvAuthTokenRequired
    case pinPolicyViolation
    case requestTooLarge
    case actionTimeout
    case userPresenceRequired
    case uvBlocked
    case integrityFailure
    case invalidSubcommand
    case uvInvalid
    case unauthorizedPermission
    case other(UInt8)

    init(_ byte: UInt8) {
        switch byte {
        case 0x00: self = .ok
        case 0x01: self = .invalidCommand
        case 0x02: self = .invalidParameter
        case 0x03: self = .invalidLength
        case 0x04: self = .invalidSequence
        case 0x05: self = .timeout
        case 0x06: self = .channelBusy
        case 0x12: self = .invalidCBOR
        case 0x14: self = .missingParameter
        case 0x15: self = .limitExceeded
        case 0x19: self = .credentialExcluded
        case 0x21: self = .processing
        case 0x22: self = .invalidCredential
        case 0x23: self = .userActionPending
        case 0x24: self = .operationPending
        case 0x26: self = .unsupportedAlgorithm
        case 0x27: self = .operationDenied
        case 0x28: self = .keyStoreFull
        case 0x2B: self = .unsupportedOption
        case 0x2C: self = .invalidOption
        case 0x2D: self = .keepaliveCancel
        case 0x2E: self = .noCredentials
        case 0x2F: self = .userActionTimeout
        case 0x30: self = .notAllowed
        case 0x31: self = .pinInvalid
        case 0x32: self = .pinBlocked
        case 0x33: self = .pinAuthInvalid
        case 0x34: self = .pinAuthBlocked
        case 0x35: self = .pinNotSet
        case 0x36: self = .pinUvAuthTokenRequired
        case 0x37: self = .pinPolicyViolation
        case 0x39: self = .requestTooLarge
        case 0x3A: self = .actionTimeout
        case 0x3B: self = .userPresenceRequired
        case 0x3C: self = .uvBlocked
        case 0x3D: self = .integrityFailure
        case 0x3E: self = .invalidSubcommand
        case 0x3F: self = .uvInvalid
        case 0x40: self = .unauthorizedPermission
        default: self = .other(byte)
        }
    }
}

enum CTAP2Error: Error, Equatable, Sendable {
    case status(CTAP2Status)
    case emptyResponse
    case malformedResponse(String)
    case invalidAuthenticatorData(String)
    case unsupportedKey(String)
}

// MARK: - Device-reported counts

/// Ranges for integers a key reports that the app uses as counts, lengths,
/// sizes or retry counters. CTAP defines all of them as unsigned.
enum CTAP2Bounds {
    /// List lengths, message sizes and credential ID lengths. A CTAPHID
    /// message length and the credentialIdLength in authenticator data are
    /// both 16-bit, so nothing larger is meaningful; none of these is zero.
    static let size = 1...65_535
    /// Section 6.5.1: a PIN has at least 4 code points and at most 63 bytes,
    /// so a minimum PIN length outside 4...63 is one no valid PIN meets.
    static let minPINLength = 4...63
    /// pinRetries and uvRetries (section 6.5.5.2, 6.5.5.6) are small
    /// counters; anything past a byte is not a real count.
    static let retries = 0...255
}

extension CBOR {
    /// An unsigned integer inside `range`, or nil for anything else.
    ///
    /// A key's counts and sizes are decoded through this, never through
    /// `intValue`: a faulty or hostile key can send a negative or absurd
    /// value, and Swift traps on a negative count in calls such as
    /// `prefix`, which would end the app.
    func unsignedValue(in range: ClosedRange<Int>) -> Int? {
        guard let value = uint64Value, value <= UInt64(Int.max) else { return nil }
        let count = Int(value)
        return range.contains(count) ? count : nil
    }
}

// MARK: - COSE keys

/// An EC2 P-256 COSE_Key (RFC 9052 section 7, RFC 9053 section 7.1.1).
struct COSEKey: Equatable, Sendable {
    /// ES256, the only credential algorithm the app lock accepts.
    static let es256 = -7
    /// ECDH-ES+HKDF-256, the label CTAP 2.1 section 6.5.6 puts on key
    /// agreement keys "although this is not the algorithm actually used".
    static let ecdhEsHkdf256 = -25

    let x: Data
    let y: Data
    let algorithm: Int

    init(x: Data, y: Data, algorithm: Int) {
        self.x = x
        self.y = y
        self.algorithm = algorithm
    }

    init(p256SigningKey key: P256.Signing.PublicKey) {
        let raw = key.rawRepresentation
        self.init(x: raw.prefix(32), y: raw.suffix(32), algorithm: Self.es256)
    }

    /// Parse a COSE_Key, requiring kty EC2 (2), crv P-256 (1), 32-byte
    /// coordinates, and, when given, a specific algorithm.
    init(cbor: CBOR, requiredAlgorithm: Int? = nil) throws {
        guard cbor.mapValue != nil else { throw CTAP2Error.unsupportedKey("not a map") }
        guard cbor[1]?.intValue == 2 else { throw CTAP2Error.unsupportedKey("kty is not EC2") }
        guard cbor[-1]?.intValue == 1 else { throw CTAP2Error.unsupportedKey("curve is not P-256") }
        guard let algorithm = cbor[3]?.intValue else { throw CTAP2Error.unsupportedKey("missing alg") }
        if let requiredAlgorithm, algorithm != requiredAlgorithm {
            throw CTAP2Error.unsupportedKey("alg \(algorithm)")
        }
        guard let x = cbor[-2]?.bytesValue, x.count == 32,
              let y = cbor[-3]?.bytesValue, y.count == 32 else {
            throw CTAP2Error.unsupportedKey("bad coordinates")
        }
        self.init(x: x, y: y, algorithm: algorithm)
    }

    var cbor: CBOR {
        .map([
            .int(1): .int(2),
            .int(3): .int(algorithm),
            .int(-1): .int(1),
            .int(-2): .bytes(x),
            .int(-3): .bytes(y),
        ])
    }

    /// Uncompressed SEC1 point, 0x04 || x || y.
    var x963Representation: Data {
        Data([0x04]) + x + y
    }
}

/// ES256 signature verification (ECDSA P-256 with SHA-256, DER signature).
enum ES256 {
    static func verify(signature: Data, message: Data, publicKey: COSEKey) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: publicKey.x963Representation),
              let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature) else {
            return false
        }
        return key.isValidSignature(parsed, for: message)
    }
}

// MARK: - Authenticator data

/// Authenticator data, WebAuthn Level 2 section 6.1:
/// rpIdHash[32] flags[1] signCount[4] attestedCredentialData? extensions?
struct AuthenticatorData: Equatable, Sendable {
    struct Flags: OptionSet, Equatable, Sendable {
        let rawValue: UInt8
        static let userPresent = Flags(rawValue: 0x01)
        static let userVerified = Flags(rawValue: 0x04)
        static let attestedCredentialData = Flags(rawValue: 0x40)
        static let extensionData = Flags(rawValue: 0x80)
    }

    /// WebAuthn Level 2 section 6.5.1.
    struct AttestedCredential: Equatable, Sendable {
        let aaguid: Data
        let credentialId: Data
        let publicKey: COSEKey
    }

    let rpIdHash: Data
    let flags: Flags
    let signCount: UInt32
    let attestedCredential: AttestedCredential?
    let extensions: CBOR?

    init(_ data: Data) throws {
        let bytes = [UInt8](data)
        guard bytes.count >= 37 else { throw CTAP2Error.invalidAuthenticatorData("too short") }
        rpIdHash = Data(bytes[0..<32])
        flags = Flags(rawValue: bytes[32])
        signCount = UInt32(bytes[33]) << 24 | UInt32(bytes[34]) << 16 | UInt32(bytes[35]) << 8 | UInt32(bytes[36])
        var offset = 37

        if flags.contains(.attestedCredentialData) {
            guard bytes.count >= offset + 18 else {
                throw CTAP2Error.invalidAuthenticatorData("truncated attested credential data")
            }
            let aaguid = Data(bytes[offset..<(offset + 16)])
            let idLength = Int(bytes[offset + 16]) << 8 | Int(bytes[offset + 17])
            offset += 18
            guard idLength > 0, bytes.count >= offset + idLength else {
                throw CTAP2Error.invalidAuthenticatorData("truncated credential ID")
            }
            let credentialId = Data(bytes[offset..<(offset + idLength)])
            offset += idLength
            let (keyCBOR, consumed): (CBOR, Int)
            do {
                (keyCBOR, consumed) = try CBORDecoder.decodePrefix(Data(bytes[offset...]))
            } catch {
                throw CTAP2Error.invalidAuthenticatorData("credential public key: \(error)")
            }
            offset += consumed
            attestedCredential = AttestedCredential(
                aaguid: aaguid,
                credentialId: credentialId,
                publicKey: try COSEKey(cbor: keyCBOR, requiredAlgorithm: COSEKey.es256)
            )
        } else {
            attestedCredential = nil
        }

        if flags.contains(.extensionData) {
            do {
                let (value, consumed) = try CBORDecoder.decodePrefix(Data(bytes[offset...]))
                guard value.mapValue != nil else {
                    throw CTAP2Error.invalidAuthenticatorData("extensions are not a map")
                }
                extensions = value
                offset += consumed
            } catch let error as CTAP2Error {
                throw error
            } catch {
                throw CTAP2Error.invalidAuthenticatorData("extensions: \(error)")
            }
        } else {
            extensions = nil
        }

        guard offset == bytes.count else {
            throw CTAP2Error.invalidAuthenticatorData("trailing bytes")
        }
    }
}

// MARK: - authenticatorGetInfo (section 6.4)

/// The members the app reads. Counts, lengths and sizes are nil when the key
/// leaves them out or sends a value outside `CTAP2Bounds`, so every use can
/// rely on a present value being in range.
struct CTAP2GetInfo: Equatable, Sendable {
    let versions: [String]
    let extensions: [String]
    let aaguid: Data
    let options: [String: Bool]
    let maxMessageSize: Int?
    let pinUvAuthProtocols: [Int]
    let maxCredentialCountInList: Int?
    let maxCredentialIdLength: Int?
    let transports: [String]
    let algorithms: [Int]?
    let minPINLength: Int?
    let firmwareVersion: Int?

    init(cbor: CBOR) throws {
        guard cbor.mapValue != nil else { throw CTAP2Error.malformedResponse("getInfo is not a map") }
        guard let versions = cbor[0x01]?.arrayValue?.compactMap(\.textValue), !versions.isEmpty else {
            throw CTAP2Error.malformedResponse("getInfo has no versions")
        }
        guard let aaguid = cbor[0x03]?.bytesValue, aaguid.count == 16 else {
            throw CTAP2Error.malformedResponse("getInfo has no aaguid")
        }
        self.versions = versions
        self.aaguid = aaguid
        extensions = cbor[0x02]?.arrayValue?.compactMap(\.textValue) ?? []
        var options: [String: Bool] = [:]
        for (key, value) in cbor[0x04]?.mapValue ?? [:] {
            if let name = key.textValue, let flag = value.boolValue {
                options[name] = flag
            }
        }
        self.options = options
        maxMessageSize = cbor[0x05]?.unsignedValue(in: CTAP2Bounds.size)
        pinUvAuthProtocols = cbor[0x06]?.arrayValue?.compactMap(\.intValue) ?? []
        maxCredentialCountInList = cbor[0x07]?.unsignedValue(in: CTAP2Bounds.size)
        maxCredentialIdLength = cbor[0x08]?.unsignedValue(in: CTAP2Bounds.size)
        transports = cbor[0x09]?.arrayValue?.compactMap(\.textValue) ?? []
        algorithms = cbor[0x0A]?.arrayValue?.compactMap { entry -> Int? in
            guard entry["type"]?.textValue == "public-key" else { return nil }
            return entry["alg"]?.intValue
        }
        minPINLength = cbor[0x0D]?.unsignedValue(in: CTAP2Bounds.minPINLength)
        firmwareVersion = cbor[0x0E]?.intValue
    }

    /// Section 6.4 option "clientPin": true means a PIN is set; false means
    /// PIN is supported but not set; absent means not supported.
    var clientPinIsSet: Bool { options["clientPin"] == true }
    var supportsClientPin: Bool { options["clientPin"] != nil }
    /// Option "uv": built-in user verification (for example a fingerprint
    /// sensor on the key) is configured.
    var supportsBuiltInUserVerification: Bool { options["uv"] == true }
    var supportsPinUvAuthToken: Bool { options["pinUvAuthToken"] == true }
    /// authenticatorSelection (section 6.9) is a CTAP 2.1 command.
    var supportsAuthenticatorSelection: Bool {
        versions.contains("FIDO_2_1") || versions.contains("FIDO_2_1_PRE")
    }
    /// Section 6.4: an absent algorithms list means ES256 only.
    var supportsES256: Bool { algorithms.map { $0.contains(COSEKey.es256) } ?? true }

    /// Prefer protocol two; fall back to one, which every CTAP 2.0 key with
    /// clientPin supports even when it does not list protocols.
    var preferredPinUvAuthProtocol: Int? {
        if pinUvAuthProtocols.contains(2) { return 2 }
        if pinUvAuthProtocols.contains(1) { return 1 }
        if pinUvAuthProtocols.isEmpty, supportsClientPin || supportsBuiltInUserVerification { return 1 }
        return nil
    }
}

// MARK: - authenticatorMakeCredential (section 6.1)

struct MakeCredentialRequest: Sendable {
    let clientDataHash: Data
    let rpId: String
    let rpName: String
    let userId: Data
    let userName: String
    let userDisplayName: String
    let excludeCredentialIds: [Data]
    let pinUvAuthParam: Data?
    let pinUvAuthProtocol: Int?
    var userVerification = false

    var cbor: CBOR {
        var map: [CBOR: CBOR] = [
            .unsigned(0x01): .bytes(clientDataHash),
            .unsigned(0x02): .map([.text("id"): .text(rpId), .text("name"): .text(rpName)]),
            .unsigned(0x03): .map([
                .text("id"): .bytes(userId),
                .text("name"): .text(userName),
                .text("displayName"): .text(userDisplayName),
            ]),
            .unsigned(0x04): .array([.map([.text("alg"): .int(COSEKey.es256), .text("type"): .text("public-key")])]),
        ]
        if !excludeCredentialIds.isEmpty {
            map[.unsigned(0x05)] = .array(excludeCredentialIds.map(Self.descriptor))
        }
        // A non-discoverable credential: nothing is left on the key that
        // names this Mac, and the credential ID itself is what the app keeps.
        var options: [CBOR: CBOR] = [.text("rk"): .bool(false)]
        if userVerification {
            options[.text("uv")] = .bool(true)
        }
        map[.unsigned(0x07)] = .map(options)
        if let pinUvAuthParam, let pinUvAuthProtocol {
            map[.unsigned(0x08)] = .bytes(pinUvAuthParam)
            map[.unsigned(0x09)] = .int(pinUvAuthProtocol)
        }
        return .map(map)
    }

    static func descriptor(_ id: Data) -> CBOR {
        .map([.text("id"): .bytes(id), .text("type"): .text("public-key")])
    }
}

struct MakeCredentialResponse: Sendable {
    let format: String
    let rawAuthenticatorData: Data
    let authenticatorData: AuthenticatorData

    init(cbor: CBOR) throws {
        guard let format = cbor[0x01]?.textValue,
              let authData = cbor[0x02]?.bytesValue,
              cbor[0x03]?.mapValue != nil else {
            throw CTAP2Error.malformedResponse("makeCredential response is missing fmt, authData, or attStmt")
        }
        self.format = format
        rawAuthenticatorData = authData
        authenticatorData = try AuthenticatorData(authData)
        guard authenticatorData.attestedCredential != nil else {
            throw CTAP2Error.invalidAuthenticatorData("no attested credential")
        }
    }
}

// MARK: - authenticatorGetAssertion (section 6.2)

struct GetAssertionRequest: Sendable {
    let rpId: String
    let clientDataHash: Data
    let allowCredentialIds: [Data]
    var pinUvAuthParam: Data?
    var pinUvAuthProtocol: Int?
    var userVerification = false
    /// Option "up". False only for a pre-flight (section 5): the key answers
    /// without a touch whether it holds a credential in the allowList, and
    /// the assertion it returns has UP clear and unlocks nothing.
    var userPresence = true

    var cbor: CBOR {
        var map: [CBOR: CBOR] = [
            .unsigned(0x01): .text(rpId),
            .unsigned(0x02): .bytes(clientDataHash),
        ]
        // Section 6.2: allowList, when present, holds at least one entry.
        if !allowCredentialIds.isEmpty {
            map[.unsigned(0x03)] = .array(allowCredentialIds.map(MakeCredentialRequest.descriptor))
        }
        var options: [CBOR: CBOR] = [.text("up"): .bool(userPresence)]
        if userVerification {
            options[.text("uv")] = .bool(true)
        }
        map[.unsigned(0x05)] = .map(options)
        if let pinUvAuthParam, let pinUvAuthProtocol {
            map[.unsigned(0x06)] = .bytes(pinUvAuthParam)
            map[.unsigned(0x07)] = .int(pinUvAuthProtocol)
        }
        return .map(map)
    }
}

struct GetAssertionResponse: Sendable {
    /// CTAP 2.1 marks credential (0x01) required; CTAP 2.0 allowed omitting
    /// it when the allowList held exactly one entry, so nil is kept here and
    /// resolved by the verifier.
    let credentialId: Data?
    let rawAuthenticatorData: Data
    let authenticatorData: AuthenticatorData
    let signature: Data
    let numberOfCredentials: Int?

    init(cbor: CBOR) throws {
        guard let authData = cbor[0x02]?.bytesValue,
              let signature = cbor[0x03]?.bytesValue else {
            throw CTAP2Error.malformedResponse("getAssertion response is missing authData or signature")
        }
        if let credential = cbor[0x01] {
            guard let id = credential["id"]?.bytesValue else {
                throw CTAP2Error.malformedResponse("credential descriptor has no id")
            }
            credentialId = id
        } else {
            credentialId = nil
        }
        rawAuthenticatorData = authData
        authenticatorData = try AuthenticatorData(authData)
        self.signature = signature
        numberOfCredentials = cbor[0x05]?.unsignedValue(in: CTAP2Bounds.size)
    }
}

// MARK: - Assertion verification

struct EnrolledCredential: Equatable, Sendable {
    let credentialId: Data
    let publicKey: COSEKey
    let signCount: UInt32
    let requiresUserVerification: Bool
}

struct VerifiedAssertion: Equatable, Sendable {
    let credentialId: Data
    let signCount: UInt32
}

enum AssertionVerificationError: Error, Equatable, Sendable {
    case missingCredential
    case unknownCredential
    case rpIdMismatch
    case userPresenceMissing
    case userVerificationMissing
    case signatureInvalid
    case counterDidNotAdvance(stored: UInt32, received: UInt32)
}

enum SecurityKeyAssertionVerifier {
    /// Check an assertion the way a WebAuthn relying party would (WebAuthn
    /// Level 2 section 7.2, steps 13 to 21, without clientDataJSON: the app
    /// generated the 32-byte clientDataHash itself).
    static func verify(
        _ response: GetAssertionResponse,
        enrolled: [EnrolledCredential],
        rpId: String,
        clientDataHash: Data,
        userVerificationRequired: Bool
    ) throws -> VerifiedAssertion {
        let credential: EnrolledCredential
        if let id = response.credentialId {
            guard let match = enrolled.first(where: { $0.credentialId == id }) else {
                throw AssertionVerificationError.unknownCredential
            }
            credential = match
        } else {
            guard enrolled.count == 1 else { throw AssertionVerificationError.missingCredential }
            credential = enrolled[0]
        }

        let data = response.authenticatorData
        guard data.rpIdHash == Data(SHA256.hash(data: Data(rpId.utf8))) else {
            throw AssertionVerificationError.rpIdMismatch
        }
        guard data.flags.contains(.userPresent) else {
            throw AssertionVerificationError.userPresenceMissing
        }
        if userVerificationRequired || credential.requiresUserVerification {
            guard data.flags.contains(.userVerified) else {
                throw AssertionVerificationError.userVerificationMissing
            }
        }
        guard ES256.verify(
            signature: response.signature,
            message: response.rawAuthenticatorData + clientDataHash,
            publicKey: credential.publicKey
        ) else {
            throw AssertionVerificationError.signatureInvalid
        }
        // WebAuthn Level 2 section 7.2 step 21: when either counter is
        // nonzero, the new value must be greater, or the key may be cloned.
        if data.signCount != 0 || credential.signCount != 0 {
            guard data.signCount > credential.signCount else {
                throw AssertionVerificationError.counterDidNotAdvance(
                    stored: credential.signCount,
                    received: data.signCount
                )
            }
        }
        return VerifiedAssertion(credentialId: credential.credentialId, signCount: data.signCount)
    }
}
