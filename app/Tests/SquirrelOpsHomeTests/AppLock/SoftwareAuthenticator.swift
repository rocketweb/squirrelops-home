import CryptoKit
import Foundation

@testable import SquirrelOpsHome

/// A software CTAP2 authenticator behind a `FakeFIDODevice`, implementing
/// just enough of CTAP 2.1 (getInfo, clientPIN with protocols one and two,
/// makeCredential, getAssertion, selection) to exercise the app's client
/// end to end with real cryptography.
final class SoftwareAuthenticator: @unchecked Sendable {
    struct Configuration {
        var pin: String?
        var pinRetries = 8
        var ctap21 = true
        var pinProtocols = [2, 1]
        var builtInUV = false
        var countsSignatures = true
        var declinesUserPresence = false
        var maxCredentialCountInList = 8
        /// What getInfo reports as maxCredentialCountInList when it is not
        /// the limit the key enforces, as a faulty key might.
        var reportedMaxCredentialCountInList: CBOR?
        /// When false, selection waits for a touch that never comes.
        var touchedForSelection = true
        var touchKeepalives = 2
    }

    let device: FakeFIDODevice
    private let lock = NSLock()
    private var configuration: Configuration
    private var credentials: [Data: (rpIdHash: Data, key: P256.Signing.PrivateKey)] = [:]
    private var counter: UInt32 = 0
    private var token: Data?
    private var tokenProtocol = 2
    private var tokenPermissions = 0
    private var consecutivePINMismatches = 0
    private var retries: Int
    private let keyAgreementKey = P256.KeyAgreement.PrivateKey()
    private var _commands: [UInt8] = []
    private var _pinSubcommands: [Int] = []
    private var _preflights: [[Data]] = []
    private var _excludeLists: [[Data]] = []

    var commands: [UInt8] { lock.withLock { _commands } }
    /// The allowList of each getAssertion sent with "up" false.
    var preflights: [[Data]] { lock.withLock { _preflights } }
    /// The excludeList of each makeCredential.
    var excludeLists: [[Data]] { lock.withLock { _excludeLists } }
    var pinSubcommands: [Int] { lock.withLock { _pinSubcommands } }
    var credentialCount: Int { lock.withLock { credentials.count } }
    var remainingPINRetries: Int { lock.withLock { retries } }

    init(_ configuration: Configuration = Configuration(), channel: UInt32 = 0x0102_0304) {
        self.configuration = configuration
        retries = configuration.pinRetries
        device = FakeFIDODevice(assignedChannel: channel)
        device.respond = { [unowned self] message, device in
            self.handle(message, device: device)
        }
    }

    func reconfigure(_ change: (inout Configuration) -> Void) {
        lock.withLock { change(&configuration) }
    }

    func resetCounter(to value: UInt32) {
        lock.withLock { counter = value }
    }

    // MARK: Dispatch

    private func handle(_ message: FakeFIDODevice.HostMessage, device: FakeFIDODevice) -> [Data] {
        if message.command == CTAPHID.Command.initialize.rawValue {
            return device.initResponse(for: message)
        }
        if message.command == CTAPHID.Command.cancel.rawValue {
            return device.cborResponse(status: 0x2D)
        }
        guard message.command == CTAPHID.Command.cbor.rawValue, let command = message.payload.first else {
            return device.hidError(0x01)
        }
        lock.lock()
        defer { lock.unlock() }
        _commands.append(command)
        let parameters = message.payload.count > 1 ? try? CBORDecoder.decode(Data(message.payload.dropFirst())) : nil
        switch command {
        case 0x04: return ok(device, getInfo())
        case 0x06: return clientPIN(parameters ?? .null, device)
        case 0x01: return makeCredential(parameters ?? .null, device)
        case 0x02: return getAssertion(parameters ?? .null, device)
        case 0x0B:
            guard configuration.ctap21 else { return device.cborResponse(status: 0x01) }
            guard configuration.touchedForSelection else { return device.keepalive(2) }
            return touch(device) + device.cborResponse(status: 0)
        default:
            return device.cborResponse(status: 0x01)
        }
    }

    private func ok(_ device: FakeFIDODevice, _ body: CBOR) -> [Data] {
        device.cborResponse(status: 0, body: CBOREncoder.encode(body))
    }

    private func touch(_ device: FakeFIDODevice) -> [Data] {
        (0..<configuration.touchKeepalives).flatMap { _ in device.keepalive(2) }
    }

    // MARK: getInfo

    private func getInfo() -> CBOR {
        var options: [CBOR: CBOR] = [.text("rk"): .bool(true), .text("up"): .bool(true)]
        options[.text("clientPin")] = .bool(configuration.pin != nil)
        if configuration.ctap21 { options[.text("pinUvAuthToken")] = .bool(true) }
        if configuration.builtInUV { options[.text("uv")] = .bool(true) }
        var map: [CBOR: CBOR] = [
            .unsigned(0x01): .array(configuration.ctap21 ? [.text("FIDO_2_0"), .text("FIDO_2_1")] : [.text("FIDO_2_0")]),
            .unsigned(0x03): .bytes(Data(repeating: 0x5A, count: 16)),
            .unsigned(0x04): .map(options),
            .unsigned(0x07): configuration.reportedMaxCredentialCountInList
                ?? .int(configuration.maxCredentialCountInList),
        ]
        if !configuration.pinProtocols.isEmpty {
            map[.unsigned(0x06)] = .array(configuration.pinProtocols.map { .int($0) })
        }
        return .map(map)
    }

    // MARK: clientPIN

    private func pinProtocol(_ version: Int) -> (any PinUvAuthProtocol)? {
        guard configuration.pinProtocols.contains(version) || (configuration.pinProtocols.isEmpty && version == 1) else {
            return nil
        }
        return version == 2 ? PinUvAuthProtocolTwo() : PinUvAuthProtocolOne()
    }

    private func sharedSecret(_ version: Int, platform: CBOR?) -> Data? {
        guard let platform, let cose = try? COSEKey(cbor: platform),
              let peer = try? P256.KeyAgreement.PublicKey(x963Representation: cose.x963Representation),
              let secret = try? keyAgreementKey.sharedSecretFromKeyAgreement(with: peer) else {
            return nil
        }
        let z = secret.withUnsafeBytes { Data($0) }
        return version == 2 ? PinUvAuthProtocolTwo.kdf(z) : Data(SHA256.hash(data: z))
    }

    private func clientPIN(_ parameters: CBOR, _ device: FakeFIDODevice) -> [Data] {
        guard let version = parameters[0x01]?.intValue, let subcommand = parameters[0x02]?.intValue,
              let proto = pinProtocol(version) else {
            return device.cborResponse(status: 0x02)
        }
        _pinSubcommands.append(subcommand)
        switch subcommand {
        case 0x01:
            return ok(device, .map([.unsigned(0x03): .int(retries)]))
        case 0x02:
            let raw = keyAgreementKey.publicKey.rawRepresentation
            let cose = COSEKey(x: raw.prefix(32), y: raw.suffix(32), algorithm: -25)
            return ok(device, .map([.unsigned(0x01): cose.cbor]))
        case 0x05, 0x09:
            guard let pin = configuration.pin else { return device.cborResponse(status: 0x35) }
            if subcommand == 0x09 && !configuration.ctap21 { return device.cborResponse(status: 0x3E) }
            if subcommand == 0x09 && (parameters[0x09]?.intValue ?? 0) == 0 { return device.cborResponse(status: 0x02) }
            guard retries > 0 else { return device.cborResponse(status: 0x32) }
            guard consecutivePINMismatches < 3 else { return device.cborResponse(status: 0x34) }
            guard let shared = sharedSecret(version, platform: parameters[0x03]),
                  let encrypted = parameters[0x06]?.bytesValue,
                  let pinHash = try? proto.decrypt(key: shared, ciphertext: encrypted) else {
                return device.cborResponse(status: 0x02)
            }
            retries -= 1
            guard pinHash == Data(SHA256.hash(data: Data(pin.precomposedStringWithCanonicalMapping.utf8)).prefix(16)) else {
                consecutivePINMismatches += 1
                if retries == 0 { return device.cborResponse(status: 0x32) }
                return device.cborResponse(status: consecutivePINMismatches >= 3 ? 0x34 : 0x31)
            }
            consecutivePINMismatches = 0
            retries = configuration.pinRetries
            return issueToken(proto, shared: shared, permissions: subcommand == 0x09 ? parameters[0x09]?.intValue ?? 0 : 0x03, device)
        case 0x06:
            guard configuration.builtInUV, let shared = sharedSecret(version, platform: parameters[0x03]) else {
                return device.cborResponse(status: 0x2B)
            }
            return touch(device) + issueToken(proto, shared: shared, permissions: parameters[0x09]?.intValue ?? 0, device)
        default:
            return device.cborResponse(status: 0x3E)
        }
    }

    private func issueToken(_ proto: any PinUvAuthProtocol, shared: Data, permissions: Int, _ device: FakeFIDODevice) -> [Data] {
        let newToken = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        token = newToken
        tokenProtocol = proto.version
        tokenPermissions = permissions
        guard let encrypted = try? proto.encrypt(key: shared, plaintext: newToken) else {
            return device.cborResponse(status: 0x7F)
        }
        return ok(device, .map([.unsigned(0x02): .bytes(encrypted)]))
    }

    /// Returns nil when no token was offered, true when it verifies.
    private func verifyToken(_ parameters: CBOR, paramKey: Int, protocolKey: Int, message: Data, permission: Int) -> Bool? {
        guard let param = parameters[paramKey]?.bytesValue else { return nil }
        guard let token, parameters[protocolKey]?.intValue == tokenProtocol,
              tokenPermissions & permission != 0 else { return false }
        let proto: any PinUvAuthProtocol = tokenProtocol == 2 ? PinUvAuthProtocolTwo() : PinUvAuthProtocolOne()
        return proto.authenticate(key: token, message: message) == param
    }

    /// CTAP 2.1 sections 6.1.2 step 14.4 and 6.2.2 step 9.4: once user
    /// presence is collected the token keeps only its lbw permission.
    /// CTAP 2.0 tokens have no permissions to clear.
    private func consumeTokenPermissions() {
        guard configuration.ctap21 else { return }
        tokenPermissions &= 0x10
    }

    // MARK: makeCredential / getAssertion

    private func makeCredential(_ parameters: CBOR, _ device: FakeFIDODevice) -> [Data] {
        guard let cdh = parameters[0x01]?.bytesValue, let rpId = parameters[0x02]?["id"]?.textValue else {
            return device.cborResponse(status: 0x14)
        }
        let rpIdHash = Data(SHA256.hash(data: Data(rpId.utf8)))
        let excluded = (parameters[0x05]?.arrayValue ?? []).compactMap { $0["id"]?.bytesValue }
        _excludeLists.append(excluded)
        if excluded.count > configuration.maxCredentialCountInList {
            return device.cborResponse(status: 0x15)
        }
        var verified = false
        switch verifyToken(parameters, paramKey: 0x08, protocolKey: 0x09, message: cdh, permission: 0x01) {
        case .some(true): verified = true
        case .some(false): return device.cborResponse(status: 0x33)
        case nil:
            if configuration.pin != nil { return device.cborResponse(status: 0x36) }
            if parameters[0x07]?["uv"]?.boolValue == true {
                guard configuration.builtInUV else { return device.cborResponse(status: 0x2C) }
                verified = true
            }
        }
        for descriptor in parameters[0x05]?.arrayValue ?? [] {
            if let id = descriptor["id"]?.bytesValue, credentials[id]?.rpIdHash == rpIdHash {
                return touch(device) + device.cborResponse(status: 0x19)
            }
        }
        if configuration.declinesUserPresence {
            return touch(device) + device.cborResponse(status: 0x27)
        }
        if verified { consumeTokenPermissions() }
        let key = P256.Signing.PrivateKey()
        let credentialId = Data((0..<48).map { _ in UInt8.random(in: 0...255) })
        credentials[credentialId] = (rpIdHash, key)
        if configuration.countsSignatures { counter += 1 }
        var authData = rpIdHash
        authData.append(0x41 | (verified ? 0x04 : 0))
        authData.append(contentsOf: withUnsafeBytes(of: counter.bigEndian, Array.init))
        authData.append(Data(repeating: 0x5A, count: 16))
        authData.append(contentsOf: [0, UInt8(credentialId.count)])
        authData.append(credentialId)
        authData.append(CBOREncoder.encode(COSEKey(p256SigningKey: key.publicKey).cbor))
        let signature = (try? key.signature(for: authData + cdh).derRepresentation) ?? Data()
        return touch(device) + ok(device, .map([
            .unsigned(0x01): .text("packed"),
            .unsigned(0x02): .bytes(authData),
            .unsigned(0x03): .map([.text("alg"): .int(-7), .text("sig"): .bytes(signature)]),
        ]))
    }

    private func getAssertion(_ parameters: CBOR, _ device: FakeFIDODevice) -> [Data] {
        if let param = parameters[0x06]?.bytesValue, param.isEmpty {
            return touch(device) + device.cborResponse(status: configuration.pin == nil ? 0x35 : 0x31)
        }
        guard let rpId = parameters[0x01]?.textValue, let cdh = parameters[0x02]?.bytesValue else {
            return device.cborResponse(status: 0x14)
        }
        let rpIdHash = Data(SHA256.hash(data: Data(rpId.utf8)))
        let allowed = (parameters[0x03]?.arrayValue ?? []).compactMap { $0["id"]?.bytesValue }
        // Section 6.2.2 step 4.5.1: an absent "up" is true. With "up" false
        // (a pre-flight, section 5) step 9 is skipped: no touch, UP clear,
        // and the token keeps its permissions.
        let userPresence = parameters[0x05]?["up"]?.boolValue ?? true
        if !userPresence { _preflights.append(allowed) }
        if allowed.count > configuration.maxCredentialCountInList {
            return device.cborResponse(status: 0x15)
        }
        guard let id = allowed.first(where: { credentials[$0]?.rpIdHash == rpIdHash }),
              let credential = credentials[id] else {
            return device.cborResponse(status: 0x2E)
        }
        var verified = false
        switch verifyToken(parameters, paramKey: 0x06, protocolKey: 0x07, message: cdh, permission: 0x02) {
        case .some(true): verified = true
        case .some(false): return device.cborResponse(status: 0x33)
        case nil:
            if parameters[0x05]?["uv"]?.boolValue == true {
                guard configuration.builtInUV else { return device.cborResponse(status: 0x2C) }
                verified = true
            }
        }
        if userPresence && configuration.declinesUserPresence {
            return touch(device) + device.cborResponse(status: 0x27)
        }
        if verified && userPresence { consumeTokenPermissions() }
        if configuration.countsSignatures { counter += 1 }
        var authData = rpIdHash
        authData.append((userPresence ? 0x01 : 0) | (verified ? 0x04 : 0))
        authData.append(contentsOf: withUnsafeBytes(of: counter.bigEndian, Array.init))
        let signature = (try? credential.key.signature(for: authData + cdh).derRepresentation) ?? Data()
        return (userPresence ? touch(device) : []) + ok(device, .map([
            .unsigned(0x01): .map([.text("id"): .bytes(id), .text("type"): .text("public-key")]),
            .unsigned(0x02): .bytes(authData),
            .unsigned(0x03): .bytes(signature),
        ]))
    }
}

/// Serves a fixed set of software authenticators as attached HID devices.
final class FakeDeviceSource: FIDODeviceSource, @unchecked Sendable {
    private let lock = NSLock()
    private var attached: [(FIDODeviceDescriptor, SoftwareAuthenticator)]

    init(_ authenticators: [SoftwareAuthenticator]) {
        attached = authenticators.enumerated().map { index, authenticator in
            (FIDODeviceDescriptor(id: UInt64(index + 1), name: "Test key \(index + 1)", vendorID: 0x1050, productID: 0x0407), authenticator)
        }
    }

    func attach(_ authenticator: SoftwareAuthenticator) {
        lock.withLock {
            let id = UInt64(attached.count + 1)
            attached.append((FIDODeviceDescriptor(id: id, name: "Test key \(id)", vendorID: nil, productID: nil), authenticator))
        }
    }

    func devices() -> [FIDODeviceDescriptor] {
        lock.withLock { attached.map(\.0) }
    }

    func open(_ device: FIDODeviceDescriptor) throws -> any FIDOHIDConnection {
        guard let match = lock.withLock({ attached.first(where: { $0.0 == device }) }) else {
            throw FIDOTransportError.deviceRemoved
        }
        return match.1.device
    }
}

/// Records status updates and answers PIN prompts from a script.
@MainActor
final class ScriptedInteraction: SecurityKeyInteraction {
    var pins: [String]
    private(set) var statuses: [SecurityKeyStatus] = []
    private(set) var pinRequests: [SecurityKeyPINRequest] = []

    init(pins: [String] = []) {
        self.pins = pins
    }

    func update(_ status: SecurityKeyStatus) {
        statuses.append(status)
    }

    func requestPIN(_ request: SecurityKeyPINRequest) async throws -> String {
        pinRequests.append(request)
        guard !pins.isEmpty else { throw CancellationError() }
        return pins.removeFirst()
    }
}
