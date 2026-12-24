import CryptoKit
import Foundation
import Security

// App lock storage and its binding to the pairing identity.
//
// WHAT IS STORED
// The lock configuration (enabled flag, Touch ID biometry state, enrolled
// security keys with credential IDs, public keys and sign counters) lives in
// one Keychain item per pairing, never in UserDefaults. It is CBOR, signed
// with the pairing identity's private key: the same P-256 key that
// authenticates this Mac to the sensor over mutual TLS.
//
// WHY A SIGNATURE
// Another process in the same login session can delete or add Keychain items,
// and can read item attributes and certificates, but it cannot use this app's
// private key without the login keychain password (the key's access list
// trusts only this app). So the lock record cannot be forged, edited, or
// copied from another pairing: its signature covers the pairing's credential
// identifier and the client certificate's SHA-256.
//
// WHY A MARKER IN THE PAIRING RECORD
// A signature cannot detect deletion. The pairing record (the Keychain item
// that names the sensor, its URL, and which identity to use) therefore
// carries a seal: a signature by the same identity over the pairing fields,
// the CA certificate's SHA-256, the client certificate's SHA-256, and a
// `lockEverEnabled` flag. The flag is set before the first lock record is
// written and never cleared for that pairing. If the flag is set and the lock
// record is missing or does not verify, the app treats it as tampering and
// requires re-pairing; it never opens unlocked. Deleting the pairing record
// itself unpairs the app, which shows no sensor data and needs pairing again.
//
// RECORDS FROM EARLIER VERSIONS
// Versions before 2.3 wrote the pairing record without a seal. Such a record
// is accepted and sealed (with `lockEverEnabled` false) only if no lock
// record exists for it and its Keychain modification date lies within an
// hour of the client certificate's notBefore: earlier versions write the
// record seconds after the sensor issues the certificate and never rewrite
// it. An unsealed copy written later, for example to strip the marker after
// deleting the lock record, is refused as tampering. The certificate is the
// one presented to the sensor over mutual TLS, so substituting a different
// certificate with a recent notBefore also substitutes an identity the
// sensor will not accept.
//
// REPLAY
// The seal also carries `lockGeneration`, the generation of the newest lock
// record. A lock record older than that is refused, so an earlier copy (for
// example one from before the lock was turned on) cannot be put back. Both
// items are always written by deleting and re-adding them, never by
// updating in place: an item planted in advance by another process, with an
// access list that lets it read what this app writes, is replaced by one
// this app created, so earlier versions of either record are never readable
// outside this app in the first place.
//
// LIMITS (see squirrelops/docs/home-specs/2026-12-05-app-lock.md)
// This rests on the login keychain's access control. Someone with the macOS
// login password or an administrator account is outside what it protects.

struct StoredKeychainRecord: Equatable, Sendable {
    let data: Data
    let modificationDate: Date?
}

protocol AppLockKeychain: Sendable {
    func loadPairingRecord() throws -> StoredKeychainRecord?
    func savePairingRecord(_ data: Data) throws
    func loadLockRecord(credentialIdentifier: String) throws -> Data?
    func saveLockRecord(_ data: Data, credentialIdentifier: String) throws
    func deleteLockRecord(credentialIdentifier: String) throws
}

/// The pairing identity as the app lock sees it.
protocol AppLockIdentity: Sendable {
    /// SHA-256 of the client certificate DER used for mutual TLS.
    var certificateSHA256: Data { get }
    /// SHA-256 of the stored sensor CA certificate bytes.
    var caCertificateSHA256: Data { get }
    var certificateNotBefore: Date? { get }
    func sign(_ message: Data) throws -> Data
    func isValidSignature(_ signature: Data, for message: Data) -> Bool
}

enum AppLockIdentityError: Error, Equatable, Sendable {
    /// The identity's Keychain items are gone.
    case missing
    /// The Keychain refused a read, for example while it is locked.
    case keychain(OSStatus)
    case signingFailed(String)
}

typealias AppLockIdentityProvider = @Sendable (PairingManager.PairedSensor) throws -> any AppLockIdentity

enum AppLockTamperReason: Equatable, Sendable {
    case lockRecordMissing
    case lockRecordInvalid
    case lockRecordWithoutSeal
    case pairingSealInvalid
    case pairingRecordUnverifiable
    case identityUnavailable
}

enum AppLockEvaluation: Equatable, Sendable {
    case unpaired
    case open(PairingManager.PairedSensor)
    case locked(PairingManager.PairedSensor, AppLockConfiguration)
    case tampered(AppLockTamperReason, PairingManager.PairedSensor?)
    case unavailable(String)
}

enum AppLockStoreError: Error, Equatable, Sendable {
    case noEnrolledMethod
    case notPaired
    case lockRecordInvalid
}

// MARK: - Configuration

struct AppLockConfiguration: Equatable, Sendable {
    struct TouchID: Equatable, Sendable {
        /// The LocalAuthentication biometry domain state at enrolment. Any
        /// change to enrolled fingerprints changes it.
        var domainState: Data
        var enrolledAt: Date
    }

    struct SecurityKey: Equatable, Sendable, Identifiable {
        var id: UUID
        var name: String
        var credentialId: Data
        var publicKey: COSEKey
        var signCount: UInt32
        var requiresUserVerification: Bool
        var aaguid: Data
        var enrolledAt: Date

        var enrolledCredential: EnrolledCredential {
            EnrolledCredential(
                credentialId: credentialId,
                publicKey: publicKey,
                signCount: signCount,
                requiresUserVerification: requiresUserVerification
            )
        }
    }

    var enabled = false
    var generation: UInt64 = 0
    var touchID: TouchID?
    var securityKeys: [SecurityKey] = []

    var hasEnrolledMethod: Bool { touchID != nil || !securityKeys.isEmpty }
}

// MARK: - Store

struct AppLockStore: Sendable {
    /// How far an unsealed pre-2.3 pairing record may sit from its client
    /// certificate's notBefore and still be accepted for migration.
    static let legacyPairingWindow: TimeInterval = 3600

    private static let sealDomain = Data("SquirrelOps Home pairing seal v1".utf8) + Data([0])
    private static let recordDomain = Data("SquirrelOps Home app lock record v1".utf8) + Data([0])

    let keychain: any AppLockKeychain
    let identityProvider: AppLockIdentityProvider
    let deletePairingCredentials: @Sendable (PairingManager.PairedSensor?) throws -> Void
    var deleteSingleIdentity: @Sendable (PairingManager.PairedSensor) throws -> Void = { _ in }

    // MARK: Launch

    func evaluate() -> AppLockEvaluation {
        let stored: StoredKeychainRecord?
        do {
            stored = try keychain.loadPairingRecord()
        } catch {
            return .unavailable("The pairing record could not be read (\(error.localizedDescription)).")
        }
        guard let stored, let record = try? JSONDecoder().decode(PairingRecord.self, from: stored.data) else {
            return .unpaired
        }
        return evaluate(record, stored: stored)
    }

    private func evaluate(
        _ record: PairingRecord, stored: StoredKeychainRecord, switching: Bool = false
    ) -> AppLockEvaluation {
        let sensor = record.sensor

        let identity: any AppLockIdentity
        do {
            identity = try identityProvider(sensor)
        } catch AppLockIdentityError.missing {
            // Without the identity nothing can be verified, and nothing can be
            // fetched from the sensor either. If the lock was ever on, say so.
            if switching || record.seal?.lockEverEnabled == true {
                return .tampered(.identityUnavailable, sensor)
            }
            return .open(sensor)
        } catch {
            return .unavailable("The pairing identity could not be read (\(error.localizedDescription)).")
        }

        let lockData: Data?
        do {
            lockData = try keychain.loadLockRecord(credentialIdentifier: sensor.credentialIdentifier)
        } catch {
            return .unavailable("The app lock record could not be read (\(error.localizedDescription)).")
        }

        guard let seal = record.seal else {
            if switching { return .tampered(.pairingSealInvalid, sensor) }
            return evaluateLegacy(stored: stored, sensor: sensor, identity: identity, lockData: lockData)
        }
        guard identity.isValidSignature(
            seal.signature,
            for: Self.sealMessage(
                sensor: sensor, identity: identity,
                lockEverEnabled: seal.lockEverEnabled, lockGeneration: seal.lockGeneration ?? 0
            )
        ) else {
            return .tampered(.pairingSealInvalid, sensor)
        }

        guard let lockData else {
            return seal.lockEverEnabled ? .tampered(.lockRecordMissing, sensor) : .open(sensor)
        }
        guard let configuration = Self.verifyLockRecord(lockData, sensor: sensor, identity: identity) else {
            if switching || seal.lockEverEnabled {
                return .tampered(.lockRecordInvalid, sensor)
            }
            // The seal says the lock was never on for this identity, so an
            // unverifiable record is debris from an earlier pairing that
            // reused the credential identifier.
            try? keychain.deleteLockRecord(credentialIdentifier: sensor.credentialIdentifier)
            return .open(sensor)
        }
        // A lock record older than the one the seal last saw is a replay.
        guard configuration.generation >= (seal.lockGeneration ?? 0) else {
            return .tampered(.lockRecordInvalid, sensor)
        }
        return configuration.enabled ? .locked(sensor, configuration) : .open(sensor)
    }

    private func evaluateLegacy(
        stored: StoredKeychainRecord,
        sensor: PairingManager.PairedSensor,
        identity: any AppLockIdentity,
        lockData: Data?
    ) -> AppLockEvaluation {
        // 2.3 and later always seal the pairing record before writing any
        // lock record, so the two together mean the seal was stripped.
        guard lockData == nil else { return .tampered(.lockRecordWithoutSeal, sensor) }
        guard let modified = stored.modificationDate,
              let notBefore = identity.certificateNotBefore,
              abs(modified.timeIntervalSince(notBefore)) <= Self.legacyPairingWindow else {
            return .tampered(.pairingRecordUnverifiable, sensor)
        }
        // Migrate. If the write fails, the record stays unsealed and the
        // same check runs again next launch.
        try? writePairingRecord(sensor: sensor, identity: identity, lockEverEnabled: false, lockGeneration: 0)
        return .open(sensor)
    }

    // MARK: Writes

    /// Seal the record of a pairing that was just created, and remove any
    /// lock record an earlier pairing left under the same identifier.
    func sealNewPairing(_ sensor: PairingManager.PairedSensor) throws {
        let identity = try identityProvider(sensor)
        try keychain.deleteLockRecord(credentialIdentifier: sensor.credentialIdentifier)
        try writePairingRecord(sensor: sensor, identity: identity, lockEverEnabled: false, lockGeneration: 0)
    }

    /// Persist a configuration.
    ///
    /// Order: the marker first (so a crash can only err towards tampering),
    /// then the lock record with the next generation, then the seal again
    /// with that generation. A crash before the last write leaves a record
    /// newer than the seal, which is accepted; nothing leaves a record older
    /// than the seal except a replay.
    @discardableResult
    func save(_ configuration: AppLockConfiguration, for sensor: PairingManager.PairedSensor) throws -> AppLockConfiguration {
        if configuration.enabled && !configuration.hasEnrolledMethod {
            throw AppLockStoreError.noEnrolledMethod
        }
        let identity = try identityProvider(sensor)
        guard let stored = try keychain.loadPairingRecord(),
              let record = try? JSONDecoder().decode(PairingRecord.self, from: stored.data),
              record.sensor == sensor else {
            throw AppLockStoreError.notPaired
        }
        let sealedGeneration = record.seal?.lockGeneration ?? 0
        if record.seal?.lockEverEnabled != true {
            try writePairingRecord(
                sensor: sensor, identity: identity, lockEverEnabled: true, lockGeneration: sealedGeneration
            )
        }
        var next = configuration
        next.generation = max(configuration.generation, sealedGeneration) &+ 1
        let payload = CBOREncoder.encode(Self.encode(next, sensor: sensor, identity: identity))
        let signature = try identity.sign(Self.recordDomain + payload)
        let envelope = CBOREncoder.encode(.map([
            .text("v"): .unsigned(1),
            .text("payload"): .bytes(payload),
            .text("sig"): .bytes(signature),
        ]))
        try keychain.saveLockRecord(envelope, credentialIdentifier: sensor.credentialIdentifier)
        try writePairingRecord(sensor: sensor, identity: identity, lockEverEnabled: true, lockGeneration: next.generation)
        return next
    }

    /// The current configuration, or nil when none was ever saved.
    func loadConfiguration(for sensor: PairingManager.PairedSensor) throws -> AppLockConfiguration? {
        guard let data = try keychain.loadLockRecord(credentialIdentifier: sensor.credentialIdentifier) else {
            return nil
        }
        let identity = try identityProvider(sensor)
        guard let configuration = Self.verifyLockRecord(data, sensor: sensor, identity: identity) else {
            throw AppLockStoreError.lockRecordInvalid
        }
        return configuration
    }

    /// "Reset this Mac": delete the lock record and the pairing identity.
    func resetThisMac(sensor: PairingManager.PairedSensor?) throws {
        if let stored = try keychain.loadPairingRecord() {
            var directory = try PairingDirectory(stored)
            guard directory.active.sensor == sensor else { throw AppLockStoreError.notPaired }
            if let sensor, !directory.others.isEmpty {
                directory.active = directory.others.removeFirst()
                try persist(directory, replacing: stored)
                try keychain.deleteLockRecord(credentialIdentifier: sensor.credentialIdentifier)
                try deleteSingleIdentity(sensor)
                return
            }
        }
        if let sensor {
            try keychain.deleteLockRecord(credentialIdentifier: sensor.credentialIdentifier)
        }
        try deletePairingCredentials(sensor)
    }

    private func writePairingRecord(
        sensor: PairingManager.PairedSensor,
        identity: any AppLockIdentity,
        lockEverEnabled: Bool,
        lockGeneration: UInt64
    ) throws {
        let record = try signedRecord(
            sensor: sensor, identity: identity, lockEverEnabled: lockEverEnabled, lockGeneration: lockGeneration
        )
        let stored = try keychain.loadPairingRecord()
        var directory = try stored.map(PairingDirectory.init) ?? PairingDirectory(active: record)
        guard directory.others.isEmpty || directory.active.sensor == sensor else {
            throw AppLockStoreError.notPaired
        }
        directory.active = record
        try persist(directory, replacing: stored)
    }

    private func signedRecord(
        sensor: PairingManager.PairedSensor, identity: any AppLockIdentity,
        lockEverEnabled: Bool, lockGeneration: UInt64
    ) throws -> PairingRecord {
        let signature = try identity.sign(
            Self.sealMessage(
                sensor: sensor, identity: identity,
                lockEverEnabled: lockEverEnabled, lockGeneration: lockGeneration
            )
        )
        return PairingRecord(
            sensor: sensor,
            seal: PairingRecord.Seal(
                version: 1, lockEverEnabled: lockEverEnabled,
                lockGeneration: lockGeneration, signature: signature
            )
        )
    }

    func savedSensors() throws -> [PairingManager.PairedSensor] {
        guard let stored = try keychain.loadPairingRecord() else { return [] }
        return try PairingDirectory(stored).sensors
    }

    func moveActiveSensor(_ current: PairingManager.PairedSensor, to host: String) throws {
        guard let stored = try keychain.loadPairingRecord() else { throw AppLockStoreError.notPaired }
        var directory = try PairingDirectory(stored)
        guard directory.active.sensor == current, let seal = directory.active.seal else {
            throw AppLockStoreError.notPaired
        }
        switch evaluate(directory.active, stored: stored, switching: true) {
        case .open, .locked: break
        default: throw AppLockStoreError.lockRecordInvalid
        }
        let moved = try current.movingToLANHost(host)
        try PairingManager.checkNewSensor(moved.baseURL, against: directory.others.map(\.sensor))
        directory.active = try signedRecord(
            sensor: moved, identity: identityProvider(current),
            lockEverEnabled: seal.lockEverEnabled, lockGeneration: seal.lockGeneration ?? 0
        )
        try persist(directory, replacing: stored)
    }

    func activate(
        _ target: PairingManager.PairedSensor, from current: PairingManager.PairedSensor, adding: Bool
    ) throws {
        guard let stored = try keychain.loadPairingRecord() else { throw AppLockStoreError.notPaired }
        var directory = try PairingDirectory(stored)
        guard directory.active.sensor == current, directory.active.seal != nil else {
            throw AppLockStoreError.notPaired
        }
        let next: PairingRecord
        if adding {
            try PairingManager.checkNewSensor(
                target.baseURL, identifier: target.credentialIdentifier, against: directory.sensors
            )
            next = try signedRecord(
                sensor: target, identity: identityProvider(target), lockEverEnabled: false, lockGeneration: 0
            )
            try keychain.deleteLockRecord(credentialIdentifier: target.credentialIdentifier)
        } else {
            guard let index = directory.others.firstIndex(where: { $0.sensor == target }) else {
                throw AppLockStoreError.notPaired
            }
            next = directory.others.remove(at: index)
            switch evaluate(next, stored: stored, switching: true) {
            case .open, .locked: break
            default: throw AppLockStoreError.lockRecordInvalid
            }
        }
        directory.others.insert(directory.active, at: 0)
        directory.active = next
        try persist(directory, replacing: stored)
    }

    private func persist(_ directory: PairingDirectory, replacing original: StoredKeychainRecord?) throws {
        let data = try JSONEncoder().encode(directory)
        do {
            try keychain.savePairingRecord(data)
        } catch {
            // Keychain replacement recreates the ACL. Restore only if the add
            // failed after deletion and no other writer has filled the slot.
            if let original, (try? (keychain.loadPairingRecord() == nil)) == true {
                try? keychain.savePairingRecord(original.data)
            }
            throw error
        }
    }

    // MARK: Signed content

    static func sealMessage(
        sensor: PairingManager.PairedSensor,
        identity: any AppLockIdentity,
        lockEverEnabled: Bool,
        lockGeneration: UInt64
    ) -> Data {
        sealDomain + CBOREncoder.encode(.map([
            .text("id"): .int(sensor.id),
            .text("name"): .text(sensor.name),
            .text("baseURL"): .text(sensor.baseURL.absoluteString),
            .text("certFingerprint"): .text(sensor.certFingerprint),
            .text("credentialIdentifier"): .text(sensor.credentialIdentifier),
            .text("caSHA256"): .bytes(identity.caCertificateSHA256),
            .text("clientCertSHA256"): .bytes(identity.certificateSHA256),
            .text("lockEverEnabled"): .bool(lockEverEnabled),
            .text("lockGeneration"): .unsigned(lockGeneration),
        ]))
    }

    static func verifyLockRecord(
        _ data: Data,
        sensor: PairingManager.PairedSensor,
        identity: any AppLockIdentity
    ) -> AppLockConfiguration? {
        guard let envelope = try? CBORDecoder.decode(data),
              envelope["v"] == .unsigned(1),
              let payload = envelope["payload"]?.bytesValue,
              let signature = envelope["sig"]?.bytesValue,
              identity.isValidSignature(signature, for: recordDomain + payload),
              let body = try? CBORDecoder.decode(payload),
              body["credentialIdentifier"]?.textValue == sensor.credentialIdentifier,
              body["clientCertSHA256"]?.bytesValue == identity.certificateSHA256 else {
            return nil
        }
        return decode(body)
    }

    private static func encode(
        _ configuration: AppLockConfiguration,
        sensor: PairingManager.PairedSensor,
        identity: any AppLockIdentity
    ) -> CBOR {
        var map: [CBOR: CBOR] = [
            .text("v"): .unsigned(1),
            .text("credentialIdentifier"): .text(sensor.credentialIdentifier),
            .text("clientCertSHA256"): .bytes(identity.certificateSHA256),
            .text("enabled"): .bool(configuration.enabled),
            .text("generation"): .unsigned(configuration.generation),
            .text("securityKeys"): .array(configuration.securityKeys.map { key in
                .map([
                    .text("id"): .text(key.id.uuidString),
                    .text("name"): .text(key.name),
                    .text("credentialId"): .bytes(key.credentialId),
                    .text("x"): .bytes(key.publicKey.x),
                    .text("y"): .bytes(key.publicKey.y),
                    .text("signCount"): .unsigned(UInt64(key.signCount)),
                    .text("uv"): .bool(key.requiresUserVerification),
                    .text("aaguid"): .bytes(key.aaguid),
                    .text("enrolledAt"): .int(Int(key.enrolledAt.timeIntervalSince1970)),
                ])
            }),
        ]
        if let touchID = configuration.touchID {
            map[.text("touchID")] = .map([
                .text("domainState"): .bytes(touchID.domainState),
                .text("enrolledAt"): .int(Int(touchID.enrolledAt.timeIntervalSince1970)),
            ])
        }
        return .map(map)
    }

    private static func decode(_ body: CBOR) -> AppLockConfiguration? {
        guard body["v"] == .unsigned(1),
              let enabled = body["enabled"]?.boolValue,
              let generation = body["generation"]?.uint64Value,
              let keys = body["securityKeys"]?.arrayValue else {
            return nil
        }
        var configuration = AppLockConfiguration()
        configuration.enabled = enabled
        configuration.generation = generation
        if let touchID = body["touchID"] {
            guard let state = touchID["domainState"]?.bytesValue,
                  let enrolledAt = touchID["enrolledAt"]?.intValue else { return nil }
            configuration.touchID = .init(domainState: state, enrolledAt: Date(timeIntervalSince1970: TimeInterval(enrolledAt)))
        }
        for key in keys {
            guard let idText = key["id"]?.textValue, let id = UUID(uuidString: idText),
                  let name = key["name"]?.textValue,
                  let credentialId = key["credentialId"]?.bytesValue,
                  let x = key["x"]?.bytesValue, x.count == 32,
                  let y = key["y"]?.bytesValue, y.count == 32,
                  let signCount = key["signCount"]?.uint64Value, signCount <= UInt64(UInt32.max),
                  let uv = key["uv"]?.boolValue,
                  let aaguid = key["aaguid"]?.bytesValue,
                  let enrolledAt = key["enrolledAt"]?.intValue else {
                return nil
            }
            configuration.securityKeys.append(.init(
                id: id,
                name: name,
                credentialId: credentialId,
                publicKey: COSEKey(x: x, y: y, algorithm: COSEKey.es256),
                signCount: UInt32(signCount),
                requiresUserVerification: uv,
                aaguid: aaguid,
                enrolledAt: Date(timeIntervalSince1970: TimeInterval(enrolledAt))
            ))
        }
        return configuration
    }
}

// MARK: - Pairing record format

/// The pairing record JSON: exactly the `PairedSensor` keys, plus an optional
/// `appLockSeal`. Earlier app versions ignore the extra key.
// The active record keeps its existing flat encoding. Each inactive
// record retains the exact seal and generation made with its own identity.
private struct PairingDirectory: Codable {
    var active: PairingRecord
    var others: [PairingRecord] = []
    var sensors: [PairingManager.PairedSensor] { [active.sensor] + others.map(\.sensor) }

    init(active: PairingRecord) { self.active = active }
    private enum CodingKeys: String, CodingKey { case otherSensors }

    init(_ stored: StoredKeychainRecord) throws {
        self = try JSONDecoder().decode(Self.self, from: stored.data)
    }

    init(from decoder: Decoder) throws {
        active = try PairingRecord(from: decoder)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        others = try container.decodeIfPresent([PairingRecord].self, forKey: .otherSensors) ?? []
        guard Set(sensors.map(\.credentialIdentifier)).count == sensors.count,
              others.allSatisfy({ $0.seal != nil }) else {
            throw AppLockStoreError.lockRecordInvalid
        }
    }

    func encode(to encoder: Encoder) throws {
        try active.encode(to: encoder)
        if !others.isEmpty {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(others, forKey: .otherSensors)
        }
    }
}

private struct PairingRecord: Codable {
    struct Seal: Codable {
        let version: Int
        let lockEverEnabled: Bool
        let lockGeneration: UInt64?
        let signature: Data
    }

    let sensor: PairingManager.PairedSensor
    let seal: Seal?

    init(sensor: PairingManager.PairedSensor, seal: Seal?) {
        self.sensor = sensor
        self.seal = seal
    }

    private enum CodingKeys: String, CodingKey {
        case appLockSeal
    }

    init(from decoder: Decoder) throws {
        sensor = try PairingManager.PairedSensor(from: decoder)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        seal = try container.decodeIfPresent(Seal.self, forKey: .appLockSeal)
    }

    func encode(to encoder: Encoder) throws {
        try sensor.encode(to: encoder)
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(seal, forKey: .appLockSeal)
    }
}

extension PairingManager.PairedSensor: Equatable {
    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.id == rhs.id
            && lhs.name == rhs.name
            && lhs.baseURL == rhs.baseURL
            && lhs.certFingerprint == rhs.certFingerprint
            && lhs.credentialIdentifier == rhs.credentialIdentifier
    }
}
