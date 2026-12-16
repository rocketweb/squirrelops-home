import CryptoKit
import Foundation

@testable import SquirrelOpsHome

/// A pairing identity backed by a software P-256 key.
///
/// Holds the key's raw bytes: the macOS 15 SDK does not mark
/// `P256.Signing.PrivateKey` as `Sendable`, and `AppLockIdentity` requires it.
struct SoftwareIdentity: AppLockIdentity {
    private let keyBytes: Data
    let certificateSHA256: Data
    let caCertificateSHA256: Data
    let certificateNotBefore: Date?

    init(
        key: P256.Signing.PrivateKey = P256.Signing.PrivateKey(),
        certificateSHA256: Data = Data(repeating: 0xC1, count: 32),
        caCertificateSHA256: Data = Data(repeating: 0xCA, count: 32),
        certificateNotBefore: Date? = Date(timeIntervalSince1970: 1_800_000_000)
    ) {
        self.keyBytes = key.rawRepresentation
        self.certificateSHA256 = certificateSHA256
        self.caCertificateSHA256 = caCertificateSHA256
        self.certificateNotBefore = certificateNotBefore
    }

    var key: P256.Signing.PrivateKey {
        // The bytes came from a valid key, so this cannot fail.
        try! P256.Signing.PrivateKey(rawRepresentation: keyBytes)
    }

    func sign(_ message: Data) throws -> Data {
        try key.signature(for: message).derRepresentation
    }

    func isValidSignature(_ signature: Data, for message: Data) -> Bool {
        guard let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { return false }
        return key.publicKey.isValidSignature(parsed, for: message)
    }
}

/// An in-memory Keychain with controllable modification dates and failures.
final class InMemoryAppLockKeychain: AppLockKeychain, @unchecked Sendable {
    private let lock = NSLock()
    private var pairing: StoredKeychainRecord?
    private var lockRecords: [String: Data] = [:]
    var now: Date = Date(timeIntervalSince1970: 1_800_000_030)
    var failReads: OSStatus?
    var interruptNextPairingWrite = false
    private(set) var pairingWrites = 0

    var pairingRecord: StoredKeychainRecord? {
        get { lock.withLock { pairing } }
        set { lock.withLock { pairing = newValue } }
    }

    func lockRecord(_ credential: String) -> Data? {
        lock.withLock { lockRecords[credential] }
    }

    func setLockRecord(_ data: Data?, for credential: String) {
        lock.withLock { lockRecords[credential] = data }
    }

    func loadPairingRecord() throws -> StoredKeychainRecord? {
        if let failReads { throw KeychainError.unexpectedStatus(failReads) }
        return pairingRecord
    }

    func savePairingRecord(_ data: Data) throws {
        if interruptNextPairingWrite {
            interruptNextPairingWrite = false
            try deletePairingRecord()
            throw AppLockStoreError.notPaired
        }
        lock.withLock {
            pairing = StoredKeychainRecord(data: data, modificationDate: now)
            pairingWrites += 1
        }
    }

    func deletePairingRecord() throws {
        lock.withLock { pairing = nil }
    }

    func loadLockRecord(credentialIdentifier: String) throws -> Data? {
        if let failReads { throw KeychainError.unexpectedStatus(failReads) }
        return lockRecord(credentialIdentifier)
    }

    func saveLockRecord(_ data: Data, credentialIdentifier: String) throws {
        setLockRecord(data, for: credentialIdentifier)
    }

    func deleteLockRecord(credentialIdentifier: String) throws {
        setLockRecord(nil, for: credentialIdentifier)
    }
}

enum AppLockFixtures {
    static let sensor = PairingManager.PairedSensor(
        id: 7,
        name: "Test sensor",
        baseURL: URL(string: "https://192.0.2.10:8443")!,
        certFingerprint: "sha256:" + String(repeating: "ab", count: 32),
        credentialIdentifier: "0123456789abcdef01234567"
    )

    /// The JSON a 2.2 app wrote: the PairedSensor fields and nothing else.
    static func legacyRecord(_ sensor: PairingManager.PairedSensor = sensor) -> Data {
        try! JSONEncoder().encode(sensor)
    }

    static let pairedAt = Date(timeIntervalSince1970: 1_800_000_000)

    static func securityKey(name: String = "Desk key", counter: UInt32 = 4) -> AppLockConfiguration.SecurityKey {
        let key = P256.Signing.PrivateKey()
        return AppLockConfiguration.SecurityKey(
            id: UUID(),
            name: name,
            credentialId: Data((0..<48).map { _ in UInt8.random(in: 0...255) }),
            publicKey: COSEKey(p256SigningKey: key.publicKey),
            signCount: counter,
            requiresUserVerification: true,
            aaguid: Data(repeating: 0x11, count: 16),
            enrolledAt: Date(timeIntervalSince1970: 1_800_000_100)
        )
    }
}
