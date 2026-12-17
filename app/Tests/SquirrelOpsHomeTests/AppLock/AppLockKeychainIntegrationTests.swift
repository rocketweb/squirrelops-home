import CryptoKit
import Foundation
import Security
import Testing

@testable import SquirrelOpsHome

/// The production Keychain adapters against the real login Keychain, with a
/// real Keychain private key and a certificate issued for it here.
/// Every item uses a unique label and is deleted afterwards.
@Suite("App lock Keychain integration", .serialized)
struct AppLockKeychainIntegrationTests {
    private struct Fixture {
        let sensor: PairingManager.PairedSensor
        let account: String
        let notBefore: Date

        func cleanUp() {
            try? PairingManager.deleteIdentityCredentials(for: sensor)
            try? KeychainAppLockKeychain(pairingAccount: account)
                .deleteLockRecord(credentialIdentifier: sensor.credentialIdentifier)
            try? KeychainStore.deletePassword(account: account)
        }

        /// Never the app's real pairing account: these tests delete items.
        var store: AppLockStore { AppLockStore.production(pairingAccount: account) }

        func storedSensor() throws -> PairingManager.PairedSensor? {
            guard let record = try KeychainStore.loadRecord(account: account) else { return nil }
            return try JSONDecoder().decode(PairingManager.PairedSensor.self, from: record.data)
        }
    }

    private func makeFixture(host: String = "192.0.2.44") throws -> Fixture {
        let credential = "applock-test-\(UUID().uuidString.lowercased())"
        let account = "io.squirrelops.home.paired-sensor.test.\(UUID().uuidString)"
        let keyLabel = "io.squirrelops.home.key.\(credential)"
        let privateKey = try KeychainStore.createClientPrivateKey(privateKeyLabel: keyLabel)
        let notBefore = Date(timeIntervalSince1970: TimeInterval(Int(Date().timeIntervalSince1970) - 30))
        let certificate = try TestCertificate.selfSigned(privateKey: privateKey, notBefore: notBefore)
        try KeychainStore.storeCertificate(certificate, label: "io.squirrelops.home.ca.\(credential)")
        try KeychainStore.storeCertificate(certificate, label: "io.squirrelops.home.client.\(credential)")
        try KeychainStore.storeClientIdentity(
            certificateData: certificate,
            certificateLabel: "io.squirrelops.home.client.\(credential)",
            privateKeyLabel: keyLabel
        )
        let sensor = PairingManager.PairedSensor(
            id: 41,
            name: "Integration sensor",
            baseURL: URL(string: "https://\(host):8443")!,
            certFingerprint: "sha256:" + String(repeating: "0f", count: 32),
            credentialIdentifier: credential
        )
        return Fixture(sensor: sensor, account: account, notBefore: notBefore)
    }

    @Test("Two real Keychain identities keep separate locks and survive switching")
    func switchRealIdentities() throws {
        let local = try makeFixture(host: "localhost")
        defer { local.cleanUp() }
        let remote = try makeFixture()
        defer { remote.cleanUp() }
        let store = local.store
        try store.sealNewPairing(local.sensor)
        var configuration = AppLockConfiguration()
        configuration.securityKeys = [AppLockFixtures.securityKey()]
        configuration.enabled = true
        let saved = try store.save(configuration, for: local.sensor)
        try store.activate(remote.sensor, from: local.sensor, adding: true)
        #expect(try local.storedSensor() == remote.sensor)
        #expect(store.evaluate() == .open(remote.sensor))
        try store.activate(local.sensor, from: remote.sensor, adding: false)
        #expect(store.evaluate() == .locked(local.sensor, saved))
        try store.resetThisMac(sensor: local.sensor)
        #expect(store.evaluate() == .open(remote.sensor))
        #expect(try store.savedSensors() == [remote.sensor])
        #expect(throws: AppLockIdentityError.missing) {
            _ = try KeychainAppLockIdentity(sensor: local.sensor)
        }
    }

    @Test("The Keychain identity signs with the private key and reads notBefore")
    func identity() throws {
        let fixture = try makeFixture()
        defer { fixture.cleanUp() }
        let identity = try KeychainAppLockIdentity(sensor: fixture.sensor)
        #expect(identity.certificateNotBefore == fixture.notBefore)
        let message = Data("seal me".utf8)
        let signature = try identity.sign(message)
        #expect(identity.isValidSignature(signature, for: message))
        #expect(!identity.isValidSignature(signature, for: Data("other".utf8)))
    }

    @Test("A missing identity is reported as missing")
    func missingIdentity() {
        let sensor = PairingManager.PairedSensor(
            id: 1, name: "Gone", baseURL: URL(string: "https://192.0.2.1:8443")!,
            certFingerprint: "sha256:00", credentialIdentifier: "applock-missing-\(UUID().uuidString)"
        )
        #expect(throws: AppLockIdentityError.missing) {
            _ = try KeychainAppLockIdentity(sensor: sensor)
        }
    }

    @Test("Seal, enable, lock, and tamper detection work on real Keychain items")
    func endToEnd() throws {
        let fixture = try makeFixture()
        defer { fixture.cleanUp() }
        let store = fixture.store

        try store.sealNewPairing(fixture.sensor)
        #expect(store.evaluate() == .open(fixture.sensor))
        #expect(try fixture.storedSensor() == fixture.sensor)
        let record = try #require(try KeychainStore.loadRecord(account: fixture.account))
        #expect(abs(record.modificationDate?.timeIntervalSinceNow ?? 999) < 120)

        var configuration = AppLockConfiguration()
        configuration.securityKeys = [AppLockFixtures.securityKey()]
        configuration.enabled = true
        let saved = try store.save(configuration, for: fixture.sensor)
        #expect(store.evaluate() == .locked(fixture.sensor, saved))

        try KeychainAppLockKeychain(pairingAccount: fixture.account).deleteLockRecord(credentialIdentifier: fixture.sensor.credentialIdentifier)
        #expect(store.evaluate() == .tampered(.lockRecordMissing, fixture.sensor))
    }

    @Test("An unsealed record written at pairing time migrates on real Keychain items")
    func legacyMigration() throws {
        let fixture = try makeFixture()
        defer { fixture.cleanUp() }
        try KeychainStore.storeData(try JSONEncoder().encode(fixture.sensor), account: fixture.account)
        let store = fixture.store
        #expect(store.evaluate() == .open(fixture.sensor))
        let sealed = try #require(try KeychainStore.loadRecord(account: fixture.account))
        #expect(String(decoding: sealed.data, as: UTF8.self).contains("appLockSeal"))
    }

    @Test("Deleting stored credentials also deletes the lock record")
    func deleteCredentials() throws {
        let fixture = try makeFixture()
        defer { fixture.cleanUp() }
        let store = fixture.store
        try store.sealNewPairing(fixture.sensor)
        var configuration = AppLockConfiguration()
        configuration.securityKeys = [AppLockFixtures.securityKey()]
        try store.save(configuration, for: fixture.sensor)
        try store.resetThisMac(sensor: fixture.sensor)
        #expect(try KeychainAppLockKeychain(pairingAccount: fixture.account).loadLockRecord(credentialIdentifier: fixture.sensor.credentialIdentifier) == nil)
        #expect(try fixture.storedSensor() == nil)
        #expect(throws: AppLockIdentityError.missing) {
            _ = try KeychainAppLockIdentity(sensor: fixture.sensor)
        }
    }
}

/// A minimal self-signed X.509 v1 certificate for a Keychain P-256 key.
enum TestCertificate {
    static func selfSigned(privateKey: SecKey, notBefore: Date) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(privateKey),
              let point = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            throw KeychainError.invalidData
        }
        let ecdsaWithSHA256 = sequence(oid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]))
        let name = sequence(set(sequence(
            oid([0x55, 0x04, 0x03]) + tlv(0x0C, Array("SquirrelOps test".utf8))
        )))
        let validity = sequence(
            utcTime(notBefore) + utcTime(notBefore.addingTimeInterval(86_400))
        )
        let spki = sequence(
            sequence(oid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]) + oid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]))
                + tlv(0x03, [0x00] + Array(point))
        )
        let tbs = sequence(tlv(0x02, [0x01]) + ecdsaWithSHA256 + name + validity + name + spki)
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            privateKey, .ecdsaSignatureMessageX962SHA256, Data(tbs) as CFData, &error
        ) as Data? else {
            throw KeychainError.invalidData
        }
        return Data(sequence(tbs + ecdsaWithSHA256 + tlv(0x03, [0x00] + Array(signature))))
    }

    private static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        var out = [tag]
        if content.count < 0x80 {
            out.append(UInt8(content.count))
        } else if content.count <= 0xFF {
            out += [0x81, UInt8(content.count)]
        } else {
            out += [0x82, UInt8(content.count >> 8), UInt8(content.count & 0xFF)]
        }
        return out + content
    }

    private static func sequence(_ content: [UInt8]) -> [UInt8] { tlv(0x30, content) }
    private static func set(_ content: [UInt8]) -> [UInt8] { tlv(0x31, content) }
    private static func oid(_ content: [UInt8]) -> [UInt8] { tlv(0x06, content) }

    private static func utcTime(_ date: Date) -> [UInt8] {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyMMddHHmmss'Z'"
        return tlv(0x17, Array(formatter.string(from: date).utf8))
    }
}
