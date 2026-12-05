import CryptoKit
import Foundation
import Testing

@testable import SquirrelOpsHome

/// The Keychain binding between the lock record and the pairing identity,
/// and the launch decision built on it.
@Suite("App lock storage binding")
struct AppLockStoreTests {
    let keychain = InMemoryAppLockKeychain()
    let identity = SoftwareIdentity()
    let sensor = AppLockFixtures.sensor

    private func store(identity: (any AppLockIdentity)? = nil, identityError: (any Error)? = nil) -> AppLockStore {
        let chosen = identity ?? self.identity
        let keychain = self.keychain
        return AppLockStore(
            keychain: keychain,
            identityProvider: { _ in
                if let identityError { throw identityError }
                return chosen
            },
            deletePairingCredentials: { _ in try keychain.deletePairingRecord() }
        )
    }

    private func pairedAndSealed() throws -> AppLockStore {
        let store = store()
        try store.sealNewPairing(sensor)
        return store
    }

    private func enabledConfiguration() -> AppLockConfiguration {
        var configuration = AppLockConfiguration()
        configuration.touchID = .init(domainState: Data([1, 2, 3]), enrolledAt: Date(timeIntervalSince1970: 1_800_000_050))
        configuration.securityKeys = [AppLockFixtures.securityKey()]
        configuration.enabled = true
        return configuration
    }

    // MARK: Launch decisions

    @Test("No pairing record means unpaired")
    func unpaired() {
        #expect(store().evaluate() == .unpaired)
    }

    @Test("A new pairing is sealed and opens without a lock")
    func newPairingOpens() throws {
        let store = try pairedAndSealed()
        #expect(store.evaluate() == .open(sensor))
        let record = try #require(keychain.pairingRecord)
        // The sealed record is still readable by the pairing code unchanged.
        let decoded = try JSONDecoder().decode(PairingManager.PairedSensor.self, from: record.data)
        #expect(decoded == sensor)
    }

    @Test("Sealing a new pairing removes a lock record left by an earlier pairing")
    func sealingClearsStaleLockRecord() throws {
        keychain.setLockRecord(Data([1, 2, 3]), for: sensor.credentialIdentifier)
        _ = try pairedAndSealed()
        #expect(keychain.lockRecord(sensor.credentialIdentifier) == nil)
    }

    @Test("A pre-2.3 record written at pairing time is migrated to a sealed record")
    func legacyMigration() throws {
        keychain.pairingRecord = StoredKeychainRecord(
            data: AppLockFixtures.legacyRecord(),
            modificationDate: AppLockFixtures.pairedAt.addingTimeInterval(4)
        )
        #expect(store().evaluate() == .open(sensor))
        #expect(keychain.pairingWrites == 1)
        // Once sealed, the next launch accepts it on the seal alone.
        keychain.now = AppLockFixtures.pairedAt.addingTimeInterval(86_400 * 90)
        #expect(store().evaluate() == .open(sensor))
        #expect(keychain.pairingWrites == 1)
    }

    @Test("An unsealed record written long after pairing is not trusted")
    func legacyOutsideWindow() {
        keychain.pairingRecord = StoredKeychainRecord(
            data: AppLockFixtures.legacyRecord(),
            modificationDate: AppLockFixtures.pairedAt.addingTimeInterval(86_400)
        )
        #expect(store().evaluate() == .tampered(.pairingRecordUnverifiable, sensor))
    }

    @Test("An unsealed record without a modification date is not trusted")
    func legacyWithoutDate() {
        keychain.pairingRecord = StoredKeychainRecord(data: AppLockFixtures.legacyRecord(), modificationDate: nil)
        #expect(store().evaluate() == .tampered(.pairingRecordUnverifiable, sensor))
    }

    @Test("An unsealed record next to any lock record is tampering")
    func legacyWithLockRecord() {
        keychain.pairingRecord = StoredKeychainRecord(
            data: AppLockFixtures.legacyRecord(),
            modificationDate: AppLockFixtures.pairedAt
        )
        keychain.setLockRecord(Data([0xA0]), for: sensor.credentialIdentifier)
        #expect(store().evaluate() == .tampered(.lockRecordWithoutSeal, sensor))
    }

    @Test("Enabling the lock marks the pairing and locks the next launch")
    func enableThenLaunch() throws {
        let store = try pairedAndSealed()
        let saved = try store.save(enabledConfiguration(), for: sensor)
        #expect(saved.generation == 1)
        guard case .locked(let lockedSensor, let configuration) = store.evaluate() else {
            Issue.record("expected locked")
            return
        }
        #expect(lockedSensor == sensor)
        #expect(configuration == saved)
        #expect(configuration.securityKeys.first?.signCount == 4)
    }

    @Test("Deleting the lock record after the lock was enabled is tampering")
    func deletedLockRecord() throws {
        let store = try pairedAndSealed()
        _ = try store.save(enabledConfiguration(), for: sensor)
        keychain.setLockRecord(nil, for: sensor.credentialIdentifier)
        #expect(store.evaluate() == .tampered(.lockRecordMissing, sensor))
    }

    @Test("Turning the lock off still leaves the marker, so deletion stays detectable")
    func disabledThenDeleted() throws {
        let store = try pairedAndSealed()
        var configuration = try store.save(enabledConfiguration(), for: sensor)
        configuration.enabled = false
        configuration.touchID = nil
        configuration.securityKeys = []
        _ = try store.save(configuration, for: sensor)
        #expect(store.evaluate() == .open(sensor))
        keychain.setLockRecord(nil, for: sensor.credentialIdentifier)
        #expect(store.evaluate() == .tampered(.lockRecordMissing, sensor))
    }

    @Test("A lock record with a flipped byte is tampering")
    func corruptedLockRecord() throws {
        let store = try pairedAndSealed()
        _ = try store.save(enabledConfiguration(), for: sensor)
        var record = try #require(keychain.lockRecord(sensor.credentialIdentifier))
        record[record.count / 2] ^= 0x01
        keychain.setLockRecord(record, for: sensor.credentialIdentifier)
        #expect(store.evaluate() == .tampered(.lockRecordInvalid, sensor))
    }

    @Test("A lock record signed by another identity is tampering")
    func lockRecordFromAnotherIdentity() throws {
        let store = try pairedAndSealed()
        _ = try store.save(enabledConfiguration(), for: sensor)
        let otherKeychain = InMemoryAppLockKeychain()
        let other = AppLockStore(
            keychain: otherKeychain,
            identityProvider: { _ in SoftwareIdentity() },
            deletePairingCredentials: { _ in }
        )
        try other.sealNewPairing(sensor)
        var disabled = AppLockConfiguration()
        disabled.securityKeys = [AppLockFixtures.securityKey()]
        _ = try other.save(disabled, for: sensor)
        keychain.setLockRecord(otherKeychain.lockRecord(sensor.credentialIdentifier), for: sensor.credentialIdentifier)
        #expect(store.evaluate() == .tampered(.lockRecordInvalid, sensor))
    }

    @Test("Editing a sealed pairing record breaks the seal")
    func editedPairingRecord() throws {
        let store = try pairedAndSealed()
        let record = try #require(keychain.pairingRecord)
        var json = try #require(JSONSerialization.jsonObject(with: record.data) as? [String: Any])
        json["baseURL"] = "https://198.51.100.20:8443"
        keychain.pairingRecord = StoredKeychainRecord(
            data: try JSONSerialization.data(withJSONObject: json),
            modificationDate: record.modificationDate
        )
        guard case .tampered(.pairingSealInvalid, _) = store.evaluate() else {
            Issue.record("expected a broken seal")
            return
        }
    }

    @Test("Replacing a locked pairing with an unsealed copy is tampering")
    func strippedSeal() throws {
        let store = try pairedAndSealed()
        _ = try store.save(enabledConfiguration(), for: sensor)
        keychain.setLockRecord(nil, for: sensor.credentialIdentifier)
        // The attack: delete both items and write back a pre-2.3 style copy.
        keychain.now = AppLockFixtures.pairedAt.addingTimeInterval(86_400 * 30)
        try keychain.savePairingRecord(AppLockFixtures.legacyRecord())
        #expect(store.evaluate() == .tampered(.pairingRecordUnverifiable, sensor))
    }

    @Test("The seal covers the CA certificate as well")
    func substitutedCA() throws {
        let store = try pairedAndSealed()
        let substituted = SoftwareIdentity(key: identity.key, caCertificateSHA256: Data(repeating: 0xEE, count: 32))
        guard case .tampered(.pairingSealInvalid, _) = self.store(identity: substituted).evaluate() else {
            Issue.record("expected a broken seal")
            return
        }
        _ = store
    }

    @Test("A Keychain read failure is reported as unavailable, never as open")
    func keychainFailure() throws {
        _ = try pairedAndSealed()
        keychain.failReads = errSecInteractionNotAllowed
        guard case .unavailable = store().evaluate() else {
            Issue.record("expected unavailable")
            return
        }
    }

    @Test("A missing identity is tampering only when the lock was ever enabled")
    func missingIdentity() throws {
        let store = try pairedAndSealed()
        #expect(self.store(identityError: AppLockIdentityError.missing).evaluate() == .open(sensor))
        _ = try store.save(enabledConfiguration(), for: sensor)
        #expect(self.store(identityError: AppLockIdentityError.missing).evaluate() == .tampered(.identityUnavailable, sensor))
        guard case .unavailable = self.store(identityError: AppLockIdentityError.keychain(errSecInteractionNotAllowed)).evaluate() else {
            Issue.record("expected unavailable")
            return
        }
    }

    @Test("Every save bumps the generation and round-trips the configuration")
    func roundTrip() throws {
        let store = try pairedAndSealed()
        let first = try store.save(enabledConfiguration(), for: sensor)
        #expect(first.generation == 1)
        var updated = first
        updated.securityKeys[0].signCount = 99
        let second = try store.save(updated, for: sensor)
        #expect(second.generation == 2)
        #expect(try store.loadConfiguration(for: sensor) == second)
    }

    @Test("Putting back an earlier lock record is a replay")
    func replayedLockRecord() throws {
        let store = try pairedAndSealed()
        var configuration = enabledConfiguration()
        configuration.enabled = false
        let off = try store.save(configuration, for: sensor)
        let earlier = try #require(keychain.lockRecord(sensor.credentialIdentifier))
        var on = off
        on.enabled = true
        _ = try store.save(on, for: sensor)
        keychain.setLockRecord(earlier, for: sensor.credentialIdentifier)
        #expect(store.evaluate() == .tampered(.lockRecordInvalid, sensor))
    }

    @Test("A crash between the lock record and the seal still opens locked")
    func crashAfterRecord() throws {
        let store = try pairedAndSealed()
        let first = try store.save(enabledConfiguration(), for: sensor)
        let sealAfterFirst = try #require(keychain.pairingRecord)
        var next = first
        next.securityKeys[0].signCount = 50
        _ = try store.save(next, for: sensor)
        // Simulate the seal rewrite never happening.
        keychain.pairingRecord = sealAfterFirst
        guard case .locked(_, let loaded) = store.evaluate() else {
            Issue.record("expected locked")
            return
        }
        #expect(loaded.securityKeys[0].signCount == 50)
    }

    @Test("An enabled configuration without a method is refused")
    func refusesEmptyEnabled() throws {
        let store = try pairedAndSealed()
        var configuration = AppLockConfiguration()
        configuration.enabled = true
        #expect(throws: AppLockStoreError.noEnrolledMethod) {
            _ = try store.save(configuration, for: sensor)
        }
    }

    @Test("Reset deletes the lock record and the pairing")
    func reset() throws {
        let store = try pairedAndSealed()
        _ = try store.save(enabledConfiguration(), for: sensor)
        try store.resetThisMac(sensor: sensor)
        #expect(keychain.pairingRecord == nil)
        #expect(keychain.lockRecord(sensor.credentialIdentifier) == nil)
        #expect(store.evaluate() == .unpaired)
    }
}
