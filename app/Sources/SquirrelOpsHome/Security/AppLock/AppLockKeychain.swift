import CryptoKit
import Foundation
import Security

/// The app lock's Keychain items, under the app's existing service name
/// (which local-test builds already isolate per build).
struct KeychainAppLockKeychain: AppLockKeychain {
    let pairingAccount: String

    init(pairingAccount: String = PairingManager.pairedSensorAccount) {
        self.pairingAccount = pairingAccount
    }

    static func lockRecordAccount(_ credentialIdentifier: String) -> String {
        "io.squirrelops.home.app-lock.\(credentialIdentifier)"
    }

    func loadPairingRecord() throws -> StoredKeychainRecord? {
        try KeychainStore.loadRecord(account: pairingAccount)
    }

    func savePairingRecord(_ data: Data) throws {
        try KeychainStore.replaceData(data, account: pairingAccount)
    }

    func loadLockRecord(credentialIdentifier: String) throws -> Data? {
        try KeychainStore.loadRecord(account: Self.lockRecordAccount(credentialIdentifier))?.data
    }

    func saveLockRecord(_ data: Data, credentialIdentifier: String) throws {
        try KeychainStore.replaceData(data, account: Self.lockRecordAccount(credentialIdentifier))
    }

    func deleteLockRecord(credentialIdentifier: String) throws {
        try KeychainStore.deletePassword(account: Self.lockRecordAccount(credentialIdentifier))
    }
}

/// The pairing's mutual-TLS identity from the Keychain.
///
/// Signatures use the identity's private key; verification uses the public
/// key of the certificate inside the same SecIdentity that is presented to
/// the sensor. A substituted certificate therefore either fails to verify
/// the seal or is one the sensor rejects.
struct KeychainAppLockIdentity: AppLockIdentity, @unchecked Sendable {
    let certificateSHA256: Data
    let caCertificateSHA256: Data
    let certificateNotBefore: Date?
    private let privateKey: SecKey
    private let publicKey: SecKey

    init(sensor: PairingManager.PairedSensor) throws {
        let identity: SecIdentity
        let caData: Data
        do {
            identity = try PairingManager.loadClientIdentity(for: sensor)
            caData = try PairingManager.loadCACertificateData(for: sensor)
        } catch let error as KeychainError {
            throw Self.map(error)
        }

        var certificate: SecCertificate?
        var key: SecKey?
        guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess, let certificate,
              SecIdentityCopyPrivateKey(identity, &key) == errSecSuccess, let key,
              let publicKey = SecCertificateCopyKey(certificate) else {
            throw AppLockIdentityError.missing
        }
        let der = SecCertificateCopyData(certificate) as Data
        certificateSHA256 = Data(SHA256.hash(data: der))
        caCertificateSHA256 = Data(SHA256.hash(data: caData))
        certificateNotBefore = Self.notBefore(of: certificate)
        privateKey = key
        self.publicKey = publicKey
    }

    func sign(_ message: Data) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            privateKey, .ecdsaSignatureMessageX962SHA256, message as CFData, &error
        ) else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "unknown"
            throw AppLockIdentityError.signingFailed(reason)
        }
        return signature as Data
    }

    func isValidSignature(_ signature: Data, for message: Data) -> Bool {
        SecKeyVerifySignature(
            publicKey, .ecdsaSignatureMessageX962SHA256, message as CFData, signature as CFData, nil
        )
    }

    private static func notBefore(of certificate: SecCertificate) -> Date? {
        let keys = [kSecOIDX509V1ValidityNotBefore] as CFArray
        guard let values = SecCertificateCopyValues(certificate, keys, nil) as? [String: Any],
              let entry = values[kSecOIDX509V1ValidityNotBefore as String] as? [String: Any],
              let seconds = entry[kSecPropertyKeyValue as String] as? NSNumber else {
            return nil
        }
        return Date(timeIntervalSinceReferenceDate: seconds.doubleValue)
    }

    private static func map(_ error: KeychainError) -> AppLockIdentityError {
        switch error {
        case .itemNotFound, .certificateCreationFailed, .invalidData:
            return .missing
        case .unexpectedStatus(let status) where status == errSecItemNotFound:
            return .missing
        case .unexpectedStatus(let status):
            return .keychain(status)
        case .duplicateItem, .identityCreationFailed:
            return .missing
        }
    }
}

extension AppLockStore {
    static func production(pairingAccount: String = PairingManager.pairedSensorAccount) -> AppLockStore {
        AppLockStore(
            keychain: KeychainAppLockKeychain(pairingAccount: pairingAccount),
            identityProvider: { sensor in try KeychainAppLockIdentity(sensor: sensor) },
            deletePairingCredentials: { sensor in
                if let sensor {
                    try PairingManager.deleteIdentityCredentials(for: sensor)
                }
                try KeychainStore.deletePassword(account: pairingAccount)
            },
            deleteSingleIdentity: { try PairingManager.deleteIdentityCredentials(for: $0) }
        )
    }
}

extension AppLockController {
    /// The controller the app runs with, already evaluated so the first
    /// frame of any window or menu knows whether to show the lock screen.
    static func launch() -> AppLockController {
        let controller = AppLockController(
            store: .production(),
            biometrics: TouchIDAuthenticator(),
            securityKeys: SecurityKeyAuthenticator(source: IOKitFIDODeviceSource.shared)
        )
        controller.evaluate()
        return controller
    }
}
