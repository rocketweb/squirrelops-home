import Foundation
import Security

// MARK: - KeychainError

public enum KeychainError: Error, LocalizedError {
    case duplicateItem
    case itemNotFound
    case unexpectedStatus(OSStatus)
    case invalidData
    case certificateCreationFailed
    case identityCreationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .duplicateItem:
            return "Keychain item already exists"
        case .itemNotFound:
            return "Keychain item not found"
        case .unexpectedStatus(let status):
            return "Unexpected Keychain status: \(status)"
        case .invalidData:
            return "Invalid data retrieved from Keychain"
        case .certificateCreationFailed:
            return "Failed to create certificate from stored data"
        case .identityCreationFailed(let reason):
            return "Failed to create client certificate identity: \(reason)"
        }
    }
}

/// Report the operation without disclosing a label, account or sensor ID.
struct KeychainRemovalError: LocalizedError {
    let item: String
    let status: OSStatus
    var errorDescription: String? {
        if status == errSecInvalidOwnerEdit {
            return "Keychain refused to remove the \(item). If you moved SquirrelOps or opened another copy, quit and reopen it from the original location, then try again. (\(status))"
        }
        let reason = SecCopyErrorMessageString(status, nil) as String? ?? "Keychain error"
        return "Couldn’t remove the \(item) from the login keychain. \(reason) (\(status))"
    }
}

// MARK: - KeychainStore

public struct KeychainStore {
    private static let productionService = "io.squirrelops.home"
    private static let localTestMarkerName = "com.squirrelops.local-test-build"
    private static let service = serviceName(
        localTestMarker: localTestMarkerContents()
    )
    private static let operationLock = NSRecursiveLock()

    static func serviceName(localTestMarker: String?) -> String {
        guard let marker = localTestMarker?.trimmingCharacters(
            in: .whitespacesAndNewlines
        ),
        let buildID = UUID(uuidString: marker) else {
            return productionService
        }
        let compactBuildID = buildID.uuidString
            .replacingOccurrences(of: "-", with: "")
            .lowercased()
        return "\(productionService).local-test.\(compactBuildID)"
    }

    private static func localTestMarkerContents() -> String? {
        guard let resourceURL = Bundle.main.resourceURL else {
            return nil
        }
        return try? String(
            contentsOf: resourceURL.appendingPathComponent(localTestMarkerName),
            encoding: .utf8
        )
    }

    private static func certificateDERData(from data: Data) -> Data? {
        guard let pem = String(data: data, encoding: .utf8),
              pem.contains("-----BEGIN CERTIFICATE-----") else {
            return data
        }
        let base64 = pem
            .replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "-----END CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: " ", with: "")
        return Data(base64Encoded: base64)
    }

    private static func keyApplicationTag(_ label: String) -> Data {
        Data("\(service).identity.\(label)".utf8)
    }

    // Unlike generic passwords, certificates have no Keychain service field.
    // Preserve the installed app's labels and isolate local test identities.
    static func identityLabel(_ label: String, serviceName: String) -> String {
        serviceName == productionService ? label : "\(serviceName).\(label)"
    }

    // MARK: - Certificate Data Operations (stored as generic password for reliability)

    /// Store DER-encoded certificate data in the Keychain as a generic password item.
    /// On duplicate, updates the existing item.
    public static func storeCertificate(_ derData: Data, label: String) throws {
        operationLock.lock()
        defer { operationLock.unlock() }

        // Store as generic password for reliability in testing/CI
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service + ".cert",
            kSecAttrAccount as String: label,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: derData,
        ]

        var status = SecItemAdd(query as CFDictionary, nil)

        if status == errSecDuplicateItem {
            let searchQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service + ".cert",
                kSecAttrAccount as String: label,
            ]
            let updateAttrs: [String: Any] = [
                kSecValueData as String: derData,
            ]
            status = SecItemUpdate(searchQuery as CFDictionary, updateAttrs as CFDictionary)
        }

        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    /// Load certificate DER data from the Keychain by label.
    public static func loadCertificateData(label: String) throws -> Data {
        operationLock.lock()
        defer { operationLock.unlock() }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service + ".cert",
            kSecAttrAccount as String: label,
            kSecReturnData as String: true,
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess else {
            if status == errSecItemNotFound {
                throw KeychainError.itemNotFound
            }
            throw KeychainError.unexpectedStatus(status)
        }

        guard let data = result as? Data else {
            throw KeychainError.invalidData
        }

        return data
    }

    private static func removeItems(_ query: [String: Any], item: String) throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainRemovalError(item: item, status: status)
        }
    }

    /// Delete a certificate from the Keychain by label.
    /// Silently ignores itemNotFound errors.
    public static func deleteCertificate(label: String) throws {
        operationLock.lock()
        defer { operationLock.unlock() }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service + ".cert",
            kSecAttrAccount as String: label,
        ]

        try removeItems(query, item: label.contains(".ca.") ? "sensor CA" : "client certificate data")
    }

    // MARK: - Client Certificate Identity Operations

    /// Generate and store a P-256 client private key that can later be paired
    /// with the signed client certificate as a SecIdentity.
    public static func createClientPrivateKey(privateKeyLabel: String) throws -> SecKey {
        operationLock.lock()
        defer { operationLock.unlock() }

        let keyTag = keyApplicationTag(privateKeyLabel)
        let deleteStatus = SecItemDelete(keyDeletionQuery(tag: keyTag) as CFDictionary)
        guard deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(deleteStatus)
        }

        let keyAttributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrLabel as String: identityLabel(privateKeyLabel, serviceName: service),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]

        var keyError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(keyAttributes as CFDictionary, &keyError) else {
            let reason = keyError?.takeRetainedValue().localizedDescription ?? "unknown key generation error"
            throw KeychainError.identityCreationFailed(reason)
        }
        return privateKey
    }

    /// Store a paired client certificate and return the Keychain identity that
    /// combines it with an existing permanent private key.
    @discardableResult
    public static func storeClientIdentity(
        certificateData: Data,
        certificateLabel: String,
        privateKeyLabel: String
    ) throws -> SecIdentity {
        operationLock.lock()
        defer { operationLock.unlock() }

        let keyLookupQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyApplicationTag(privateKeyLabel),
            kSecReturnRef as String: true,
        ]
        var keyResult: AnyObject?
        let keyLookupStatus = SecItemCopyMatching(keyLookupQuery as CFDictionary, &keyResult)
        guard keyLookupStatus == errSecSuccess else {
            throw KeychainError.unexpectedStatus(keyLookupStatus)
        }

        guard let derData = certificateDERData(from: certificateData),
              let certificate = SecCertificateCreateWithData(nil, derData as CFData) else {
            throw KeychainError.certificateCreationFailed
        }

        let certificateQuery: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecAttrLabel as String: identityLabel(certificateLabel, serviceName: service),
        ]
        let certificateDeleteStatus = SecItemDelete(certificateQuery as CFDictionary)
        guard certificateDeleteStatus == errSecSuccess || certificateDeleteStatus == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(certificateDeleteStatus)
        }

        let certificateAddQuery: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecAttrLabel as String: identityLabel(certificateLabel, serviceName: service),
            kSecValueRef as String: certificate,
        ]
        let certificateAddStatus = SecItemAdd(certificateAddQuery as CFDictionary, nil)
        guard certificateAddStatus == errSecSuccess || certificateAddStatus == errSecDuplicateItem else {
            throw KeychainError.unexpectedStatus(certificateAddStatus)
        }

        var identity: SecIdentity?
        let identityStatus = SecIdentityCreateWithCertificate(nil, certificate, &identity)
        guard identityStatus == errSecSuccess, let identity else {
            throw KeychainError.unexpectedStatus(identityStatus)
        }
        return identity
    }

    /// Load a paired client certificate identity for URLSession mTLS.
    public static func loadClientIdentity(
        certificateLabel: String,
        privateKeyLabel: String
    ) throws -> SecIdentity {
        operationLock.lock()
        defer { operationLock.unlock() }

        let certificateData = try loadCertificateData(label: certificateLabel)
        return try storeClientIdentity(
            certificateData: certificateData,
            certificateLabel: certificateLabel,
            privateKeyLabel: privateKeyLabel
        )
    }

    /// Delete Keychain certificate/key material used for a client identity.
    public static func deleteClientIdentity(
        certificateLabel: String,
        privateKeyLabel: String
    ) throws {
        operationLock.lock()
        defer { operationLock.unlock() }

        let certificateQuery: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecAttrLabel as String: identityLabel(certificateLabel, serviceName: service),
        ]
        try attemptAll([
            { try removeItems(certificateQuery, item: "client certificate") },
            { try removeItems(keyDeletionQuery(tag: keyApplicationTag(privateKeyLabel)), item: "client key pair") },
        ])
    }

    static func attemptAll(_ removals: [() throws -> Void]) throws {
        var firstError: Error?
        for remove in removals {
            do { try remove() } catch { firstError = firstError ?? error }
        }
        if let firstError { throw firstError }
    }

    // The login keychain can store both halves with the same pairing-specific
    // tag. Its default delete limit removes just one of them.
    private static func keyDeletionQuery(tag: Data) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
    }

    // MARK: - Password Operations

    /// Store a generic password in the Keychain.
    /// On duplicate, updates the existing item.
    public static func storePassword(_ password: String, account: String) throws {
        guard let passwordData = password.data(using: .utf8) else {
            throw KeychainError.invalidData
        }
        try storeData(passwordData, account: account)
    }

    /// Store arbitrary bytes as a generic password item under the app's
    /// service. On duplicate, updates the existing item in place, which keeps
    /// its access control list and creation date.
    public static func storeData(_ data: Data, account: String) throws {
        operationLock.lock()
        defer { operationLock.unlock() }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data,
        ]

        var status = SecItemAdd(query as CFDictionary, nil)

        if status == errSecDuplicateItem {
            let searchQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
            ]
            let updateAttrs: [String: Any] = [
                kSecValueData as String: data,
            ]
            status = SecItemUpdate(searchQuery as CFDictionary, updateAttrs as CFDictionary)
        }

        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    /// Store bytes in an item this app creates now: any existing item under
    /// the account is deleted first and the add must not collide.
    ///
    /// Updating in place would keep the existing item's access control list.
    /// In the login keychain any process in the session can create an item
    /// in advance with a list that lets it read what is written later, so
    /// security records are always re-created instead.
    static func replaceData(_ data: Data, account: String) throws {
        operationLock.lock()
        defer { operationLock.unlock() }

        let searchQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let deleteStatus = SecItemDelete(searchQuery as CFDictionary)
        guard deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(deleteStatus)
        }

        var addQuery = searchQuery
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        addQuery[kSecValueData as String] = data
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            // errSecDuplicateItem here means something re-created the item
            // between the delete and the add. Fail closed.
            throw KeychainError.unexpectedStatus(addStatus)
        }
    }

    /// Load a generic password item's bytes and its Keychain modification
    /// date. Returns nil when the item does not exist.
    static func loadRecord(account: String) throws -> StoredKeychainRecord? {
        operationLock.lock()
        defer { operationLock.unlock() }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
        guard let attributes = result as? [String: Any],
              let data = attributes[kSecValueData as String] as? Data else {
            throw KeychainError.invalidData
        }
        return StoredKeychainRecord(
            data: data,
            modificationDate: attributes[kSecAttrModificationDate as String] as? Date
        )
    }

    /// Load a generic password from the Keychain.
    public static func loadPassword(account: String) throws -> String {
        operationLock.lock()
        defer { operationLock.unlock() }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess else {
            if status == errSecItemNotFound {
                throw KeychainError.itemNotFound
            }
            throw KeychainError.unexpectedStatus(status)
        }

        guard let data = result as? Data,
              let password = String(data: data, encoding: .utf8) else {
            throw KeychainError.invalidData
        }

        return password
    }

    /// Delete a generic password from the Keychain.
    /// Silently ignores itemNotFound errors.
    public static func deletePassword(account: String) throws {
        operationLock.lock()
        defer { operationLock.unlock() }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]

        try removeItems(query, item: account.hasPrefix("remote.tailscale.") ? "remote address" : "saved credential")
    }
}
