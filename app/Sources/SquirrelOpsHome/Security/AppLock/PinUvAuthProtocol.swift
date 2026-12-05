import CommonCrypto
import CryptoKit
import Foundation
import Security

// PIN/UV auth protocols, CTAP 2.1 sections 6.5.6 (one) and 6.5.7 (two).
//
// Both start with ECDH on P-256 between a fresh platform key and the
// authenticator's key agreement key; Z is the 32-byte x-coordinate of the
// shared point. Protocol two derives a 32-byte HMAC key and a 32-byte AES key
// with two separate HKDF-SHA-256 calls (salt of 32 zero bytes, info "CTAP2
// HMAC key" and "CTAP2 AES key"), encrypts with AES-256-CBC under a random
// IV sent as a prefix, and authenticates with the full HMAC-SHA-256.
// Protocol one uses SHA-256(Z) as both keys, a zero IV, and the first 16
// bytes of HMAC-SHA-256. Neither pads: every plaintext CTAP encrypts is a
// multiple of the AES block size.

enum PinUvAuthError: Error, Equatable, Sendable {
    case invalidPeerKey
    case invalidCiphertext
    case cryptoFailure(Int32)
    case randomFailure
}

protocol PinUvAuthProtocol: Sendable {
    var version: Int { get }

    /// Generate a platform key, agree with the peer, and derive the shared
    /// secret. Returns the platform's COSE_Key for the request.
    func encapsulate(peer: COSEKey) throws -> (platformKey: COSEKey, sharedSecret: Data)
    func encrypt(key: Data, plaintext: Data) throws -> Data
    func decrypt(key: Data, ciphertext: Data) throws -> Data
    func authenticate(key: Data, message: Data) -> Data
}

extension PinUvAuthProtocol {
    fileprivate static func agree(
        peer: COSEKey,
        platformKey: P256.KeyAgreement.PrivateKey
    ) throws -> (COSEKey, Data) {
        let peerKey: P256.KeyAgreement.PublicKey
        do {
            // CryptoKit rejects points that are not on the curve.
            peerKey = try P256.KeyAgreement.PublicKey(x963Representation: peer.x963Representation)
        } catch {
            throw PinUvAuthError.invalidPeerKey
        }
        let secret = try platformKey.sharedSecretFromKeyAgreement(with: peerKey)
        let z = secret.withUnsafeBytes { Data($0) }
        let raw = platformKey.publicKey.rawRepresentation
        let cose = COSEKey(x: raw.prefix(32), y: raw.suffix(32), algorithm: COSEKey.ecdhEsHkdf256)
        return (cose, z)
    }

    fileprivate static func hmacSHA256(key: Data, message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }
}

struct PinUvAuthProtocolTwo: PinUvAuthProtocol {
    let version = 2
    private let makePlatformKey: @Sendable () -> P256.KeyAgreement.PrivateKey
    private let makeIV: @Sendable () throws -> Data

    init(
        makePlatformKey: @escaping @Sendable () -> P256.KeyAgreement.PrivateKey = { P256.KeyAgreement.PrivateKey() },
        makeIV: @escaping @Sendable () throws -> Data = { try AESCBC.randomIV() }
    ) {
        self.makePlatformKey = makePlatformKey
        self.makeIV = makeIV
    }

    func encapsulate(peer: COSEKey) throws -> (platformKey: COSEKey, sharedSecret: Data) {
        let (cose, z) = try Self.agree(peer: peer, platformKey: makePlatformKey())
        return (cose, Self.kdf(z))
    }

    /// Section 6.5.7 kdf: HKDF-SHA-256(salt = 32 zero bytes, IKM = Z, L = 32,
    /// info = "CTAP2 HMAC key") || HKDF-SHA-256(..., info = "CTAP2 AES key").
    /// The spec notes this cannot be done as one HKDF call with L = 64.
    static func kdf(_ z: Data) -> Data {
        let ikm = SymmetricKey(data: z)
        let salt = Data(count: 32)
        let hmacKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm, salt: salt, info: Data("CTAP2 HMAC key".utf8), outputByteCount: 32
        )
        let aesKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm, salt: salt, info: Data("CTAP2 AES key".utf8), outputByteCount: 32
        )
        return hmacKey.withUnsafeBytes { Data($0) } + aesKey.withUnsafeBytes { Data($0) }
    }

    /// Discard the HMAC half of the key, pick a random IV, return iv || ct.
    func encrypt(key: Data, plaintext: Data) throws -> Data {
        let aesKey = Self.aesKey(from: key)
        let iv = try makeIV()
        return iv + (try AESCBC.crypt(.encrypt, key: aesKey, iv: iv, data: plaintext))
    }

    func decrypt(key: Data, ciphertext: Data) throws -> Data {
        guard ciphertext.count >= 16 else { throw PinUvAuthError.invalidCiphertext }
        let iv = ciphertext.prefix(16)
        let body = ciphertext.dropFirst(16)
        return try AESCBC.crypt(.decrypt, key: Self.aesKey(from: key), iv: Data(iv), data: Data(body))
    }

    /// Use the first 32 bytes of the key (the HMAC key of a shared secret,
    /// or the whole 32-byte token) and return the full HMAC.
    func authenticate(key: Data, message: Data) -> Data {
        Self.hmacSHA256(key: key.prefix(32), message: message)
    }

    private static func aesKey(from key: Data) -> Data {
        key.count == 64 ? Data(key.suffix(32)) : key
    }
}

struct PinUvAuthProtocolOne: PinUvAuthProtocol {
    let version = 1
    private let makePlatformKey: @Sendable () -> P256.KeyAgreement.PrivateKey

    init(makePlatformKey: @escaping @Sendable () -> P256.KeyAgreement.PrivateKey = { P256.KeyAgreement.PrivateKey() }) {
        self.makePlatformKey = makePlatformKey
    }

    func encapsulate(peer: COSEKey) throws -> (platformKey: COSEKey, sharedSecret: Data) {
        let (cose, z) = try Self.agree(peer: peer, platformKey: makePlatformKey())
        return (cose, Data(SHA256.hash(data: z)))
    }

    func encrypt(key: Data, plaintext: Data) throws -> Data {
        try AESCBC.crypt(.encrypt, key: key, iv: Data(count: 16), data: plaintext)
    }

    func decrypt(key: Data, ciphertext: Data) throws -> Data {
        try AESCBC.crypt(.decrypt, key: key, iv: Data(count: 16), data: ciphertext)
    }

    func authenticate(key: Data, message: Data) -> Data {
        Self.hmacSHA256(key: key, message: message).prefix(16)
    }
}

/// AES-256-CBC without padding, through CommonCrypto (CryptoKit has no CBC).
enum AESCBC {
    enum Operation { case encrypt, decrypt }

    static func randomIV() throws -> Data {
        var iv = [UInt8](repeating: 0, count: kCCBlockSizeAES128)
        guard SecRandomCopyBytes(kSecRandomDefault, iv.count, &iv) == errSecSuccess else {
            throw PinUvAuthError.randomFailure
        }
        return Data(iv)
    }

    static func crypt(_ operation: Operation, key: Data, iv: Data, data: Data) throws -> Data {
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128,
              data.count.isMultiple(of: kCCBlockSizeAES128) else {
            throw PinUvAuthError.invalidCiphertext
        }
        var output = [UInt8](repeating: 0, count: data.count)
        var moved = 0
        let status = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                data.withUnsafeBytes { dataBytes in
                    CCCrypt(
                        CCOperation(operation == .encrypt ? kCCEncrypt : kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(0),
                        keyBytes.baseAddress, key.count,
                        ivBytes.baseAddress,
                        dataBytes.baseAddress, data.count,
                        &output, output.count,
                        &moved
                    )
                }
            }
        }
        guard status == kCCSuccess, moved == data.count else {
            throw PinUvAuthError.cryptoFailure(status)
        }
        return Data(output)
    }
}

enum PINPolicyError: Error, Equatable, Sendable {
    case tooShort(minimum: Int)
    case tooLong
    case endsWithNull
}

/// PIN composition, CTAP 2.1 section 6.5.1: Unicode normalization form C,
/// at least 4 code points (or the authenticator's larger minPINLength), at
/// most 63 bytes of UTF-8, and not ending in a 0x00 byte.
enum PINPolicy {
    static let maximumBytes = 63

    static func normalized(_ pin: String, minimumLength: Int = 4) throws -> Data {
        let nfc = pin.precomposedStringWithCanonicalMapping
        let minimum = max(4, minimumLength)
        guard nfc.unicodeScalars.count >= minimum else { throw PINPolicyError.tooShort(minimum: minimum) }
        let bytes = Data(nfc.utf8)
        guard bytes.count <= maximumBytes else { throw PINPolicyError.tooLong }
        guard bytes.last != 0 else { throw PINPolicyError.endsWithNull }
        return bytes
    }

    /// LEFT(SHA-256(PIN), 16), section 6.5.5.7.2.
    static func pinHash(_ normalizedPIN: Data) -> Data {
        Data(SHA256.hash(data: normalizedPIN).prefix(16))
    }
}
