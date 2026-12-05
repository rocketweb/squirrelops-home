import CryptoKit
import Foundation
import Testing

@testable import SquirrelOpsHome

/// Known-answer tests for PIN/UV auth protocols one and two
/// (CTAP 2.1 sections 6.5.6 and 6.5.7).
///
/// Every expected value below was computed independently with the Python
/// `cryptography` package (ECDH, HKDF-SHA-256, AES-256-CBC, HMAC-SHA-256),
/// not with this code, from these fixed inputs:
///   platform private scalar  0f1e2d3c...ddeeff0
///   authenticator scalar     a1b2c3d4...76543210
///   PIN "1234", IVs 00..0f and 10..1f, token 16 x 0x55 || 16 x 0xAA,
///   clientDataHash = SHA-256("squirrelops clientDataHash").
@Suite("PIN/UV auth protocols")
struct PinUvAuthProtocolTests {
    static let platformScalar = Data(hexString: "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0")!
    static let platformX = "7a715694bea0ce12cb1bc3ceb7122ec1d5242244a00f75b6a7bb2e73e55b04ae"
    static let platformY = "606229fb3d9f7fdeb1006c655a2ac94327e00deaae3272b6adf977d230557597"
    static let authenticatorKey = COSEKey(
        x: Data(hexString: "60cbf0832eee608919f71dbcad13d4b553bd1a6c50ab198c2b0e6298997c344c")!,
        y: Data(hexString: "a1e9fed438ff2dd60ad864f30e16b215a1cc35ca01cb582c41a657e7a1cab0fe")!,
        algorithm: COSEKey.ecdhEsHkdf256
    )
    static let token = Data(repeating: 0x55, count: 16) + Data(repeating: 0xAA, count: 16)
    static let clientDataHash = Data(hexString: "27dc2f03524810f1cec5377c8b31d66bb31a93419e8cf9d731620dd1a4e229a4")!

    private static func fixedKey() -> P256.KeyAgreement.PrivateKey {
        try! P256.KeyAgreement.PrivateKey(rawRepresentation: platformScalar)
    }

    private static func ivSequence(_ ivs: [Data]) -> @Sendable () throws -> Data {
        let box = IVBox(ivs)
        return { box.next() }
    }

    @Test("Protocol two derives the HMAC and AES keys with two HKDF calls")
    func protocolTwoKDF() throws {
        let proto = PinUvAuthProtocolTwo(makePlatformKey: Self.fixedKey)
        let (platformKey, shared) = try proto.encapsulate(peer: Self.authenticatorKey)
        #expect(platformKey.x.hexString == Self.platformX)
        #expect(platformKey.y.hexString == Self.platformY)
        #expect(platformKey.algorithm == -25)
        #expect(shared.count == 64)
        #expect(shared.prefix(32).hexString == "ee0ec2c969e0186c5262f480d85bdc11c25b849184e7b09dac71bb6699e83397")
        #expect(shared.suffix(32).hexString == "ee79793756b0c7eb0638d393fd627759c2fca6fe91483f98811aa38ca7fc29d1")
    }

    @Test("Protocol two encrypts with a random IV prefix and decrypts the token")
    func protocolTwoCipher() throws {
        let ivs = [Data((0..<16).map { UInt8($0) }), Data((16..<32).map { UInt8($0) })]
        let proto = PinUvAuthProtocolTwo(makePlatformKey: Self.fixedKey, makeIV: Self.ivSequence(ivs))
        let (_, shared) = try proto.encapsulate(peer: Self.authenticatorKey)
        let pinHash = PINPolicy.pinHash(try PINPolicy.normalized("1234"))
        #expect(pinHash.hexString == "03ac674216f3e15c761ee1a5e255f067")
        #expect(try proto.encrypt(key: shared, plaintext: pinHash).hexString
            == "000102030405060708090a0b0c0d0e0fc29ddf5793033d3cec8e24cda52f4ead")
        let encryptedToken = Data(hexString: "101112131415161718191a1b1c1d1e1f5d52206362da9db71d63ee93375047b3b6464a21424db381520595c5ba7007ea")!
        #expect(try proto.decrypt(key: shared, ciphertext: encryptedToken) == Self.token)
        #expect(throws: PinUvAuthError.self) {
            _ = try proto.decrypt(key: shared, ciphertext: Data(count: 15))
        }
        #expect(throws: PinUvAuthError.self) {
            _ = try proto.decrypt(key: shared, ciphertext: Data(count: 16 + 17))
        }
    }

    @Test("Protocol two authenticate is full HMAC-SHA-256 with the token or the shared HMAC key")
    func protocolTwoAuthenticate() throws {
        let proto = PinUvAuthProtocolTwo(makePlatformKey: Self.fixedKey)
        #expect(proto.authenticate(key: Self.token, message: Self.clientDataHash).hexString
            == "e9d077afb8a21b9fa29680a307ebd0e562ee4c410d95c234128e71c6cb88da45")
        let (_, shared) = try proto.encapsulate(peer: Self.authenticatorKey)
        #expect(proto.authenticate(key: shared, message: Data("message".utf8)).hexString
            == "69e2238bc52c79a6efdccd370c653c182c86312a6489a9422c9e1697a893e053")
    }

    @Test("Protocol one uses SHA-256(Z), a zero IV, and a 16-byte HMAC")
    func protocolOne() throws {
        let proto = PinUvAuthProtocolOne(makePlatformKey: Self.fixedKey)
        let (platformKey, shared) = try proto.encapsulate(peer: Self.authenticatorKey)
        #expect(platformKey.x.hexString == Self.platformX)
        #expect(shared.hexString == "3ff9c92c4e6841ffa217972cb9fa09fce5f88daa0370be007d8832f4bf61a1f7")
        let pinHash = PINPolicy.pinHash(try PINPolicy.normalized("1234"))
        #expect(try proto.encrypt(key: shared, plaintext: pinHash).hexString == "29a691f639610cdfe9ab0bb555bc0fe3")
        #expect(try proto.decrypt(
            key: shared,
            ciphertext: Data(hexString: "4f800dc0525743ca9da164d18f5804d6814686c6cbcc6e399e10aa265c8d8098")!
        ) == Self.token)
        #expect(proto.authenticate(key: Self.token, message: Self.clientDataHash).hexString
            == "e9d077afb8a21b9fa29680a307ebd0e5")
    }

    @Test("An authenticator key that is not on the curve is rejected")
    func rejectsOffCurvePeer() {
        let bogus = COSEKey(x: Data(repeating: 1, count: 32), y: Data(repeating: 2, count: 32), algorithm: -25)
        #expect(throws: PinUvAuthError.self) {
            _ = try PinUvAuthProtocolTwo().encapsulate(peer: bogus)
        }
    }

    @Test("The platform key agreement COSE_Key has the section 6.5.6 shape")
    func platformCOSEShape() throws {
        let (platformKey, _) = try PinUvAuthProtocolTwo(makePlatformKey: Self.fixedKey)
            .encapsulate(peer: Self.authenticatorKey)
        let cbor = platformKey.cbor
        #expect(cbor[1] == .unsigned(2))
        #expect(cbor[3] == .int(-25))
        #expect(cbor[-1] == .unsigned(1))
        #expect(cbor[-2]?.bytesValue?.count == 32)
        #expect(cbor[-3]?.bytesValue?.count == 32)
    }

    @Test(
        "PIN policy follows CTAP 2.1 section 6.5.1",
        arguments: [
            ("1234", true), ("123", false), ("", false),
            (String(repeating: "a", count: 63), true), (String(repeating: "a", count: 64), false),
            ("1234\u{0}", false), ("\u{00e9}\u{00e9}\u{00e9}\u{00e9}", true),
        ]
    )
    func pinPolicy(pin: String, valid: Bool) {
        #expect(((try? PINPolicy.normalized(pin)) != nil) == valid)
    }

    @Test("PINs are normalized to NFC before hashing")
    func pinNormalization() throws {
        let decomposed = "e\u{0301}e\u{0301}e\u{0301}e\u{0301}"
        let composed = "\u{00e9}\u{00e9}\u{00e9}\u{00e9}"
        #expect(try PINPolicy.normalized(decomposed) == PINPolicy.normalized(composed))
        #expect(try PINPolicy.normalized(composed) == Data(composed.utf8))
    }

    @Test("The authenticator's larger minimum PIN length is enforced")
    func authenticatorMinimum() {
        #expect(throws: PINPolicyError.tooShort(minimum: 6)) {
            _ = try PINPolicy.normalized("12345", minimumLength: 6)
        }
    }
}

private final class IVBox: @unchecked Sendable {
    private let lock = NSLock()
    private var ivs: [Data]
    init(_ ivs: [Data]) { self.ivs = ivs }
    func next() -> Data { lock.withLock { ivs.removeFirst() } }
}
