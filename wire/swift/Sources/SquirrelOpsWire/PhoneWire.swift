import CryptoKit
import Foundation

public enum PhoneWire {
    public enum Failure: Error { case invalid }
    public struct Alert: Codable, Sendable {
        public let v: Int
        public let msg_id: String
        public let alert_id: Int?
        public let severity, title, body, sensor, kind, created_at, sent_at: String
        public let valid_until: Int?
        public let delayed_seconds: Int
    }

    public static func open(sender: Data, route: Data, privateKey: Data, sealed: Data, signature: Data) throws -> Alert {
        guard route.count == 16, sealed.count == 1072, signature.count == 64,
              sender.count == 33, privateKey.count == 32 else { throw Failure.invalid }
        let signer = try P256.Signing.PublicKey(compressedRepresentation: sender)
        let signed = Data("squirrelops-push-msg/1".utf8) + route + sealed
        guard signer.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: signature),
                                      for: signed) else { throw Failure.invalid }
        var box = try HPKE.Recipient(privateKey: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey),
                                     ciphersuite: .Curve25519_SHA256_ChachaPoly,
                                     info: Data("squirrelops-push/1".utf8) + route,
                                     encapsulatedKey: Data(sealed.prefix(32)))
        let plain = try box.open(Data(sealed.dropFirst(32)))
        guard plain.count == 1024 else { throw Failure.invalid }
        let end = 2 + Int(plain[0]) * 256 + Int(plain[1])
        guard end <= 1024, plain[end...].allSatisfy({ $0 == 0 }) else { throw Failure.invalid }
        let alert = try JSONDecoder().decode(Alert.self, from: plain[2..<end])
        guard alert.v == 1, alert.msg_id.utf8.count == 32, alert.msg_id.allSatisfy(\.isHexDigit),
              ["alert", "test", "silence", "recovery", "digest"].contains(alert.kind) else { throw Failure.invalid }
        return alert
    }

    public struct Invitation: Sendable {
        public let id, secret, sender: Data

        public init(_ code: String) throws {
            let value = code.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            guard value.count == 110, let bytes = Data(base64Encoded: value + "=="),
                  bytes.count == 82, bytes.first == 1, bytes.base64EncodedString() == value + "=="
            else { throw Failure.invalid }
            id = bytes.subdata(in: 1..<17)
            secret = bytes.subdata(in: 17..<49)
            sender = Data(bytes.suffix(33))
            _ = try P256.Signing.PublicKey(compressedRepresentation: sender)
        }
        private func derive(_ info: Data) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: id,
                                   info: info, outputByteCount: 32)
        }
        public func blob(_ json: Data, nonce: ChaChaPoly.Nonce = .init()) throws -> Data {
            try ChaChaPoly.seal(json, using: derive(Data("squirrelops-enroll-blob/1".utf8)),
                                nonce: nonce, authenticating: id + sender).combined
        }
        public func comparison(blob: Data, route: Data) throws -> String {
            guard route.count == 16 else { throw Failure.invalid }
            let key = derive(Data("squirrelops-enroll-sas/1".utf8) + Data(SHA256.hash(data: blob)) + route)
            let number = key.withUnsafeBytes { $0.prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) } }
            return String(format: "%06u", number % 1_000_000)
        }
    }

    public static func frame(_ data: Data) throws -> (UInt8, UInt64) {
        let b = [UInt8](data)
        guard b.count == 1280, [0,1,2,3,4,16].contains(b[0]) else { throw Failure.invalid }
        let seq = b[1...8].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        guard seq > 0, (seq == 1) == (b[0] == 16),
              (b[0] != 1 && b[0] != 2) || b[25] <= 1 else { throw Failure.invalid }
        return (b[0],seq)
    }
    public static func ack(_ data: Data) throws -> UInt8 {
        let b = [UInt8](data)
        guard b.count == 64, b[0] <= 1, b[17] <= 4,
              b[9...16].lexicographicallyPrecedes(b[1...8]),
              (b[17] == 0) == b[9...16].allSatisfy({ $0 == 0 }),
              b[17] == 3 || b[18...21].allSatisfy({ $0 == 0 }),
              b[0] == 1 || b[22...25].allSatisfy({ $0 == 0 }) else { throw Failure.invalid }
        return b[17]
    }
}
