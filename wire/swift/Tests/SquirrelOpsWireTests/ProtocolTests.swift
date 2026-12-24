import CryptoKit
import Foundation
import XCTest
import SquirrelOpsWire

final class ProtocolTests: XCTestCase {
    func testReference() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../../vectors/v1.json").standardizedFileURL
        let v = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String:Any])
        func bytes(_ key: String) -> Data {
            var hex = v[key] as! String
            var out = Data()
            while !hex.isEmpty { out.append(UInt8(hex.prefix(2),radix:16)!); hex.removeFirst(2) }
            return out
        }
        let invitation = try PhoneWire.Invitation(v["invitation"] as! String)
        XCTAssertEqual(invitation.id, bytes("enrollment"))
        XCTAssertEqual(invitation.sender, bytes("sender"))
        XCTAssertEqual(try invitation.blob(bytes("plain"), nonce: .init(data: Data(repeating:0,count:12))), bytes("blob"))
        XCTAssertEqual(try invitation.comparison(blob: bytes("blob"), route: bytes("route")), v["comparison"] as? String)
        func open(_ route: Data, _ sealed: Data) throws -> PhoneWire.Alert {
            try PhoneWire.open(sender: bytes("sender"), route: route, privateKey: bytes("device"),
                               sealed: sealed, signature: bytes("signature"))
        }
        XCTAssertEqual(try open(bytes("route"),bytes("cipher")).body,"A test device connected 🐿")
        XCTAssertThrowsError(try open(Data(repeating:0,count:16),bytes("cipher")))
        var tampered = bytes("cipher")
        tampered[62] ^= 1
        XCTAssertThrowsError(try open(bytes("route"),tampered))
        XCTAssertEqual(try PhoneWire.frame(bytes("frame")).1,2)
        XCTAssertEqual(try PhoneWire.ack(bytes("ack")),1)
        let signer = try P256.Signing.PublicKey(compressedRepresentation: bytes("sender"))
        XCTAssertTrue(signer.isValidSignature(try .init(rawRepresentation: bytes("request_signature")), for: bytes("signed")))
    }

    func testLengths() {
        for index in 0...1300 {
            let data = Data(repeating: .random(in: 0...255), count: index)
            if index != 64 { XCTAssertThrowsError(try PhoneWire.ack(data)) }
            if index != 1280 { XCTAssertThrowsError(try PhoneWire.frame(data)) }
        }
    }
}
