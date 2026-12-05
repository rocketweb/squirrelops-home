import Foundation
import Testing

@testable import SquirrelOpsHome

/// Vectors from RFC 8949 Appendix A plus the CTAP 2.1 canonical form rules
/// (CTAP 2.1 section 8, "Message Encoding").
@Suite("CBOR codec")
struct CBORTests {
    private static func hex(_ string: String) -> Data {
        Data(hexString: string)!
    }

    static let rfcVectors: [(CBOR, String)] = [
        (.unsigned(0), "00"),
        (.unsigned(1), "01"),
        (.unsigned(10), "0a"),
        (.unsigned(23), "17"),
        (.unsigned(24), "1818"),
        (.unsigned(25), "1819"),
        (.unsigned(100), "1864"),
        (.unsigned(1000), "1903e8"),
        (.unsigned(1_000_000), "1a000f4240"),
        (.unsigned(1_000_000_000_000), "1b000000e8d4a51000"),
        (.unsigned(UInt64.max), "1bffffffffffffffff"),
        (.negative(0), "20"),
        (.negative(9), "29"),
        (.negative(99), "3863"),
        (.negative(999), "3903e7"),
        (.negative(UInt64.max), "3bffffffffffffffff"),
        (.bool(false), "f4"),
        (.bool(true), "f5"),
        (.null, "f6"),
        (.bytes(Data()), "40"),
        (.bytes(Data([1, 2, 3, 4])), "4401020304"),
        (.text(""), "60"),
        (.text("a"), "6161"),
        (.text("IETF"), "6449455446"),
        (.text("\"\\"), "62225c"),
        (.text("\u{00fc}"), "62c3bc"),
        (.text("\u{6c34}"), "63e6b0b4"),
        (.array([]), "80"),
        (.array([.unsigned(1), .unsigned(2), .unsigned(3)]), "83010203"),
        (
            .array([
                .unsigned(1),
                .array([.unsigned(2), .unsigned(3)]),
                .array([.unsigned(4), .unsigned(5)]),
            ]),
            "8301820203820405"
        ),
        (
            .array((1...25).map { .unsigned(UInt64($0)) }),
            "98190102030405060708090a0b0c0d0e0f101112131415161718181819"
        ),
        (.map([:]), "a0"),
        (.map([.unsigned(1): .unsigned(2), .unsigned(3): .unsigned(4)]), "a201020304"),
        (
            .map([
                .text("a"): .unsigned(1),
                .text("b"): .array([.unsigned(2), .unsigned(3)]),
            ]),
            "a26161016162820203"
        ),
        (
            .array([.text("a"), .map([.text("b"): .text("c")])]),
            "826161a161626163"
        ),
    ]

    @Test("RFC 8949 Appendix A values encode exactly")
    func encodesRFCVectors() {
        for (value, expected) in Self.rfcVectors {
            #expect(CBOREncoder.encode(value).hexString == expected, "\(value)")
        }
    }

    @Test("RFC 8949 Appendix A values decode exactly")
    func decodesRFCVectors() throws {
        for (expected, encoded) in Self.rfcVectors {
            #expect(try CBORDecoder.decode(Self.hex(encoded)) == expected, "\(encoded)")
        }
    }

    @Test("Integer helper maps signed values to the right major type")
    func integerHelper() {
        #expect(CBOR.int(-7) == .negative(6))
        #expect(CBOR.int(-25) == .negative(24))
        #expect(CBOR.int(0) == .unsigned(0))
        #expect(CBOR.negative(6).intValue == -7)
        #expect(CBOR.unsigned(5).intValue == 5)
        #expect(CBOR.negative(UInt64.max).intValue == nil)
        #expect(CBOR.unsigned(UInt64.max).intValue == nil)
    }

    @Test("Map keys follow the CTAP2 canonical order")
    func canonicalMapOrder() {
        // CTAP2 keys are integers, strings, and simple values. Expected
        // order: 10, 100, -1, -100, "z", "aa", false.
        let keys: [CBOR] = [
            .bool(false), .text("aa"), .negative(99),
            .text("z"), .negative(0), .unsigned(100), .unsigned(10),
        ]
        var map: [CBOR: CBOR] = [:]
        for (index, key) in keys.enumerated() {
            map[key] = .unsigned(UInt64(index))
        }
        let encoded = CBOREncoder.encode(.map(map))
        let expectedKeyOrder = [
            "0a", "1864", "20", "3863", "617a", "626161", "f4",
        ]
        var cursor = 1
        for key in expectedKeyOrder {
            let keyBytes = Data(hexString: key)!
            #expect(encoded[cursor..<(cursor + keyBytes.count)] == keyBytes, "key \(key)")
            cursor += keyBytes.count + 1 // every value here is a one-byte integer
        }
        #expect(cursor == encoded.count)
    }

    @Test("Major type sorts before encoded length")
    func majorTypeBeforeLength() {
        // 24 encodes in two bytes, -1 in one; CTAP2 still puts the unsigned key first.
        let encoded = CBOREncoder.encode(.map([.negative(0): .null, .unsigned(24): .null]))
        #expect(encoded.hexString == "a21818f620f6")
    }

    @Test("Round trip of a CTAP-shaped request is stable")
    func roundTrip() throws {
        let value: CBOR = .map([
            .unsigned(1): .bytes(Data(repeating: 0xAB, count: 32)),
            .unsigned(2): .map([.text("id"): .text("squirrelops-home.local")]),
            .unsigned(4): .array([.map([.text("alg"): .int(-7), .text("type"): .text("public-key")])]),
            .unsigned(7): .map([.text("rk"): .bool(false)]),
        ])
        let encoded = CBOREncoder.encode(value)
        let decoded = try CBORDecoder.decode(encoded)
        #expect(decoded == value)
        #expect(CBOREncoder.encode(decoded) == encoded)
    }

    @Test("Prefix decoding reports consumed bytes and leaves the rest")
    func prefixDecoding() throws {
        let data = Self.hex("a201020304ffee")
        let (value, consumed) = try CBORDecoder.decodePrefix(data)
        #expect(consumed == 5)
        #expect(value == .map([.unsigned(1): .unsigned(2), .unsigned(3): .unsigned(4)]))
    }

    @Test("Prefix decoding works on a slice with a nonzero start index")
    func prefixDecodingOnSlice() throws {
        let data = Self.hex("ffff8201026161")
        let slice = data[2...]
        let (value, consumed) = try CBORDecoder.decodePrefix(slice)
        #expect(consumed == 3)
        #expect(value == .array([.unsigned(1), .unsigned(2)]))
    }

    @Test(
        "Malformed or out-of-profile input is rejected",
        arguments: [
            "",                     // empty
            "18",                   // truncated argument
            "1a0000",               // truncated argument
            "4401",                 // truncated bytes
            "62c3",                 // truncated text
            "8301",                 // truncated array
            "a1010203",             // trailing data after a complete map (whole-buffer decode)
            "5f42010243030405ff",   // indefinite byte string
            "9fff",                 // indefinite array
            "bfff",                 // indefinite map
            "c074323031332d30332d32315432303a30343a30305a", // tag 0
            "f93c00",               // half float
            "fb3ff199999999999a",   // double
            "f7",                   // undefined
            "f0",                   // unassigned simple value
            "1c",                   // reserved additional info
            "62c328",               // invalid UTF-8
            "a201020103",           // duplicate map key
            "9bffffffffffffffff",   // array length beyond the input
        ]
    )
    func rejectsMalformedInput(hexInput: String) {
        #expect(throws: CBORError.self) {
            _ = try CBORDecoder.decode(Self.hex(hexInput))
        }
    }

    @Test("Nesting beyond the limit is rejected")
    func nestingLimit() {
        let deep = Data(repeating: 0x81, count: 40) + Data([0x01])
        #expect(throws: CBORError.self) {
            _ = try CBORDecoder.decode(deep)
        }
    }

    @Test("Map accessors find integer and text keys")
    func accessors() throws {
        let map = try CBORDecoder.decode(Self.hex("a3016161206162636b6566f5"))
        #expect(map[1]?.textValue == "a")
        #expect(map[-1]?.textValue == "b")
        #expect(map["ke"] == nil)
        #expect(map["kef"]?.boolValue == true)
        #expect(CBOR.map([.text("up"): .bool(true)])["up"]?.boolValue == true)
    }
}

extension Data {
    init?(hexString: String) {
        guard hexString.count.isMultiple(of: 2) else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(hexString.count / 2)
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            guard let byte = UInt8(hexString[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }

    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
