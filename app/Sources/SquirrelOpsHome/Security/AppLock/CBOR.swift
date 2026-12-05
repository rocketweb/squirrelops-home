import Foundation

// A deliberately small CBOR codec for exactly the subset CTAP2 uses.
//
// CTAP 2.1 section 8 ("Message Encoding") limits messages to the CTAP2
// canonical CBOR form: definite lengths only, no tags, integers encoded as
// small as possible, and map keys sorted by major type, then by encoded
// length, then byte-wise. Floating point values never appear in CTAP2
// messages. This codec encodes exactly that form and decodes it strictly:
// indefinite lengths, tags, floats, `undefined`, unassigned simple values,
// invalid UTF-8, and duplicate map keys are all rejected. The decoder is
// lenient only about non-minimal integer heads, which carry no ambiguity.
//
// The app also uses this encoder for the byte strings it signs to bind the
// app-lock records to the pairing identity, because its output is fully
// determined by this file and does not change with Foundation releases.

enum CBORError: Error, Equatable, Sendable {
    case truncated
    case trailingBytes
    case indefiniteLength
    case tagsNotAllowed
    case unsupportedSimpleValue(UInt8)
    case floatingPointNotAllowed
    case reservedAdditionalInformation(UInt8)
    case invalidUTF8
    case duplicateMapKey
    case nestingTooDeep
    case lengthTooLarge
}

indirect enum CBOR: Hashable, Sendable {
    case unsigned(UInt64)
    /// A negative integer with value `-1 - n`.
    case negative(UInt64)
    case bytes(Data)
    case text(String)
    case array([CBOR])
    case map([CBOR: CBOR])
    case bool(Bool)
    case null

    static func int(_ value: Int) -> CBOR {
        if value >= 0 {
            return .unsigned(UInt64(value))
        }
        // -1 - n == value  =>  n == -1 - value, computed without overflow.
        return .negative(UInt64(-(value + 1)))
    }

    var intValue: Int? {
        switch self {
        case .unsigned(let value):
            return value <= UInt64(Int.max) ? Int(value) : nil
        case .negative(let n):
            return n <= UInt64(Int.max) ? -1 - Int(n) : nil
        default:
            return nil
        }
    }

    var uint64Value: UInt64? {
        if case .unsigned(let value) = self { return value }
        return nil
    }

    var bytesValue: Data? {
        if case .bytes(let value) = self { return value }
        return nil
    }

    var textValue: String? {
        if case .text(let value) = self { return value }
        return nil
    }

    var arrayValue: [CBOR]? {
        if case .array(let value) = self { return value }
        return nil
    }

    var mapValue: [CBOR: CBOR]? {
        if case .map(let value) = self { return value }
        return nil
    }

    var boolValue: Bool? {
        if case .bool(let value) = self { return value }
        return nil
    }

    subscript(key: Int) -> CBOR? {
        mapValue?[.int(key)]
    }

    subscript(key: String) -> CBOR? {
        mapValue?[.text(key)]
    }
}

// MARK: - Encoder

enum CBOREncoder {
    static func encode(_ value: CBOR) -> Data {
        var output: [UInt8] = []
        append(value, to: &output)
        return Data(output)
    }

    private static func appendHead(major: UInt8, argument: UInt64, to output: inout [UInt8]) {
        let type = major << 5
        switch argument {
        case 0..<24:
            output.append(type | UInt8(argument))
        case 24...0xFF:
            output.append(type | 24)
            output.append(UInt8(argument))
        case 0x100...0xFFFF:
            output.append(type | 25)
            output.append(contentsOf: withUnsafeBytes(of: UInt16(argument).bigEndian, Array.init))
        case 0x1_0000...0xFFFF_FFFF:
            output.append(type | 26)
            output.append(contentsOf: withUnsafeBytes(of: UInt32(argument).bigEndian, Array.init))
        default:
            output.append(type | 27)
            output.append(contentsOf: withUnsafeBytes(of: argument.bigEndian, Array.init))
        }
    }

    private static func append(_ value: CBOR, to output: inout [UInt8]) {
        switch value {
        case .unsigned(let number):
            appendHead(major: 0, argument: number, to: &output)
        case .negative(let number):
            appendHead(major: 1, argument: number, to: &output)
        case .bytes(let data):
            appendHead(major: 2, argument: UInt64(data.count), to: &output)
            output.append(contentsOf: data)
        case .text(let string):
            let utf8 = Array(string.utf8)
            appendHead(major: 3, argument: UInt64(utf8.count), to: &output)
            output.append(contentsOf: utf8)
        case .array(let items):
            appendHead(major: 4, argument: UInt64(items.count), to: &output)
            for item in items {
                append(item, to: &output)
            }
        case .map(let entries):
            appendHead(major: 5, argument: UInt64(entries.count), to: &output)
            let encoded = entries.map { key, value -> (key: [UInt8], value: [UInt8]) in
                var keyBytes: [UInt8] = []
                append(key, to: &keyBytes)
                var valueBytes: [UInt8] = []
                append(value, to: &valueBytes)
                return (keyBytes, valueBytes)
            }
            for entry in encoded.sorted(by: { canonicalKeyOrder($0.key, $1.key) }) {
                output.append(contentsOf: entry.key)
                output.append(contentsOf: entry.value)
            }
        case .bool(let flag):
            output.append(flag ? 0xF5 : 0xF4)
        case .null:
            output.append(0xF6)
        }
    }

    /// CTAP 2.1 section 8: lower major type first, then shorter encoding,
    /// then lower byte-wise lexical order.
    static func canonicalKeyOrder(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        let lhsMajor = lhs[0] >> 5
        let rhsMajor = rhs[0] >> 5
        if lhsMajor != rhsMajor { return lhsMajor < rhsMajor }
        if lhs.count != rhs.count { return lhs.count < rhs.count }
        return lhs.lexicographicallyPrecedes(rhs)
    }
}

// MARK: - Decoder

enum CBORDecoder {
    static let maximumNestingDepth = 16

    /// Decode exactly one item that spans the whole buffer.
    static func decode(_ data: Data) throws -> CBOR {
        let (value, consumed) = try decodePrefix(data)
        guard consumed == data.count else { throw CBORError.trailingBytes }
        return value
    }

    /// Decode one item from the start of `data` and report how many bytes it used.
    static func decodePrefix(_ data: Data) throws -> (CBOR, Int) {
        let bytes = [UInt8](data)
        var reader = Reader(bytes: bytes)
        let value = try reader.readItem(depth: 0)
        return (value, reader.offset)
    }

    private struct Reader {
        let bytes: [UInt8]
        var offset = 0

        var remaining: Int { bytes.count - offset }

        mutating func readByte() throws -> UInt8 {
            guard offset < bytes.count else { throw CBORError.truncated }
            defer { offset += 1 }
            return bytes[offset]
        }

        mutating func readBytes(_ count: Int) throws -> ArraySlice<UInt8> {
            guard count >= 0, count <= remaining else { throw CBORError.truncated }
            defer { offset += count }
            return bytes[offset..<(offset + count)]
        }

        mutating func readArgument(_ additional: UInt8) throws -> UInt64 {
            switch additional {
            case 0..<24:
                return UInt64(additional)
            case 24:
                return UInt64(try readByte())
            case 25, 26, 27:
                let width = 1 << Int(additional - 24)
                var value: UInt64 = 0
                for byte in try readBytes(width) {
                    value = (value << 8) | UInt64(byte)
                }
                return value
            case 31:
                throw CBORError.indefiniteLength
            default:
                throw CBORError.reservedAdditionalInformation(additional)
            }
        }

        mutating func readLength(_ additional: UInt8) throws -> Int {
            let length = try readArgument(additional)
            guard length <= UInt64(remaining) else {
                // Every byte string, text string, array element, or map entry
                // occupies at least one byte, so a count larger than what is
                // left can never be satisfied.
                throw length > UInt64(Int.max) ? CBORError.lengthTooLarge : CBORError.truncated
            }
            return Int(length)
        }

        mutating func readItem(depth: Int) throws -> CBOR {
            guard depth <= CBORDecoder.maximumNestingDepth else {
                throw CBORError.nestingTooDeep
            }
            let initial = try readByte()
            let major = initial >> 5
            let additional = initial & 0x1F
            switch major {
            case 0:
                return .unsigned(try readArgument(additional))
            case 1:
                return .negative(try readArgument(additional))
            case 2:
                let length = try readLength(additional)
                return .bytes(Data(try readBytes(length)))
            case 3:
                let length = try readLength(additional)
                let raw = try readBytes(length)
                guard let string = String(bytes: raw, encoding: .utf8) else {
                    throw CBORError.invalidUTF8
                }
                return .text(string)
            case 4:
                let count = try readLength(additional)
                var items: [CBOR] = []
                items.reserveCapacity(count)
                for _ in 0..<count {
                    items.append(try readItem(depth: depth + 1))
                }
                return .array(items)
            case 5:
                let count = try readLength(additional)
                var entries: [CBOR: CBOR] = [:]
                for _ in 0..<count {
                    let key = try readItem(depth: depth + 1)
                    let value = try readItem(depth: depth + 1)
                    guard entries.updateValue(value, forKey: key) == nil else {
                        throw CBORError.duplicateMapKey
                    }
                }
                return .map(entries)
            case 6:
                throw CBORError.tagsNotAllowed
            default:
                switch additional {
                case 20: return .bool(false)
                case 21: return .bool(true)
                case 22: return .null
                case 25, 26, 27: throw CBORError.floatingPointNotAllowed
                case 31: throw CBORError.indefiniteLength
                case 28, 29, 30: throw CBORError.reservedAdditionalInformation(additional)
                default: throw CBORError.unsupportedSimpleValue(additional)
                }
            }
        }
    }
}
