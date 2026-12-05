// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import Foundation

/// The part of CBOR (RFC 8949) that FIDO2 cards speak: integers, byte and
/// text strings, arrays, maps, booleans and null, all with definite lengths.
/// Tags, floats and indefinite lengths are refused when read and cannot be
/// written.
public indirect enum CBOR: Equatable {
    case unsigned(UInt64)
    /// The value itself, always below zero.
    case negative(Int64)
    case bytes(Data)
    case text(String)
    case array([CBOR])
    case map([CBORPair])
    case bool(Bool)
    case null

    public enum DecodeError: Error, Equatable {
        case truncated
        case unsupported(UInt8)
        case tooDeep
        case trailingBytes
        case badText
    }
}

public struct CBORPair: Equatable {
    public var key: CBOR
    public var value: CBOR
    public init(_ key: CBOR, _ value: CBOR) { self.key = key; self.value = value }
}

public extension CBOR {
    static func int(_ value: Int) -> CBOR { value < 0 ? .negative(Int64(value)) : .unsigned(UInt64(value)) }
    static func mapOf(_ pairs: KeyValuePairs<CBOR, CBOR>) -> CBOR { .map(pairs.map { CBORPair($0.key, $0.value) }) }

    subscript(_ key: Int) -> CBOR? { self[CBOR.int(key)] }
    subscript(_ key: String) -> CBOR? { self[CBOR.text(key)] }
    subscript(_ key: CBOR) -> CBOR? {
        guard case .map(let pairs) = self else { return nil }
        return pairs.first { $0.key == key }?.value
    }

    var dataValue: Data? { if case .bytes(let d) = self { return d } else { return nil } }
    var stringValue: String? { if case .text(let s) = self { return s } else { return nil } }
    var arrayValue: [CBOR]? { if case .array(let a) = self { return a } else { return nil } }
    var boolValue: Bool? { if case .bool(let b) = self { return b } else { return nil } }
    var intValue: Int? {
        switch self {
        case .unsigned(let u): return u <= UInt64(Int.max) ? Int(u) : nil
        case .negative(let n): return Int(n)
        default: return nil
        }
    }
}

// MARK: - Writing

public extension CBOR {
    /// The canonical encoding CTAP2 requires: shortest-form lengths, and map
    /// keys in order. Ordering the encoded keys bytewise gives that order,
    /// because a key's first byte carries its type and, for strings, its
    /// length.
    func encoded() -> Data {
        switch self {
        case .unsigned(let u): return Self.head(0, u)
        case .negative(let n): return Self.head(1, UInt64(bitPattern: ~n))
        case .bytes(let d): return Self.head(2, UInt64(d.count)) + d
        case .text(let s):
            let utf8 = Data(s.utf8)
            return Self.head(3, UInt64(utf8.count)) + utf8
        case .array(let items):
            return items.reduce(into: Self.head(4, UInt64(items.count))) { $0.append($1.encoded()) }
        case .map(let pairs):
            let encodedPairs = pairs.map { (key: $0.key.encoded(), value: $0.value.encoded()) }
                .sorted { $0.key.lexicographicallyPrecedes($1.key) }
            return encodedPairs.reduce(into: Self.head(5, UInt64(pairs.count))) { $0.append($1.key); $0.append($1.value) }
        case .bool(let b): return Data([b ? 0xf5 : 0xf4])
        case .null: return Data([0xf6])
        }
    }

    private static func head(_ major: UInt8, _ n: UInt64) -> Data {
        let top = major << 5
        switch n {
        case 0..<24: return Data([top | UInt8(n)])
        case 24..<0x100: return Data([top | 24, UInt8(n)])
        case 0x100..<0x1_0000: return Data([top | 25, UInt8(n >> 8), UInt8(n & 0xff)])
        case 0x1_0000..<0x1_0000_0000: return Data([top | 26] + (0..<4).reversed().map { UInt8(n >> (UInt64($0) * 8) & 0xff) })
        default: return Data([top | 27] + (0..<8).reversed().map { UInt8(n >> (UInt64($0) * 8) & 0xff) })
        }
    }
}

// MARK: - Reading

public extension CBOR {
    /// Reads one value that must be the whole of `data`.
    static func decode(_ data: Data) throws -> CBOR {
        let (value, used) = try decodeFirst(data)
        guard used == data.count else { throw DecodeError.trailingBytes }
        return value
    }

    /// Reads the value at the start of `data` and says how many bytes it took.
    /// What a card sends is not trusted: every length is checked against what
    /// is actually there, and nesting is limited.
    static func decodeFirst(_ data: Data) throws -> (value: CBOR, length: Int) {
        var reader = Reader(bytes: [UInt8](data))
        let value = try reader.value(depth: 0)
        return (value, reader.position)
    }

    private struct Reader {
        let bytes: [UInt8]
        var position = 0

        mutating func byte() throws -> UInt8 {
            guard position < bytes.count else { throw DecodeError.truncated }
            defer { position += 1 }
            return bytes[position]
        }

        mutating func take(_ count: UInt64) throws -> ArraySlice<UInt8> {
            guard count <= UInt64(bytes.count - position) else { throw DecodeError.truncated }
            defer { position += Int(count) }
            return bytes[position..<(position + Int(count))]
        }

        mutating func argument(_ info: UInt8, first: UInt8) throws -> UInt64 {
            switch info {
            case 0..<24: return UInt64(info)
            case 24...27:
                var n: UInt64 = 0
                for _ in 0..<(1 << (info - 24)) { n = n << 8 | UInt64(try byte()) }
                return n
            default: throw DecodeError.unsupported(first)     // indefinite lengths and reserved values
            }
        }

        mutating func value(depth: Int) throws -> CBOR {
            guard depth < 16 else { throw DecodeError.tooDeep }
            let first = try byte()
            let major = first >> 5, info = first & 0x1f
            if major == 7 {
                switch first {
                case 0xf4: return .bool(false)
                case 0xf5: return .bool(true)
                case 0xf6: return .null
                default: throw DecodeError.unsupported(first)
                }
            }
            let n = try argument(info, first: first)
            switch major {
            case 0: return .unsigned(n)
            case 1:
                guard n <= UInt64(Int64.max) else { throw DecodeError.unsupported(first) }
                return .negative(-1 - Int64(n))
            case 2: return .bytes(Data(try take(n)))
            case 3:
                guard let text = String(bytes: try take(n), encoding: .utf8) else { throw DecodeError.badText }
                return .text(text)
            case 4:
                // Every element takes at least a byte, so a count beyond what is left is a lie.
                guard n <= UInt64(bytes.count - position) else { throw DecodeError.truncated }
                return .array(try (0..<n).map { _ in try value(depth: depth + 1) })
            case 5:
                guard n <= UInt64(bytes.count - position) / 2 else { throw DecodeError.truncated }
                return .map(try (0..<n).map { _ in CBORPair(try value(depth: depth + 1), try value(depth: depth + 1)) })
            default: throw DecodeError.unsupported(first)       // tags
            }
        }
    }
}
