// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import CommonCrypto
import CryptoKit
import Foundation

/// The two ways CTAP2 protects a PIN on its way to an authenticator
/// ("PIN/UV auth protocol" one and two). Both start from a P-256 key
/// agreement with the card; they differ in how keys are derived from it, in
/// how values are encrypted, and in the length of the proof sent with a
/// request.
///
/// The PIN itself never crosses the reader in the clear, and neither does
/// the token the card hands back in exchange for it.
public struct PinProtocol {
    public let version: Int
    let hmacKey: Data
    let aesKey: Data

    /// - Parameter sharedPoint: the x coordinate of the agreed point, 32 bytes.
    public init?(version: Int, sharedPoint z: Data) {
        guard z.count == 32 else { return nil }
        self.version = version
        switch version {
        case 1:
            let key = Data(SHA256.hash(data: z))
            hmacKey = key
            aesKey = key
        case 2:
            let salt = Data(count: 32)
            func derive(_ info: String) -> Data {
                HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: z), salt: salt, info: Data(info.utf8),
                                       outputByteCount: 32).withUnsafeBytes { Data($0) }
            }
            hmacKey = derive("CTAP2 HMAC key")
            aesKey = derive("CTAP2 AES key")
        default:
            return nil
        }
    }

    /// Encrypts a whole number of 16-byte blocks.
    public func encrypt(_ plaintext: Data, iv fixedIV: Data? = nil) throws -> Data {
        if version == 1 { return try Self.cbc(plaintext, key: aesKey, iv: Data(count: 16), encrypt: true) }
        let iv = fixedIV ?? Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        return iv + (try Self.cbc(plaintext, key: aesKey, iv: iv, encrypt: true))
    }

    public func decrypt(_ ciphertext: Data) throws -> Data {
        if version == 1 { return try Self.cbc(ciphertext, key: aesKey, iv: Data(count: 16), encrypt: false) }
        guard ciphertext.count >= 32 else { throw CardError.malformed("short encrypted value") }
        return try Self.cbc(Data(ciphertext.dropFirst(16)), key: aesKey, iv: Data(ciphertext.prefix(16)), encrypt: false)
    }

    /// The proof that goes with a request: an HMAC under the token the card
    /// issued, over what is being asked. Protocol one sends half of it.
    public static func authenticate(version: Int, token: Data, message: Data) -> Data {
        let mac = Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: token)))
        return version == 1 ? Data(mac.prefix(16)) : mac
    }

    /// AES-256 in CBC mode with no padding, which is what both protocols use.
    private static func cbc(_ input: Data, key: Data, iv: Data, encrypt: Bool) throws -> Data {
        guard input.count % kCCBlockSizeAES128 == 0, !input.isEmpty, key.count == kCCKeySizeAES256, iv.count == 16 else {
            throw CardError.malformed("bad block length")
        }
        var out = Data(count: input.count)
        var moved = 0
        let status = out.withUnsafeMutableBytes { outBytes in
            input.withUnsafeBytes { inBytes in
                key.withUnsafeBytes { keyBytes in
                    iv.withUnsafeBytes { ivBytes in
                        CCCrypt(CCOperation(encrypt ? kCCEncrypt : kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), 0,
                                keyBytes.baseAddress, key.count, ivBytes.baseAddress,
                                inBytes.baseAddress, input.count, outBytes.baseAddress, input.count, &moved)
                    }
                }
            }
        }
        guard status == kCCSuccess, moved == input.count else { throw CardError.malformed("cipher failed") }
        return out
    }
}

/// A P-256 public key in the form CTAP2 exchanges for key agreement.
enum AgreementKey {
    static func cose(_ key: P256.KeyAgreement.PublicKey) -> CBOR {
        let point = key.x963Representation          // 0x04, x, y
        return .mapOf([.int(1): .int(2), .int(3): .int(-25), .int(-1): .int(1),
                       .int(-2): .bytes(Data(point[1..<33])), .int(-3): .bytes(Data(point[33..<65]))])
    }

    static func parse(_ cose: CBOR?) throws -> P256.KeyAgreement.PublicKey {
        guard let cose, let x = cose[-2]?.dataValue, let y = cose[-3]?.dataValue, x.count == 32, y.count == 32,
              let key = try? P256.KeyAgreement.PublicKey(x963Representation: Data([0x04]) + x + y) else {
            throw CardError.malformed("no agreement key")
        }
        return key
    }
}
