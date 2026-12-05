// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation

// Talking to a FIDO2 card: CTAP2 carried in ISO 7816 commands, which is how
// FIDO2 works over NFC and in a contact or contactless USB reader. The same
// code runs on the phone (Core NFC) and on a Mac (a USB reader), because the
// only thing that differs is how one command gets to the card.
//
// This is the client side of an open standard. It works with any FIDO2 card
// and has nothing in it for one maker's cards.

/// Carries one ISO 7816 command to the card and brings back its reply,
/// status bytes included.
public protocol CardTransport {
    func transmit(_ apdu: Data) async throws -> Data
}

public enum CardError: Error, Equatable {
    /// The card did not answer to the FIDO application.
    case notAFIDOCard
    /// An ISO 7816 status other than success.
    case cardStatus(UInt16)
    /// A CTAP2 error code from the card.
    case ctap(UInt8)
    case malformed(String)
    /// The card's signature did not verify.
    case badSignature

    public var message: String {
        switch self {
        case .notAFIDOCard: return "That card has no FIDO2 application on it."
        case .cardStatus(let sw): return String(format: "The card refused a command (status %04X).", sw)
        case .ctap(0x36), .ctap(0x33), .ctap(0x31):
            return "This card has a PIN set and wants it. This check does not enter PINs."
        case .ctap(0x27): return "The card declined the request."
        case .ctap(0x28): return "The card's key storage is full."
        case .ctap(0x2e): return "The card did not recognise the key it had just made."
        case .ctap(let code): return String(format: "The card answered with FIDO2 error 0x%02X.", code)
        case .malformed(let what): return "The card's answer could not be read (\(what))."
        case .badSignature: return "The card's signature did not check out."
        }
    }
}

/// One card, selected and ready for CTAP2 commands.
public struct CardLink {
    public static let fidoAID = Data([0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01])
    let transport: CardTransport

    public init(_ transport: CardTransport) { self.transport = transport }

    private func send(_ apdu: Data) async throws -> (Data, UInt16) {
        let reply = Data(try await transport.transmit(apdu))
        guard reply.count >= 2 else { throw CardError.malformed("no status") }
        return (Data(reply.dropLast(2)), UInt16(reply[reply.count - 2]) << 8 | UInt16(reply[reply.count - 1]))
    }

    /// One command, in short ISO 7816 commands: data over 250 bytes goes in
    /// chained blocks, and a long reply is collected with GET RESPONSE. Short
    /// commands with chaining are what every reader and card handles.
    func exchange(_ cla: UInt8, _ ins: UInt8, _ p1: UInt8, _ p2: UInt8, _ data: Data = Data()) async throws -> (Data, UInt16) {
        var rest = Data(data)
        while rest.count > 250 {
            let block = Data(rest.prefix(250))
            rest = Data(rest.dropFirst(250))
            let (_, status) = try await send(Data([cla | 0x10, ins, p1, p2, UInt8(block.count)]) + block)
            guard status == 0x9000 else { return (Data(), status) }
        }
        var apdu = Data([cla, ins, p1, p2])
        if !rest.isEmpty {
            apdu.append(UInt8(rest.count))
            apdu.append(rest)
        }
        apdu.append(0)
        var (reply, status) = try await send(apdu)
        var rounds = 0
        while status >> 8 == 0x61 {
            rounds += 1
            guard rounds < 64 else { throw CardError.malformed("reply never ends") }
            let (more, next) = try await send(Data([0x00, 0xC0, 0x00, 0x00, UInt8(status & 0xff)]))
            reply.append(more)
            status = next
        }
        return (reply, status)
    }

    /// Selects the FIDO application. Returns what the card calls itself
    /// ("U2F_V2" or "FIDO_2_0").
    @discardableResult
    public func select() async throws -> String {
        let (reply, status) = try await exchange(0x00, 0xA4, 0x04, 0x00, Self.fidoAID)
        guard status == 0x9000 else { throw CardError.notAFIDOCard }
        return String(decoding: reply, as: UTF8.self)
    }

    /// One CTAP2 command. A card that needs time answers "still working";
    /// the reply is then asked for again until it is ready.
    public func call(_ command: UInt8, _ parameters: CBOR? = nil) async throws -> CBOR? {
        var message = Data([command])
        if let parameters { message.append(parameters.encoded()) }
        var (reply, status) = try await exchange(0x80, 0x10, 0x80, 0x00, message)
        var waits = 0
        while status == 0x9100 {
            waits += 1
            guard waits < 200 else { throw CardError.malformed("card never finished") }
            (reply, status) = try await exchange(0x80, 0x11, 0x00, 0x00)
        }
        guard status == 0x9000 else { throw CardError.cardStatus(status) }
        guard let code = reply.first else { throw CardError.malformed("empty reply") }
        guard code == 0 else { throw CardError.ctap(code) }
        let body = Data(reply.dropFirst())
        do { return body.isEmpty ? nil : try CBOR.decode(body) } catch { throw CardError.malformed("bad encoding") }
    }
}

// MARK: - What a card says about itself

public struct AuthenticatorInfo: Equatable {
    public var versions: [String] = []
    public var extensions: [String] = []
    public var aaguid = Data()
    public var options: [String: Bool] = [:]
    /// Free slots for passkeys kept on the card, when the card reports it.
    public var freePasskeySlots: Int?

    /// Whether a PIN is set: nil when the card has no PIN feature at all.
    public var pinIsSet: Bool? { options["clientPin"] }
    public var supportsFIDO2: Bool { versions.contains { $0.hasPrefix("FIDO_2") } }

    /// The model identifier, in the usual 8-4-4-4-12 form.
    public var aaguidText: String {
        guard aaguid.count == 16 else { return "" }
        let hex = aaguid.map { String(format: "%02x", $0) }.joined()
        let cuts = [8, 12, 16, 20]
        return hex.enumerated().map { cuts.contains($0.offset) ? "-\($0.element)" : "\($0.element)" }.joined()
    }

    init(_ map: CBOR) {
        versions = map[1]?.arrayValue?.compactMap(\.stringValue) ?? []
        extensions = map[2]?.arrayValue?.compactMap(\.stringValue) ?? []
        aaguid = map[3]?.dataValue ?? Data()
        if case .map(let pairs)? = map[4] {
            for pair in pairs { if let name = pair.key.stringValue, let on = pair.value.boolValue { options[name] = on } }
        }
        freePasskeySlots = map[0x14]?.intValue
    }
}

/// The signed statement a card returns with a new key or a signature.
public struct AuthenticatorData: Equatable {
    public var rpIDHash: Data
    public var flags: UInt8
    public var signCount: UInt32
    public var credentialID: Data?
    /// The new key's public half, as an uncompressed P-256 point.
    public var publicKey: Data?

    public var userPresent: Bool { flags & 0x01 != 0 }
    public var userVerified: Bool { flags & 0x04 != 0 }

    public init(_ raw: Data) throws {
        let d = [UInt8](raw)
        guard d.count >= 37 else { throw CardError.malformed("short authenticator data") }
        rpIDHash = Data(d[0..<32])
        flags = d[32]
        signCount = d[33..<37].reduce(0) { $0 << 8 | UInt32($1) }
        guard flags & 0x40 != 0 else { return }
        guard d.count >= 55 else { throw CardError.malformed("short credential data") }
        let length = Int(d[53]) << 8 | Int(d[54])
        guard d.count >= 55 + length else { throw CardError.malformed("short credential id") }
        credentialID = Data(d[55..<(55 + length)])
        guard let (key, _) = try? CBOR.decodeFirst(Data(d[(55 + length)...])),
              key[1]?.intValue == 2, key[3]?.intValue == -7, key[-1]?.intValue == 1,
              let x = key[-2]?.dataValue, let y = key[-3]?.dataValue, x.count == 32, y.count == 32 else {
            throw CardError.malformed("not a P-256 key")
        }
        publicKey = Data([0x04]) + x + y
    }
}

public extension CardLink {
    func getInfo() async throws -> AuthenticatorInfo {
        guard let map = try await call(0x04) else { throw CardError.malformed("no description") }
        return AuthenticatorInfo(map)
    }

    /// Asks the card for a new key for `rpID`. The key is not kept on the
    /// card as a passkey: the card hands back a key handle instead, so
    /// nothing is used up.
    func makeCredential(clientDataHash: Data, rpID: String, rpName: String, userID: Data, userName: String)
        async throws -> (raw: Data, parsed: AuthenticatorData, format: String) {
        let parameters = CBOR.mapOf([
            .int(1): .bytes(clientDataHash),
            .int(2): .mapOf([.text("id"): .text(rpID), .text("name"): .text(rpName)]),
            .int(3): .mapOf([.text("id"): .bytes(userID), .text("name"): .text(userName)]),
            .int(4): .array([.mapOf([.text("type"): .text("public-key"), .text("alg"): .int(-7)])]),
        ])
        guard let reply = try await call(0x01, parameters), let raw = reply[2]?.dataValue else {
            throw CardError.malformed("no new key in the reply")
        }
        return (raw, try AuthenticatorData(raw), reply[1]?.stringValue ?? "")
    }

    /// Asks the card to sign `clientDataHash` with the key behind `credentialID`.
    func getAssertion(rpID: String, clientDataHash: Data, credentialID: Data)
        async throws -> (raw: Data, parsed: AuthenticatorData, signature: Data) {
        let parameters = CBOR.mapOf([
            .int(1): .text(rpID),
            .int(2): .bytes(clientDataHash),
            .int(3): .array([.mapOf([.text("type"): .text("public-key"), .text("id"): .bytes(credentialID)])]),
        ])
        guard let reply = try await call(0x02, parameters), let raw = reply[2]?.dataValue,
              let signature = reply[3]?.dataValue else { throw CardError.malformed("no signature in the reply") }
        return (raw, try AuthenticatorData(raw), signature)
    }
}

// MARK: - The check

/// Proves a card works as a FIDO2 security key, the way a website would use
/// it, with nothing but the card and this code:
///
/// 1. find the FIDO application and read what the card says it is;
/// 2. have it make a key for a made-up site;
/// 3. have it sign a fresh random challenge with that key;
/// 4. verify the signature here, against the public key from step 2.
///
/// A card that passes holds a private key that never left it and can prove
/// so on demand, which is all a sign-in asks of a security key. The made-up
/// site's key is not stored on the card, so the check can be run any number
/// of times.
public enum CardCheck {
    public static let rpID = "hidhop-card-check.example"

    public enum Step: Equatable {
        case found(String)
        case described(AuthenticatorInfo)
        case madeKey(handleLength: Int, attestation: String)
        case signed(signCount: UInt32, userVerified: Bool)
        case verified
    }

    public static func run(_ transport: CardTransport, progress: (Step) async -> Void = { _ in }) async throws {
        let card = CardLink(transport)
        await progress(.found(try await card.select()))
        let info = try await card.getInfo()
        await progress(.described(info))
        guard info.supportsFIDO2 else { throw CardError.notAFIDOCard }

        let registration = try await card.makeCredential(
            clientDataHash: random(32), rpID: rpID, rpName: "HID-HOP card check", userID: random(16), userName: "card-check")
        guard let handle = registration.parsed.credentialID, let publicKey = registration.parsed.publicKey else {
            throw CardError.malformed("no key in the reply")
        }
        guard registration.parsed.rpIDHash == Data(SHA256.hash(data: Data(rpID.utf8))) else {
            throw CardError.malformed("key made for another site")
        }
        await progress(.madeKey(handleLength: handle.count, attestation: registration.format))

        let challenge = random(32)
        let assertion = try await card.getAssertion(rpID: rpID, clientDataHash: challenge, credentialID: handle)
        await progress(.signed(signCount: assertion.parsed.signCount, userVerified: assertion.parsed.userVerified))

        try verify(signature: assertion.signature, authenticatorData: assertion.raw, clientDataHash: challenge,
                   publicKey: publicKey, rpID: rpID)
        await progress(.verified)
    }

    /// What a website's server checks: the signature is over the card's
    /// statement and the challenge, the statement is for this site, and the
    /// card says a person was present.
    public static func verify(signature: Data, authenticatorData: Data, clientDataHash: Data, publicKey: Data, rpID: String) throws {
        let parsed = try AuthenticatorData(authenticatorData)
        guard parsed.rpIDHash == Data(SHA256.hash(data: Data(rpID.utf8))), parsed.userPresent,
              let key = try? P256.Signing.PublicKey(x963Representation: publicKey),
              let der = try? P256.Signing.ECDSASignature(derRepresentation: signature),
              key.isValidSignature(der, for: authenticatorData + clientDataHash) else { throw CardError.badSignature }
    }

    private static func random(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }
}
