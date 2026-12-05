// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
@testable import HIDHopHostKit

/// A FIDO2 card in software, speaking ISO 7816 and CTAP2 as a real one does:
/// command chaining in, GET RESPONSE out, the PIN protocols, and the "user
/// verified" flag only when a request carries a valid PIN proof.
///
/// It checks the helper's PIN proofs with its own copy of the arithmetic.
/// `PinProtocolTests` holds that arithmetic to values from another
/// implementation, so the two agreeing here means something.
final class SoftCard: CardTransport, CardSource {
    var pin: String?
    var pinProtocols = [2, 1]
    var options: [String: Bool] = ["rk": true, "up": true]
    var permissionTokens = true
    var present = true
    var retries = 8
    /// The model identifier the card puts in a new key's data, and whether it
    /// signs an attestation of its own ("packed") or answers "none".
    var aaguid = Data(count: 16)
    var packedAttestation = false
    /// What the card says about how it can be reached (getInfo 0x09), if anything.
    var transports: [String]? = nil
    private(set) var commands: [UInt8] = []
    private(set) var lastPinProtocol: Int?

    private var keys: [Data: (key: P256.Signing.PrivateKey, rpID: String, userID: Data)] = [:]
    private let agreement = P256.KeyAgreement.PrivateKey()
    private var token = Data()
    private var chained = Data()
    private var pending = Data()
    private var counter: UInt32 = 0

    // MARK: CardSource

    func status() async -> (reader: String?, card: Bool) { ("Soft reader", present) }

    func withCard<T>(_ body: (CardLink) async throws -> T) async throws -> T? {
        guard present else { return nil }
        let link = CardLink(self)
        try await link.select()
        return try await body(link)
    }

    // MARK: ISO 7816

    func transmit(_ apdu: Data) async throws -> Data {
        let a = [UInt8](apdu)
        guard a.count >= 4 else { return Data([0x67, 0x00]) }
        if a[1] == 0xC0 { return page() }                                   // GET RESPONSE
        var body = Data()
        if a.count > 5 { body = Data(a[5..<min(a.count, 5 + Int(a[4]))]) }
        if a[0] & 0x10 != 0 { chained.append(body); return Data([0x90, 0x00]) }
        let data = chained + body
        chained = Data()
        if a[1] == 0xA4 {
            return data == CardLink.fidoAID ? Data("FIDO_2_0".utf8) + Data([0x90, 0x00]) : Data([0x6A, 0x82])
        }
        guard a[0] & 0xEF == 0x80, a[1] == 0x10, let command = data.first else { return Data([0x6D, 0x00]) }
        commands.append(command)
        pending = ctap(command, Data(data.dropFirst()))
        return page()
    }

    private func page() -> Data {
        let part = Data(pending.prefix(200))
        pending = Data(pending.dropFirst(200))
        return part + (pending.isEmpty ? Data([0x90, 0x00]) : Data([0x61, UInt8(min(pending.count, 200))]))
    }

    // MARK: CTAP2

    private func ok(_ value: CBOR? = nil) -> Data { Data([0]) + (value?.encoded() ?? Data()) }

    private func ctap(_ command: UInt8, _ body: Data) -> Data {
        let request = body.isEmpty ? nil : try? CBOR.decode(body)
        switch command {
        case 0x04:
            var all = options
            all["clientPin"] = pin != nil
            if permissionTokens { all["pinUvAuthToken"] = true }
            var described: [CBORPair] = []
            if let transports { described.append(CBORPair(.int(9), .array(transports.map { .text($0) }))) }
            return ok(.map([
                CBORPair(.int(1), .array([.text("FIDO_2_0"), .text("FIDO_2_1")])), CBORPair(.int(3), .bytes(Data(count: 16))),
                CBORPair(.int(4), .map(all.map { CBORPair(.text($0.key), .bool($0.value)) })),
                CBORPair(.int(6), .array(pinProtocols.map { .int($0) })),
            ] + described))
        case 0x06: return clientPIN(request)
        case 0x01: return makeCredential(request)
        case 0x02: return getAssertion(request)
        default: return Data([0x01])
        }
    }

    private func secret(_ version: Int, peer: CBOR?) -> PinProtocol? {
        guard let key = try? AgreementKey.parse(peer),
              let z = try? agreement.sharedSecretFromKeyAgreement(with: key).withUnsafeBytes({ Data($0) }) else { return nil }
        return PinProtocol(version: version, sharedPoint: z)
    }

    private func clientPIN(_ request: CBOR?) -> Data {
        guard let version = request?[1]?.intValue, pinProtocols.contains(version), let sub = request?[2]?.intValue else { return Data([0x02]) }
        lastPinProtocol = version
        switch sub {
        case 1: return ok(.mapOf([.int(3): .int(retries)]))
        case 2: return ok(.mapOf([.int(1): AgreementKey.cose(agreement.publicKey)]))
        case 5, 9:
            if sub == 9, !permissionTokens { return Data([0x02]) }
            guard let pin else { return Data([0x35]) }
            guard retries > 0 else { return Data([0x32]) }
            guard let session = secret(version, peer: request?[3]), let sealed = request?[6]?.dataValue,
                  let offered = try? session.decrypt(sealed) else { return Data([0x02]) }
            guard offered == Data(SHA256.hash(data: Data(pin.utf8)).prefix(16)) else { retries -= 1; return Data([0x31]) }
            retries = 8
            token = Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
            guard let out = try? session.encrypt(token) else { return Data([0x7F]) }
            return ok(.mapOf([.int(2): .bytes(out)]))
        default: return Data([0x02])
        }
    }

    /// nil: no proof offered. true or false: whether the one offered is right.
    private func verified(_ param: CBOR?, _ version: CBOR?, hash: Data) -> Bool? {
        guard let param = param?.dataValue else { return nil }
        guard let version = version?.intValue, !token.isEmpty else { return false }
        return param == PinProtocol.authenticate(version: version, token: token, message: hash)
    }

    private func authData(rpID: String, verified: Bool, attested: (id: Data, key: P256.Signing.PublicKey)?) -> Data {
        counter += 1
        var d = Data(SHA256.hash(data: Data(rpID.utf8)))
        d.append(0x01 | (verified ? 0x04 : 0) | (attested != nil ? 0x40 : 0))
        d.append(contentsOf: withUnsafeBytes(of: counter.bigEndian) { Data($0) })
        if let attested {
            d.append(aaguid)
            d.append(contentsOf: [UInt8(attested.id.count >> 8), UInt8(attested.id.count & 0xff)])
            d.append(attested.id)
            let point = attested.key.x963Representation
            d.append(CBOR.mapOf([.int(1): .int(2), .int(3): .int(-7), .int(-1): .int(1),
                                 .int(-2): .bytes(Data(point[1..<33])), .int(-3): .bytes(Data(point[33..<65]))]).encoded())
        }
        return d
    }

    private func makeCredential(_ request: CBOR?) -> Data {
        guard let hash = request?[1]?.dataValue, let rpID = request?[2]?["id"]?.stringValue,
              let userID = request?[3]?["id"]?.dataValue else { return Data([0x14]) }
        let proof = verified(request?[8], request?[9], hash: hash)
        if proof == false { return Data([0x33]) }
        if pin != nil, proof == nil, options["makeCredUvNotRqd"] != true { return Data([0x36]) }
        for excluded in request?[5]?.arrayValue ?? [] {
            if let id = excluded["id"]?.dataValue, keys[id]?.rpID == rpID { return Data([0x19]) }
        }
        let key = P256.Signing.PrivateKey()
        let id = Data((0..<48).map { _ in UInt8.random(in: .min ... .max) })
        keys[id] = (key, rpID, userID)
        let statement: CBOR = packedAttestation ? .mapOf([.text("alg"): .int(-7), .text("sig"): .bytes(Data(repeating: 1, count: 70))]) : .map([])
        return ok(.mapOf([.int(1): .text(packedAttestation ? "packed" : "none"),
                          .int(2): .bytes(authData(rpID: rpID, verified: proof == true, attested: (id, key.publicKey))),
                          .int(3): statement]))
    }

    private func getAssertion(_ request: CBOR?) -> Data {
        guard let rpID = request?[1]?.stringValue, let hash = request?[2]?.dataValue else { return Data([0x14]) }
        let proof = verified(request?[6], request?[7], hash: hash)
        if proof == false { return Data([0x33]) }
        let offered = (request?[3]?.arrayValue ?? []).compactMap { $0["id"]?.dataValue }
        let candidates = offered.isEmpty ? Array(keys.keys) : offered
        guard let id = candidates.first(where: { keys[$0]?.rpID == rpID }), let entry = keys[id] else { return Data([0x2e]) }
        let data = authData(rpID: rpID, verified: proof == true, attested: nil)
        guard let signature = try? entry.key.signature(for: data + hash).derRepresentation else { return Data([0x7F]) }
        var reply: [CBORPair] = [CBORPair(.int(2), .bytes(data)), CBORPair(.int(3), .bytes(signature))]
        // Like many cards: the key's id is left out when exactly one was offered.
        if offered.count != 1 { reply.append(CBORPair(.int(1), .mapOf([.text("type"): .text("public-key"), .text("id"): .bytes(id)]))) }
        if offered.isEmpty { reply.append(CBORPair(.int(4), .mapOf([.text("id"): .bytes(entry.userID)]))) }
        return ok(.map(reply))
    }
}
