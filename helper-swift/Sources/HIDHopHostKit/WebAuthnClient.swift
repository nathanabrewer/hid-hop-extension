// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
@_exported import HIDHopCard

func b64u(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func unb64u(_ text: String) -> Data? {
    var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    s += String(repeating: "=", count: (4 - s.count % 4) % 4)
    return Data(base64Encoded: s)
}

/// How a request ends when it does not end in a credential.
public enum ClientOutcome: Error, Equatable {
    /// The card wants its PIN. `wrong` when one was given and the card
    /// refused it; `retries`, the tries the card has left, when it says.
    case needPin(wrong: Bool, retries: Int? = nil)
    /// Let the browser's own sign-in take over (Touch ID, a USB key).
    case fallback(String)
    /// The site gets a DOMException of this name.
    case failed(name: String, message: String, hint: String? = nil)
}

/// Which site a page may ask a credential for.
public enum RelyingParty {
    /// The page's host, from an origin Chrome reported. Only https, or http
    /// on localhost, as WebAuthn itself requires.
    public static func host(ofOrigin origin: String) -> String? {
        guard let url = URLComponents(string: origin), let scheme = url.scheme, let rawHost = url.host,
              let host = Punycode.asciiHost(rawHost), !host.isEmpty else { return nil }
        let local = host == "localhost" || host.hasSuffix(".localhost")
        guard scheme == "https" || (scheme == "http" && local) else { return nil }
        return host
    }

    /// WebAuthn's rule (HTML's "is a registrable domain suffix of or is equal
    /// to"): the relying party is the page's own host, or a parent of it that
    /// is still at or below the page's own site. `dev.example.com` may ask
    /// for `example.com`; a page on `someone.github.io` may not ask for
    /// `github.io`, and a page on `x.members.linode.com` may not ask for
    /// `linode.com`, because `members.linode.com` is a registry of its own.
    /// A page on an IP address has no relying party. Without the registry
    /// list, only the exact host passes.
    public static func allows(rpID: String, host: String, list: PublicSuffixList = .shared) -> Bool {
        // Browsers refuse WebAuthn on an address: it is not a domain.
        if isAddress(host) { return false }
        if rpID == host { return !rpID.isEmpty }
        guard !rpID.isEmpty, !isAddress(host), host.hasSuffix("." + rpID), !list.isEmpty,
              let site = list.registrableDomain(of: host) else { return false }
        return rpID == site || rpID.hasSuffix("." + site)
    }

    /// An IP address rather than a name: IPv6 (it has a colon), or a last
    /// label that is a number, which a URL parser reads as IPv4.
    static func isAddress(_ host: String) -> Bool {
        if host.contains(":") || host.hasPrefix("[") { return true }
        guard let last = host.split(separator: ".").last else { return false }
        return last.allSatisfy { $0.isASCII && $0.isNumber } || last.lowercased().hasPrefix("0x")
    }
}

/// What a browser does for one WebAuthn call, done here for a card: checks
/// the site, builds the client data, gets the card's PIN token when the
/// request needs the user verified, and runs the CTAP2 command.
public struct WebAuthnClient {
    let card: CardLink
    let origin: String
    let pin: String?

    public init(card: CardLink, origin: String, pin: String?) {
        self.card = card
        self.origin = origin
        self.pin = pin
    }

    struct Info {
        var options: [String: Bool] = [:]
        var pinProtocols: [Int] = []
        var fido2 = false
        /// How the card says it can be reached, in WebAuthn's words.
        var transports: [String] = []
        var pinIsSet: Bool { options["clientPin"] == true }
    }

    static let knownTransports: Set<String> = ["usb", "nfc", "ble", "smart-card", "hybrid", "internal"]

    func info() async throws -> Info {
        guard let map = try await card.call(0x04) else { throw CardError.malformed("no description") }
        var info = Info()
        info.fido2 = (map[1]?.arrayValue ?? []).contains { $0.stringValue?.hasPrefix("FIDO_2") == true }
        if case .map(let pairs)? = map[4] {
            for pair in pairs { if let name = pair.key.stringValue, let on = pair.value.boolValue { info.options[name] = on } }
        }
        info.pinProtocols = (map[6]?.arrayValue ?? []).compactMap(\.intValue)
        info.transports = (map[9]?.arrayValue ?? []).compactMap(\.stringValue).filter(Self.knownTransports.contains)
        return info
    }

    // MARK: Shared steps

    private func rpID(_ asked: String?) throws -> String {
        guard let host = RelyingParty.host(ofOrigin: origin) else {
            throw ClientOutcome.failed(name: "SecurityError", message: "This page's address cannot use a security key.")
        }
        let id = asked ?? host
        guard RelyingParty.allows(rpID: id, host: host) else {
            throw ClientOutcome.failed(name: "SecurityError", message: "This page may not sign in as \(id).")
        }
        return id
    }

    private func clientData(type: String, challenge: String) throws -> Data {
        guard let raw = unb64u(challenge), !raw.isEmpty else {
            throw ClientOutcome.failed(name: "TypeError", message: "The site sent no challenge.")
        }
        // Written out by hand so the bytes that are hashed are exactly the
        // bytes handed back; only the origin needs escaping.
        let quoted = String(decoding: try JSONSerialization.data(withJSONObject: origin, options: [.fragmentsAllowed, .withoutEscapingSlashes]),
                            as: UTF8.self)
        return Data("{\"type\":\"\(type)\",\"challenge\":\"\(b64u(raw))\",\"origin\":\(quoted),\"crossOrigin\":false}".utf8)
    }

    private static func descriptors(_ list: Any?) -> [CBOR] {
        (list as? [[String: Any]] ?? []).compactMap { entry in
            guard let id = (entry["id"] as? String).flatMap(unb64u) else { return nil }
            return .mapOf([.text("type"): .text("public-key"), .text("id"): .bytes(id)])
        }
    }

    /// Exchanges the PIN for a token that proves, for this one request, that
    /// whoever is at the reader knows it. Protocol two when the card offers
    /// it, otherwise one.
    private func pinToken(_ pin: String, info: Info, permissions: Int, rpID: String) async throws -> (token: Data, version: Int) {
        let offered = info.pinProtocols.isEmpty ? [1] : info.pinProtocols
        let versions = [2, 1].filter(offered.contains)
        guard !versions.isEmpty else {
            throw ClientOutcome.failed(name: "NotAllowedError", message: "This card protects its PIN in a way this helper does not know.")
        }
        var lastError: Error = CardError.malformed("no PIN protocol")
        for version in versions {
            do {
                return (try await pinToken(pin, version: version, info: info, permissions: permissions, rpID: rpID), version)
            } catch CardError.ctap(let code) where [0x01, 0x02, 0x14].contains(code) && version != versions.last {
                lastError = CardError.ctap(code)      // the card does not really speak this one; try the next
            }
        }
        throw lastError
    }

    private func pinToken(_ pin: String, version: Int, info: Info, permissions: Int, rpID: String) async throws -> Data {
        let agreement = try await card.call(0x06, .mapOf([.int(1): .int(version), .int(2): .int(2)]))
        let cardKey = try AgreementKey.parse(agreement?[1])
        let ours = P256.KeyAgreement.PrivateKey()
        let z = try ours.sharedSecretFromKeyAgreement(with: cardKey).withUnsafeBytes { Data($0) }
        guard let pinProtocol = PinProtocol(version: version, sharedPoint: z) else { throw CardError.malformed("key agreement") }
        let pinHash = Data(SHA256.hash(data: Data(pin.precomposedStringWithCanonicalMapping.utf8)).prefix(16))
        var request: [CBORPair] = [
            CBORPair(.int(1), .int(version)),
            CBORPair(.int(3), AgreementKey.cose(ours.publicKey)),
            CBORPair(.int(6), .bytes(try pinProtocol.encrypt(pinHash))),
        ]
        if info.options["pinUvAuthToken"] == true {
            // A token good for this kind of request on this site only.
            request += [CBORPair(.int(2), .int(9)), CBORPair(.int(9), .int(permissions)), CBORPair(.int(10), .text(rpID))]
        } else {
            request.append(CBORPair(.int(2), .int(5)))
        }
        guard let sealed = try await card.call(0x06, .map(request))?[2]?.dataValue else { throw CardError.malformed("no PIN token") }
        return try pinProtocol.decrypt(sealed)
    }

    /// Turns the card's refusals into what the person at the reader, or the
    /// site, should be told.
    private func explain(_ error: Error, creating: Bool) -> Error {
        guard case CardError.ctap(let code) = error else { return error }
        switch code {
        case 0x31: return ClientOutcome.needPin(wrong: true)
        case 0x36, 0x33: return ClientOutcome.needPin(wrong: false)
        case 0x32: return ClientOutcome.failed(name: "NotAllowedError", message: "This card's PIN is blocked after too many wrong tries. The card has to be reset before it can be used with a PIN.")
        case 0x34: return ClientOutcome.failed(name: "NotAllowedError", message: "Too many wrong PINs. Take the card off the reader, put it back, and try again.")
        case 0x35: return Self.noPinSet
        case 0x19: return ClientOutcome.failed(name: "InvalidStateError", message: "This card is already registered for this account.")
        case 0x2e: return creating ? error : ClientOutcome.fallback("no credential for this site on the card")
        case 0x28: return ClientOutcome.failed(name: "NotAllowedError", message: "This card's key storage is full.")
        case 0x26: return ClientOutcome.failed(name: "NotSupportedError", message: "This card cannot make the kind of key this site asks for.")
        default: return error
        }
    }

    static let noPinSet = ClientOutcome.failed(
        name: "NotAllowedError", message: "This site requires a card PIN, and this card has none set. Set a PIN on the card, then try again.",
        hint: "set_pin")

    /// The PIN proof for a request, or nil when the request goes without one.
    private func proof(needed: Bool, info: Info, permissions: Int, rpID: String, clientDataHash: Data) async throws -> (param: Data, version: Int)? {
        guard needed else { return nil }
        guard info.pinIsSet else { throw Self.noPinSet }
        guard let pin, !pin.isEmpty else { throw ClientOutcome.needPin(wrong: false) }
        let (token, version) = try await pinToken(pin, info: info, permissions: permissions, rpID: rpID)
        return (PinProtocol.authenticate(version: version, token: token, message: clientDataHash), version)
    }

    // MARK: Create

    public func create(_ options: [String: Any]) async throws -> [String: Any] {
        do { return try await makeCredential(options) } catch { throw await withRetries(explain(error, creating: true)) }
    }

    /// A request for the PIN says how many tries the card has left, asked
    /// while the card is still held, so the person sees it before typing.
    private func withRetries(_ error: Error) async -> Error {
        guard case ClientOutcome.needPin(let wrong, nil) = error else { return error }
        for version in [2, 1] {
            if let left = (try? await card.call(0x06, .mapOf([.int(1): .int(version), .int(2): .int(1)])))?[3]?.intValue {
                return ClientOutcome.needPin(wrong: wrong, retries: left)
            }
        }
        return error
    }

    private func makeCredential(_ options: [String: Any]) async throws -> [String: Any] {
        let rp = options["rp"] as? [String: Any] ?? [:]
        let user = options["user"] as? [String: Any] ?? [:]
        let id = try rpID(rp["id"] as? String)
        guard let userID = (user["id"] as? String).flatMap(unb64u), let challenge = options["challenge"] as? String else {
            throw ClientOutcome.failed(name: "TypeError", message: "The site's request is incomplete.")
        }
        // WebAuthn's limit, which browsers apply: a user handle of 1 to 64 bytes.
        guard (1...64).contains(userID.count) else {
            throw ClientOutcome.failed(name: "TypeError", message: "The site's account ID is not between 1 and 64 bytes.")
        }
        // The helper doesn't set a key's protection level on the card. A site
        // that insists on one gets the browser, which may have a key that can.
        let extensions = options["extensions"] as? [String: Any] ?? [:]
        if extensions["enforceCredentialProtectionPolicy"] as? Bool == true,
           let policy = extensions["credentialProtectionPolicy"] as? String, policy != "userVerificationOptional" {
            throw ClientOutcome.fallback("the site requires a key protection level this helper does not set")
        }
        let clientData = try clientData(type: "webauthn.create", challenge: challenge)
        let hash = Data(SHA256.hash(data: clientData))
        let info = try await info()
        guard info.fido2 else { throw ClientOutcome.fallback("this card does not speak FIDO2") }

        let selection = options["authenticatorSelection"] as? [String: Any] ?? [:]
        let verification = selection["userVerification"] as? String ?? "preferred"
        let residentKey = selection["residentKey"] as? String ?? ((selection["requireResidentKey"] as? Bool == true) ? "required" : "discouraged")
        let keepOnCard = residentKey == "required" || (residentKey == "preferred" && info.options["rk"] == true)
        // A card with a PIN set asks for it before it makes a key, unless it
        // says a plain key needs none.
        let needsPin = verification == "required"
            || (info.pinIsSet && (verification == "preferred" || keepOnCard || info.options["makeCredUvNotRqd"] != true))
        let proof = try await proof(needed: needsPin, info: info, permissions: 0x01, rpID: id, clientDataHash: hash)

        var algorithms: [CBOR] = (options["pubKeyCredParams"] as? [[String: Any]] ?? []).compactMap { p in
            guard p["type"] as? String == "public-key", let alg = p["alg"] as? Int else { return nil }
            return .mapOf([.text("type"): .text("public-key"), .text("alg"): .int(alg)])
        }
        if algorithms.isEmpty { algorithms = [.mapOf([.text("type"): .text("public-key"), .text("alg"): .int(-7)])] }

        var rpMap = [CBORPair(.text("id"), .text(id))]
        if let name = rp["name"] as? String { rpMap.append(CBORPair(.text("name"), .text(name))) }
        var userMap = [CBORPair(.text("id"), .bytes(userID))]
        if let name = user["name"] as? String { userMap.append(CBORPair(.text("name"), .text(name))) }
        if let name = user["displayName"] as? String { userMap.append(CBORPair(.text("displayName"), .text(name))) }

        var request: [CBORPair] = [
            CBORPair(.int(1), .bytes(hash)), CBORPair(.int(2), .map(rpMap)), CBORPair(.int(3), .map(userMap)),
            CBORPair(.int(4), .array(algorithms)),
        ]
        let excluded = Self.descriptors(options["excludeCredentials"])
        if !excluded.isEmpty { request.append(CBORPair(.int(5), .array(excluded))) }
        if keepOnCard { request.append(CBORPair(.int(7), .mapOf([.text("rk"): .bool(true)]))) }
        if let proof { request += [CBORPair(.int(8), .bytes(proof.param)), CBORPair(.int(9), .int(proof.version))] }

        guard let reply = try await card.call(0x01, .map(request)), let authData = reply[2]?.dataValue,
              authData.count >= 55 else { throw CardError.malformed("no new key in the reply") }
        let flags = authData[authData.startIndex + 32]
        guard Data(authData.prefix(32)) == Data(SHA256.hash(data: Data(id.utf8))) else { throw CardError.malformed("key made for another site") }
        if verification == "required", flags & 0x04 == 0 {
            throw ClientOutcome.failed(name: "NotAllowedError", message: "The card did not confirm the PIN.")
        }
        let idLength = Int(authData[authData.startIndex + 53]) << 8 | Int(authData[authData.startIndex + 54])
        guard flags & 0x40 != 0, authData.count >= 55 + idLength else { throw CardError.malformed("no key id in the reply") }
        let credentialID = Data(authData[(authData.startIndex + 55)..<(authData.startIndex + 55 + idLength)])

        // The card's attestation says which model it is, and on some cards
        // carries a value that is the same at every site. A site learns it
        // only when it asks ("direct" or "indirect", which the confirmation
        // window tells the person before they choose). Otherwise the answer
        // is "none" with the model's identifier zeroed, as browsers make it.
        // Nothing the site checks is lost: the key and the flags are the card's.
        let attested = ["direct", "indirect"].contains(options["attestation"] as? String ?? "none")
        var shared = Data(authData)
        if !attested { shared.replaceSubrange(37..<53, with: Data(count: 16)) }
        let attestation = (attested
            ? CBOR.mapOf([.text("fmt"): .text(reply[1]?.stringValue ?? "none"), .text("attStmt"): reply[3] ?? .map([]),
                          .text("authData"): .bytes(shared)])
            : CBOR.mapOf([.text("fmt"): .text("none"), .text("attStmt"): .map([]), .text("authData"): .bytes(shared)])).encoded()

        // What getPublicKey() and its neighbours return on the page, which it
        // could not work out from the JSON without reading CBOR.
        var extra: [String: Any] = ["publicKey": NSNull(), "publicKeyAlgorithm": NSNull(), "authenticatorData": b64u(shared)]
        if let (key, _) = try? CBOR.decodeFirst(Data(authData.dropFirst(55 + idLength))) {
            if let alg = key[3]?.intValue { extra["publicKeyAlgorithm"] = alg }
            if key[1]?.intValue == 2, key[-1]?.intValue == 1, let x = key[-2]?.dataValue, let y = key[-3]?.dataValue,
               let p256 = try? P256.Signing.PublicKey(x963Representation: Data([0x04]) + x + y) {
                extra["publicKey"] = b64u(p256.derRepresentation)
            }
        }
        return [
            "id": b64u(credentialID), "rawId": b64u(credentialID), "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": ["clientDataJSON": b64u(clientData), "attestationObject": b64u(attestation),
                         "transports": info.transports.isEmpty ? ["nfc"] : info.transports],
            "clientExtensionResults": [String: Any](),
            "extra": extra,
        ]
    }

    // MARK: Get

    public func get(_ options: [String: Any]) async throws -> [String: Any] {
        do { return try await getAssertion(options) } catch { throw await withRetries(explain(error, creating: false)) }
    }

    private func getAssertion(_ options: [String: Any]) async throws -> [String: Any] {
        let id = try rpID(options["rpId"] as? String)
        guard let challenge = options["challenge"] as? String else {
            throw ClientOutcome.failed(name: "TypeError", message: "The site's request is incomplete.")
        }
        let clientData = try clientData(type: "webauthn.get", challenge: challenge)
        let hash = Data(SHA256.hash(data: clientData))
        let info = try await info()
        guard info.fido2 else { throw ClientOutcome.fallback("this card does not speak FIDO2") }

        let verification = options["userVerification"] as? String ?? "preferred"
        let needsPin = verification == "required" || (verification == "preferred" && info.pinIsSet)
        let proof = try await proof(needed: needsPin, info: info, permissions: 0x02, rpID: id, clientDataHash: hash)
        let allowed = Self.descriptors(options["allowCredentials"])

        func ask(_ list: [CBOR]) async throws -> CBOR {
            var request: [CBORPair] = [CBORPair(.int(1), .text(id)), CBORPair(.int(2), .bytes(hash))]
            if !list.isEmpty { request.append(CBORPair(.int(3), .array(list))) }
            if let proof { request += [CBORPair(.int(6), .bytes(proof.param)), CBORPair(.int(7), .int(proof.version))] }
            guard let reply = try await card.call(0x02, .map(request)) else { throw CardError.malformed("no signature in the reply") }
            return reply
        }

        var reply: CBOR
        var used = allowed
        do {
            reply = try await ask(allowed)
        } catch CardError.ctap(let code) where allowed.count > 1 && ![0x31, 0x32, 0x33, 0x34, 0x35, 0x36].contains(code) {
            // A list longer than the card takes at once, or one holding a key
            // id of a size it refuses: offer the keys one at a time.
            var found: CBOR?
            for one in allowed {
                if let got = try? await ask([one]) { found = got; used = [one]; break }
            }
            guard let found else { throw CardError.ctap(0x2e) }
            reply = found
        }
        guard let authData = reply[2]?.dataValue, authData.count >= 37, let signature = reply[3]?.dataValue else {
            throw CardError.malformed("no signature in the reply")
        }
        guard Data(authData.prefix(32)) == Data(SHA256.hash(data: Data(id.utf8))) else { throw CardError.malformed("signed for another site") }
        if verification == "required", authData[authData.startIndex + 32] & 0x04 == 0 {
            throw ClientOutcome.failed(name: "NotAllowedError", message: "The card did not confirm the PIN.")
        }
        // A card may leave the key's id out when it was offered exactly one.
        guard let credentialID = reply[1]?["id"]?.dataValue ?? (used.count == 1 ? used[0]["id"]?.dataValue : nil) else {
            throw CardError.malformed("the card did not say which key signed")
        }
        return [
            "id": b64u(credentialID), "rawId": b64u(credentialID), "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": [
                "clientDataJSON": b64u(clientData), "authenticatorData": b64u(authData), "signature": b64u(signature),
                "userHandle": (reply[4]?["id"]?.dataValue).map { b64u($0) as Any } ?? NSNull(),
            ] as [String: Any],
            "clientExtensionResults": [String: Any](),
        ]
    }
}
