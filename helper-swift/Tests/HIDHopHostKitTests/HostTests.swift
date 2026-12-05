// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import XCTest
@testable import HIDHopHostKit

private func hex(_ s: String) -> Data {
    var d = Data(); var i = s.startIndex
    while i < s.endIndex { let j = s.index(i, offsetBy: 2); d.append(UInt8(s[i..<j], radix: 16)!); i = j }
    return d
}

/// Values computed with python-fido2 2.0.0 (`fido2.ctap2.pin`) for the same
/// inputs, so the PIN arithmetic is held to an implementation that is used
/// with real authenticators and was not written here.
final class PinProtocolTests: XCTestCase {
    let z = Data(0..<32)
    let message = hex("108a9107a11167c1d1090f07d6fd7dbf37f8cd8ad88a90fc1b3bc067c120fd23")
    let pinHash = hex("03ac674216f3e15c761ee1a5e255f067")

    func testProtocolOne() throws {
        let p = try XCTUnwrap(PinProtocol(version: 1, sharedPoint: z))
        XCTAssertEqual(p.aesKey, hex("630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"))
        XCTAssertEqual(try p.encrypt(pinHash), hex("fe1c3681856425d10cb890b845e05b06"))
        XCTAssertEqual(try p.decrypt(hex("fe1c3681856425d10cb890b845e05b06")), pinHash)
        XCTAssertEqual(PinProtocol.authenticate(version: 1, token: Data(100..<116), message: message), hex("71542fbb10d46dbfc4a9de1680fdd407"))
    }

    func testProtocolTwo() throws {
        let p = try XCTUnwrap(PinProtocol(version: 2, sharedPoint: z))
        XCTAssertEqual(p.hmacKey + p.aesKey, hex("a689b3b92a6ebab91192408da9c4f05c674a2bc5f938d613077716c719a8df390f6ff2ef211829c11638ef2893ea02edf195658c0572393e7680d93bc2b58d44"))
        let theirs = hex("a4720071b895c9ab9b4fbec7643a0faa12f949f39835d36f62082b3352754a76")
        XCTAssertEqual(try p.decrypt(theirs), pinHash)
        XCTAssertEqual(try p.encrypt(pinHash, iv: Data(theirs.prefix(16))), theirs)
        XCTAssertNotEqual(try p.encrypt(pinHash), try p.encrypt(pinHash), "a fresh IV each time")
        XCTAssertEqual(PinProtocol.authenticate(version: 2, token: Data(100..<132), message: message),
                       hex("5033bf252a9480a3465d7d4974367be0ecf09c032f718eb0fedd46072a591134"))
    }
}

final class RelyingPartyTests: XCTestCase {
    func testWhichSitesAPageMayAskFor() {
        XCTAssertEqual(RelyingParty.host(ofOrigin: "https://dev.example.com"), "dev.example.com")
        XCTAssertEqual(RelyingParty.host(ofOrigin: "http://localhost:8766"), "localhost")
        XCTAssertNil(RelyingParty.host(ofOrigin: "http://dev.example.com"))
        XCTAssertNil(RelyingParty.host(ofOrigin: "null"))
        XCTAssertFalse(PublicSuffixList.shared.isEmpty, "the registry list must ship with the helper")
        XCTAssertTrue(RelyingParty.allows(rpID: "example.com", host: "dev.example.com"))
        XCTAssertTrue(RelyingParty.allows(rpID: "example.com", host: "store-1.example.com"))
        XCTAssertTrue(RelyingParty.allows(rpID: "dev.example.com", host: "dev.example.com"))
        XCTAssertFalse(RelyingParty.allows(rpID: "example.com", host: "evilexample.com"))
        XCTAssertFalse(RelyingParty.allows(rpID: "dev.example.com", host: "example.com"))
        XCTAssertFalse(RelyingParty.allows(rpID: "com", host: "dev.example.com"))
        XCTAssertFalse(RelyingParty.allows(rpID: "github.io", host: "someone.github.io"))
        XCTAssertFalse(RelyingParty.allows(rpID: "co.uk", host: "shop.example.co.uk"))
        // With no registry list, only the page's own host passes.
        XCTAssertFalse(RelyingParty.allows(rpID: "example.com", host: "dev.example.com", list: PublicSuffixList(text: "")))
    }

    /// Registries below an ordinary name (hosting providers, cloud storage,
    /// school domains): a customer's page under one may not sign in as the
    /// name above the registry, as a browser would refuse too.
    func testAPageUnderANestedRegistryMayNotAskForTheNameAboveIt() {
        let refused: [(rp: String, host: String)] = [
            ("linode.com", "li1234-56.members.linode.com"),
            ("render.com", "evil.app.render.com"),
            ("amazonaws.com", "bucket.s3.amazonaws.com"),
            ("windows.net", "acct.blob.core.windows.net"),
            ("core.windows.net", "acct.blob.core.windows.net"),
            ("fastly.net", "x.global.ssl.fastly.net"),
            ("sch.uk", "pupil.someschool.sch.uk"),
            ("someschool.sch.uk", "pupil.someschool.sch.uk"),
            ("github.io", "evil.github.io"),
            ("co.uk", "evil.co.uk"),
            ("localhost", "a.localhost"),
            ("unknowntld", "a.unknowntld"),
            ("com", "www.example.com"),
            ("", "www.example.com"),
        ]
        for c in refused {
            XCTAssertFalse(RelyingParty.allows(rpID: c.rp, host: c.host), "\(c.host) must not sign in as \(c.rp)")
        }
        let allowed: [(rp: String, host: String)] = [
            ("li1234-56.members.linode.com", "li1234-56.members.linode.com"),
            ("pupil.someschool.sch.uk", "a.pupil.someschool.sch.uk"),
            ("example.com", "a.b.example.com"),
            ("b.example.com", "a.b.example.com"),
            ("shop.example.co.uk", "www.shop.example.co.uk"),
            ("corp.internal", "a.corp.internal"),
        ]
        for c in allowed {
            XCTAssertTrue(RelyingParty.allows(rpID: c.rp, host: c.host), "\(c.host) may sign in as \(c.rp)")
        }
    }

    /// An IP address is its own relying party and nothing above it is a site.
    /// An address is not a domain, so a page on one gets no relying party at
    /// all, as in the browser.
    func testAnAddressIsNoRelyingParty() {
        XCTAssertFalse(RelyingParty.allows(rpID: "2.10", host: "192.0.2.10"))
        XCTAssertFalse(RelyingParty.allows(rpID: "0.2.10", host: "192.0.2.10"))
        XCTAssertFalse(RelyingParty.allows(rpID: "2.3", host: "10.1.2.3"))
        XCTAssertFalse(RelyingParty.allows(rpID: "192.0.2.10", host: "192.0.2.10"))
        XCTAssertFalse(RelyingParty.allows(rpID: "::1", host: "::1"))
        XCTAssertTrue(RelyingParty.isAddress("10.1.2.3"))
        XCTAssertTrue(RelyingParty.isAddress("::1"))
        XCTAssertTrue(RelyingParty.isAddress("[::1]"))
        XCTAssertFalse(RelyingParty.isAddress("example.com"))
    }

    /// Names are compared as the browser reports them: lowercase, with
    /// non-ASCII labels in their xn-- form. Anything else fails closed.
    func testNamesAreComparedExactly() {
        XCTAssertTrue(RelyingParty.allows(rpID: "xn--bcher-kva.example", host: "www.xn--bcher-kva.example"))
        XCTAssertFalse(RelyingParty.allows(rpID: "b\u{fc}cher.example", host: "www.xn--bcher-kva.example"))
        XCTAssertFalse(RelyingParty.allows(rpID: "EXAMPLE.com", host: "www.example.com"))
        XCTAssertFalse(RelyingParty.allows(rpID: "example.com", host: "www.example.com."))
    }
}

final class HostTests: XCTestCase {
    let origin = "https://dev.example.com"

    func createOptions(uv: String = "discouraged", exclude: [String] = []) -> [String: Any] {
        ["rp": ["id": "example.com", "name": "Example"], "challenge": b64u(Data(repeating: 7, count: 32)),
         "user": ["id": b64u(Data("user-1".utf8)), "name": "pat", "displayName": "Pat"],
         "pubKeyCredParams": [["type": "public-key", "alg": -7]],
         "authenticatorSelection": ["userVerification": uv],
         "excludeCredentials": exclude.map { ["type": "public-key", "id": $0] }]
    }

    func getOptions(_ ids: [String], uv: String = "discouraged", challenge: Data = Data(repeating: 9, count: 32)) -> [String: Any] {
        ["rpId": "example.com", "challenge": b64u(challenge), "userVerification": uv,
         "allowCredentials": ids.map { ["type": "public-key", "id": $0] }]
    }

    func ask(_ card: SoftCard, _ op: String, _ options: [String: Any], pin: String? = nil, origin: String? = nil) async -> [String: Any] {
        var request: [String: Any] = ["op": op, "origin": origin ?? self.origin, "publicKey": options]
        if let pin { request["pin"] = pin }
        return await Host(cards: card, cardWait: 0).handle(request)
    }

    /// What a site's server does with a sign-in: check the signature against
    /// the key from registration, over the client data it was given.
    func verify(_ registration: [String: Any], _ assertion: [String: Any], challenge: Data, expectVerified: Bool,
                file: StaticString = #filePath, line: UInt = #line) throws {
        let extra = try XCTUnwrap(registration["extra"] as? [String: Any], file: file, line: line)
        let spki = try XCTUnwrap((extra["publicKey"] as? String).flatMap(unb64u), file: file, line: line)
        let key = try P256.Signing.PublicKey(derRepresentation: spki)
        let response = try XCTUnwrap(assertion["response"] as? [String: Any], "\(assertion)", file: file, line: line)
        let clientData = try XCTUnwrap((response["clientDataJSON"] as? String).flatMap(unb64u))
        let authData = try XCTUnwrap((response["authenticatorData"] as? String).flatMap(unb64u))
        let signature = try XCTUnwrap((response["signature"] as? String).flatMap(unb64u))
        let seen = try XCTUnwrap(JSONSerialization.jsonObject(with: clientData) as? [String: Any])
        XCTAssertEqual(seen["type"] as? String, "webauthn.get", file: file, line: line)
        XCTAssertEqual(seen["origin"] as? String, origin, file: file, line: line)
        XCTAssertEqual(seen["challenge"] as? String, b64u(challenge), file: file, line: line)
        XCTAssertEqual(Data(authData.prefix(32)), Data(SHA256.hash(data: Data("example.com".utf8))), file: file, line: line)
        XCTAssertEqual(authData[32] & 0x04 != 0, expectVerified, "user verified flag", file: file, line: line)
        XCTAssertTrue(key.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: signature),
                                           for: authData + Data(SHA256.hash(data: clientData))), file: file, line: line)
        XCTAssertEqual(assertion["id"] as? String, registration["id"] as? String, file: file, line: line)
    }

    func testAddAKeyThenSignInWithNoPin() async throws {
        let card = SoftCard()
        let made = await ask(card, "create", createOptions())
        XCTAssertEqual(made["type"] as? String, "public-key", "\(made)")
        let id = try XCTUnwrap(made["id"] as? String)
        let challenge = Data(repeating: 3, count: 32)
        let signed = await ask(card, "get", getOptions([id], challenge: challenge))
        try verify(made, signed, challenge: challenge, expectVerified: false)
        XCTAssertFalse(card.commands.contains(0x06), "no PIN exchange when none is asked for")
    }

    func testCardWithAPinStillSignsInWithoutItWhenTheSiteDoesNotAsk() async throws {
        let card = SoftCard()
        let made = await ask(card, "create", createOptions())
        card.pin = "2468"
        let signed = await ask(card, "get", getOptions([try XCTUnwrap(made["id"] as? String)]))
        try verify(made, signed, challenge: Data(repeating: 9, count: 32), expectVerified: false)
    }

    func testPinRequiredAsksThenVerifies() async throws {
        for protocols in [[2, 1], [1], [2]] {
            let card = SoftCard()
            card.pin = "2468"
            card.pinProtocols = protocols
            card.permissionTokens = protocols.contains(2)
            let first = await ask(card, "create", createOptions(uv: "required"))
            XCTAssertEqual(first["need"] as? String, "pin")
            XCTAssertEqual(first["wrong"] as? Bool, false)
            XCTAssertEqual(first["retries"] as? Int, 8, "the tries left, before any PIN is typed")
            let made = await ask(card, "create", createOptions(uv: "required"), pin: "2468")
            let id = try XCTUnwrap(made["id"] as? String, "\(made)")
            XCTAssertEqual(card.lastPinProtocol, protocols[0], "protocol two when offered, else one")

            let unasked = await ask(card, "get", getOptions([id], uv: "required"))
            XCTAssertEqual(unasked["need"] as? String, "pin")
            let wrong = await ask(card, "get", getOptions([id], uv: "required"), pin: "0000")
            XCTAssertEqual(wrong["need"] as? String, "pin")
            XCTAssertEqual(wrong["wrong"] as? Bool, true)
            XCTAssertEqual(wrong["retries"] as? Int, 7)
            let signed = await ask(card, "get", getOptions([id], uv: "required"), pin: "2468")
            try verify(made, signed, challenge: Data(repeating: 9, count: 32), expectVerified: true)
        }
    }

    func testPinRequiredOnACardWithNoPinFailsCleanly() async {
        let card = SoftCard()
        let out = await ask(card, "create", createOptions(uv: "required"))
        XCTAssertEqual(out["name"] as? String, "NotAllowedError")
        XCTAssertEqual(out["hint"] as? String, "set_pin")
        XCTAssertNil(out["id"])
    }

    func testBlockedPinIsSaidPlainly() async {
        let card = SoftCard()
        card.pin = "2468"
        card.retries = 0
        let out = await ask(card, "get", getOptions([b64u(Data(count: 48))], uv: "required"), pin: "2468")
        XCTAssertEqual(out["name"] as? String, "NotAllowedError")
        XCTAssertTrue((out["error"] as? String ?? "").contains("blocked"))
    }

    func testACardThatDoesNotKnowTheSiteHandsBackToTheBrowser() async {
        let out = await ask(SoftCard(), "get", getOptions([b64u(Data(count: 48))]))
        XCTAssertEqual(out["fallback"] as? Bool, true)
    }

    func testRegisteringTheSameCardTwiceIsRefused() async throws {
        let card = SoftCard()
        let made = await ask(card, "create", createOptions())
        let again = await ask(card, "create", createOptions(exclude: [try XCTUnwrap(made["id"] as? String)]))
        XCTAssertEqual(again["name"] as? String, "InvalidStateError")
    }

    func testAPageCannotAskForAnotherSite() async {
        let card = SoftCard()
        for bad in ["https://example.com.evil.example", "https://evilexample.com", "http://dev.example.com"] {
            let out = await ask(card, "create", createOptions(), origin: bad)
            XCTAssertEqual(out["name"] as? String, "SecurityError", bad)
        }
        XCTAssertTrue(card.commands.isEmpty, "the card is not touched for a page that may not ask")
    }

    func testTheKeyIsFoundAmongSeveralOffered() async throws {
        let card = SoftCard()
        let made = await ask(card, "create", createOptions())
        let id = try XCTUnwrap(made["id"] as? String)
        let signed = await ask(card, "get", getOptions([b64u(Data(count: 48)), id, b64u(Data(repeating: 1, count: 48))]))
        try verify(made, signed, challenge: Data(repeating: 9, count: 32), expectVerified: false)
    }

    func attestationObject(_ made: [String: Any], file: StaticString = #filePath, line: UInt = #line) throws -> CBOR {
        let response = try XCTUnwrap(made["response"] as? [String: Any], "\(made)", file: file, line: line)
        let raw = try XCTUnwrap((response["attestationObject"] as? String).flatMap(unb64u), file: file, line: line)
        return try CBOR.decode(raw)
    }

    /// A site that does not ask which card made the key learns only that a
    /// key was made: "none", and the model identifier zeroed. One that asks
    /// gets the card's own attestation.
    func testASiteThatDoesNotAskLearnsNothingOfTheCardsModel() async throws {
        let card = SoftCard()
        card.aaguid = Data(repeating: 0xAB, count: 16)
        card.packedAttestation = true
        for asked in [nil, "none", "enterprise", "unknown"] as [String?] {
            var options = createOptions()
            if let asked { options["attestation"] = asked }
            let made = await ask(card, "create", options)
            let object = try attestationObject(made)
            XCTAssertEqual(object["fmt"]?.stringValue, "none", "\(asked ?? "absent")")
            XCTAssertEqual(object["attStmt"], .map([]))
            let authData = try XCTUnwrap(object["authData"]?.dataValue)
            XCTAssertEqual(Data(authData[37..<53]), Data(count: 16), "model identifier zeroed")
            XCTAssertEqual((made["extra"] as? [String: Any])?["authenticatorData"] as? String, b64u(authData),
                           "getAuthenticatorData() matches the attestation object")
        }
        for asked in ["direct", "indirect"] {
            var options = createOptions()
            options["attestation"] = asked
            let made = await ask(card, "create", options)
            let object = try attestationObject(made)
            XCTAssertEqual(object["fmt"]?.stringValue, "packed", asked)
            XCTAssertEqual(object["authData"]?.dataValue.map { Data($0[37..<53]) }, Data(repeating: 0xAB, count: 16))
        }
    }

    /// Browser rules and site demands the helper can't meet are not dropped
    /// quietly: an over-long account ID is refused as browsers refuse it, and
    /// an enforced key-protection level goes to the browser.
    func testWhatTheSiteAskedIsNotQuietlyChanged() async throws {
        let card = SoftCard()
        var long = createOptions()
        var user = long["user"] as! [String: Any]
        user["id"] = b64u(Data(repeating: 1, count: 65))
        long["user"] = user
        let refused = await ask(card, "create", long)
        XCTAssertEqual(refused["name"] as? String, "TypeError", "\(refused)")

        var enforced = createOptions()
        enforced["extensions"] = ["credentialProtectionPolicy": "userVerificationRequired", "enforceCredentialProtectionPolicy": true]
        let handed = await ask(card, "create", enforced)
        XCTAssertEqual(handed["fallback"] as? Bool, true, "\(handed)")

        var preferred = createOptions()
        preferred["extensions"] = ["credentialProtectionPolicy": "userVerificationRequired", "enforceCredentialProtectionPolicy": false]
        let made = await ask(card, "create", preferred)
        XCTAssertEqual(made["type"] as? String, "public-key", "a preference, not a demand: the card is used")
        XCTAssertEqual((made["response"] as? [String: Any])?["transports"] as? [String], ["nfc"], "nothing said by the card")

        card.transports = ["nfc", "usb", "made-up"]
        let described = await ask(card, "create", createOptions())
        XCTAssertEqual((described["response"] as? [String: Any])?["transports"] as? [String], ["nfc", "usb"], "the card's own words, known ones only")
    }

    func testNoCardAndStatus() async {
        let card = SoftCard()
        card.present = false
        let out = await ask(card, "get", getOptions([]))
        XCTAssertEqual(out["name"] as? String, "NotAllowedError")
        let status = await Host(cards: card).handle(["op": "status"])
        XCTAssertEqual(status["card"] as? Bool, false)
        XCTAssertEqual(status["reader"] as? String, "Soft reader")
    }

    /// The log says what happened, never where: no site, no key, no PIN,
    /// no challenge, nothing a page wrote, and no line for status checks.
    func testLogHoldsNoSiteKeyOrPin() async throws {
        let card = SoftCard()
        card.pin = "2468"
        var lines: [String] = []
        let host = Host(cards: card, cardWait: 0) { lines.append($0) }
        let made = await host.handle(["op": "create", "origin": origin, "publicKey": createOptions(uv: "required"), "pin": "2468"])
        let id = try XCTUnwrap(made["id"] as? String)
        _ = await host.handle(["op": "status"])
        _ = await host.handle(["op": "get", "origin": "https://evil.example",
                               "publicKey": ["rpId": "line\nbreak.example", "challenge": b64u(Data(count: 32))]])
        XCTAssertEqual(lines, ["\(Host.version) create ok", "\(Host.version) get failed SecurityError"])
        for line in lines {
            for secret in ["2468", b64u(Data(repeating: 7, count: 32)), "example", String(id.prefix(8))] {
                XCTAssertFalse(line.contains(secret), "\(line) holds \(secret)")
            }
        }
    }

    /// Only the HID-HOP extension, as the browser names it, may use the helper.
    func testOnlyTheExtensionIsServed() throws {
        let pinned = try String(contentsOf: URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().appendingPathComponent("../../../extension/EXTENSION_ID"), encoding: .utf8)
        let ids = pinned.split(whereSeparator: \.isWhitespace).map { "chrome-extension://\($0)/" }
        XCTAssertEqual(Set(ids), Callers.extensionOrigins, "the helper serves exactly the IDs in extension/EXTENSION_ID")
        for id in ids { XCTAssertTrue(Callers.allowed([id])) }
        XCTAssertFalse(Callers.allowed([]))
        XCTAssertFalse(Callers.allowed(["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]))
        XCTAssertFalse(Callers.allowed(["--status"]))
        XCTAssertFalse(Callers.allowed(["chrome-extension://defphbpcaojddchfaoikelipnpippcnk"]))
    }

    func testMessageFraming() throws {
        let framed = NativeMessage.encode(["op": "status"])
        XCTAssertEqual(framed.prefix(4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }, UInt32(framed.count - 4))
        let pipe = Pipe()
        pipe.fileHandleForWriting.write(framed)
        pipe.fileHandleForWriting.closeFile()
        XCTAssertEqual(NativeMessage.read(from: pipe.fileHandleForReading)?["op"] as? String, "status")
        XCTAssertNil(NativeMessage.read(from: pipe.fileHandleForReading))
    }
}
