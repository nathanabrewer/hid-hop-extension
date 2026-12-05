// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import Foundation
import XCTest
@testable import HIDHopHostKit

/// Everything the readers in a test saw, in order.
final class Journal {
    var events: [String] = []
}

/// A reader in the tests. `card` nil: there is a card, but it can't be reached.
struct TestReader: Reader {
    let name: String
    let holdsCard: Bool
    let card: CardTransport?
    let journal: Journal

    func begin() -> HeldCard? {
        guard let card else { return nil }
        journal.events.append("begin \(name)")
        return TestHeld(name: name, inner: card, journal: journal)
    }
}

struct TestHeld: HeldCard, CardTransport {
    let name: String
    let inner: CardTransport
    let journal: Journal

    var transport: CardTransport { self }
    func transmit(_ apdu: Data) async throws -> Data {
        journal.events.append("command \(name)")
        return try await inner.transmit(apdu)
    }
    func end() { journal.events.append("end \(name)") }
}

/// A card without the FIDO application.
struct OtherCard: CardTransport {
    func transmit(_ apdu: Data) async throws -> Data { Data([0x6A, 0x82]) }
}

final class ReaderTests: XCTestCase {
    let create: [String: Any] = [
        "op": "create", "origin": "https://example.com",
        "publicKey": ["rp": ["id": "example.com", "name": "Example"], "challenge": b64u(Data(repeating: 7, count: 32)),
                      "user": ["id": b64u(Data("user-1".utf8)), "name": "pat", "displayName": "Pat"],
                      "pubKeyCredParams": [["type": "public-key", "alg": -7]]] as [String: Any],
    ]

    func host(_ readers: [Reader]) -> HIDHopHostKit.Host { HIDHopHostKit.Host(cards: ReaderCards { readers }, cardWait: 0) }

    func testAStatusCheckDoesNotSpeakToTheCard() async {
        let journal = Journal()
        let readers: [Reader] = [
            TestReader(name: "Contact reader", holdsCard: false, card: SoftCard(), journal: journal),
            TestReader(name: "NFC reader ", holdsCard: true, card: SoftCard(), journal: journal),
        ]
        let status = await host(readers).handle(["op": "status"])
        XCTAssertEqual(status["reader"] as? String, "NFC reader", "the reader holding the card is named")
        XCTAssertEqual(status["card"] as? Bool, true)
        XCTAssertEqual(journal.events, [], "no connection, no command")

        let empty = await host([TestReader(name: "Contact reader", holdsCard: false, card: nil, journal: journal)]).handle(["op": "status"])
        XCTAssertEqual(empty["reader"] as? String, "Contact reader")
        XCTAssertEqual(empty["card"] as? Bool, false)
    }

    func testAnOperationHoldsTheCardFromItsFirstCommandToItsLast() async {
        let journal = Journal()
        let card = SoftCard()
        let made = await host([TestReader(name: "r", holdsCard: true, card: card, journal: journal)]).handle(create)
        XCTAssertEqual(made["type"] as? String, "public-key", "\(made)")
        XCTAssertEqual(journal.events.first, "begin r")
        XCTAssertEqual(journal.events.last, "end r")
        XCTAssertEqual(Set(journal.events.dropFirst().dropLast()), ["command r"], "every command inside the one transaction")
        XCTAssertGreaterThan(journal.events.count, 3)
    }

    func testAnotherKindOfCardIsLetGoAndTheFIDOCardUsed() async {
        let journal = Journal()
        let made = await host([
            TestReader(name: "a", holdsCard: true, card: OtherCard(), journal: journal),
            TestReader(name: "b", holdsCard: true, card: SoftCard(), journal: journal),
        ]).handle(create)
        XCTAssertEqual(made["type"] as? String, "public-key", "\(made)")
        XCTAssertEqual(Array(journal.events.prefix(3)), ["begin a", "command a", "end a"])
        XCTAssertEqual(journal.events.last, "end b")
    }

    func testFIDOCardsOnTwoReadersAreNeitherUsed() async {
        let journal = Journal()
        let one = SoftCard(), two = SoftCard()
        let out = await host([
            TestReader(name: "a", holdsCard: true, card: one, journal: journal),
            TestReader(name: "b", holdsCard: true, card: two, journal: journal),
        ]).handle(create)
        XCTAssertEqual(out["name"] as? String, "NotAllowedError")
        XCTAssertEqual(out["error"] as? String, ReaderCards.severalCards)
        XCTAssertEqual(one.commands, [], "no CTAP command reached either card")
        XCTAssertEqual(two.commands, [])
        XCTAssertTrue(journal.events.contains("end a") && journal.events.contains("end b"), "both let go")
    }

    func testAReaderWithNoCardIsNotConnectedTo() async {
        let journal = Journal()
        let out = await host([TestReader(name: "a", holdsCard: false, card: SoftCard(), journal: journal)]).handle(create)
        XCTAssertEqual(out["name"] as? String, "NotAllowedError")
        XCTAssertEqual(journal.events, [])
    }

    func testACardThatCannotBeHeldIsSkipped() async {
        let journal = Journal()
        let made = await host([
            TestReader(name: "a", holdsCard: true, card: nil, journal: journal),
            TestReader(name: "b", holdsCard: true, card: SoftCard(), journal: journal),
        ]).handle(create)
        XCTAssertEqual(made["type"] as? String, "public-key", "\(made)")
        XCTAssertFalse(journal.events.contains { $0.hasSuffix(" a") })
    }
}
