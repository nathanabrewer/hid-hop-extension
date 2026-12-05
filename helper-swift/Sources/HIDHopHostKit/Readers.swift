// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import Foundation
import HIDHopCard

/// One card reader: the Mac's smart card service (PC/SC) in the program, a
/// stand-in in the tests.
public protocol Reader {
    var name: String { get }
    /// Whether a card sits on the reader, from the reader's own state. The
    /// card is not spoken to.
    var holdsCard: Bool { get }
    /// Connects to the card and starts a transaction: until `end`, no other
    /// program's command reaches the card. Nil when the card can't be reached.
    func begin() -> HeldCard?
}

/// A card held in a transaction.
public protocol HeldCard {
    var transport: CardTransport { get }
    /// Ends the transaction and lets the card go, leaving it as it is.
    func end()
}

/// The cards on a set of readers.
///
/// A status check looks only at the readers' state, so it can run as often
/// as the extension likes without disturbing the card: many FIDO2 applets
/// start over when they are selected, and a selection landing between two
/// steps of a PIN exchange makes the card count a wrong PIN.
///
/// A card operation holds its card in a transaction from the first command
/// (selecting the FIDO application) to the last.
///
/// When FIDO2 cards sit on two readers, neither is used: the person may not
/// mean the one the system happens to list first.
public struct ReaderCards: CardSource {
    let readers: () -> [Reader]

    /// `readers` is asked again for every status check and operation.
    public init(_ readers: @escaping () -> [Reader]) {
        self.readers = readers
    }

    public func status() async -> (reader: String?, card: Bool) {
        let all = readers()
        let holding = all.filter(\.holdsCard)
        let shown = (holding.first ?? all.first)?.name.trimmingCharacters(in: .whitespaces)
        return (shown, !holding.isEmpty)
    }

    public func withCard<T>(_ body: (CardLink) async throws -> T) async throws -> T? {
        var fido: [(card: HeldCard, link: CardLink)] = []
        defer { for held in fido { held.card.end() } }
        for reader in readers() where reader.holdsCard {
            guard let card = reader.begin() else { continue }
            let link = CardLink(card.transport)
            if (try? await link.select()) != nil {
                fido.append((card, link))
            } else {
                card.end()     // some other kind of card
            }
        }
        guard let only = fido.first else { return nil }
        guard fido.count == 1 else { throw ClientOutcome.failed(name: "NotAllowedError", message: Self.severalCards) }
        return try await body(only.link)
    }

    public static let severalCards = "There are FIDO2 cards on more than one reader. Leave only the one you mean, and try again."
}
