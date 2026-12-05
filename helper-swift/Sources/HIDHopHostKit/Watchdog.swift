// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import Foundation

/// A time limit on one card operation.
///
/// The smart card service has no time limit for connecting to a card or for
/// starting a transaction: either can wait for ever behind another program
/// that holds the card, and a card that stops answering can hold a command
/// just as long. The helper arms a watchdog before it connects, and when the
/// limit passes it ends the whole process. The service is expected to let go
/// of the card's connection and transaction when the process holding them
/// ends (to be confirmed on a bench reader); a thread left behind could keep
/// the card half held.
public final class Watchdog {
    /// How long one card operation may take, connection included. A card has
    /// no touch to wait for, so a real operation takes seconds.
    public static let cardOperation: TimeInterval = 90

    private let timer: DispatchSourceTimer

    /// Calls `fire` once, on a queue of its own, unless cancelled within `seconds`.
    public init(seconds: TimeInterval, fire: @escaping () -> Void) {
        timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "hidhop.watchdog"))
        timer.schedule(deadline: .now() + seconds)
        timer.setEventHandler(handler: fire)
        timer.resume()
    }

    public func cancel() { timer.cancel() }

    deinit { timer.cancel() }
}
