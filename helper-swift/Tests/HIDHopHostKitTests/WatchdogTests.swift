// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import XCTest
@testable import HIDHopHostKit

final class WatchdogTests: XCTestCase {
    func testItFiresWhenTheLimitPasses() {
        let fired = expectation(description: "fired")
        let dog = Watchdog(seconds: 0.1) { fired.fulfill() }
        wait(for: [fired], timeout: 2)
        dog.cancel()
    }

    func testACancelledWatchdogStaysQuiet() {
        let fired = expectation(description: "fired")
        fired.isInverted = true
        let dog = Watchdog(seconds: 0.2) { fired.fulfill() }
        dog.cancel()
        wait(for: [fired], timeout: 0.6)
    }

    func testTheCardLimitLeavesTimeForARealOperation() {
        XCTAssertEqual(Watchdog.cardOperation, 90)
    }
}
