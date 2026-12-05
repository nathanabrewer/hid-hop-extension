// swift-tools-version: 5.9
// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import PackageDescription

// The program a browser starts so that a web page can use a FIDO2 card in a
// USB reader. macOS only: Windows reaches such cards by itself.
//
//   HIDHopCard     CTAP2 over ISO 7816, shared with the iPhone app
//   HIDHopHostKit  the WebAuthn client, the card PIN, and the browser's
//                  message format; no reader needed, so it is all testable
//   hidhop-host    the program itself: PC/SC readers on one side, the
//                  browser's pipe on the other
let package = Package(
    name: "HIDHopHost",
    platforms: [.macOS(.v13)],
    targets: [
        .target(name: "CPCSC", linkerSettings: [.linkedFramework("PCSC")]),
        .target(name: "HIDHopCard"),
        .target(name: "HIDHopHostKit", dependencies: ["HIDHopCard"],
                resources: [.copy("Resources/public_suffix_list.dat")]),
        .executableTarget(name: "hidhop-host", dependencies: ["HIDHopHostKit", "HIDHopCard", "CPCSC"]),
        .testTarget(name: "HIDHopHostKitTests", dependencies: ["HIDHopHostKit", "HIDHopCard"]),
    ],
    swiftLanguageVersions: [.v5]
)
