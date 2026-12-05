// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

/// Who may use this helper. When Chrome, Edge or Brave start a native
/// messaging helper, they pass the calling extension's origin as its first
/// argument. The helper serves only the HID-HOP extension; anything else is
/// refused before a card is touched.
///
/// This keeps out other extensions and web pages, which can only reach the
/// helper through the browser. It is not a boundary against programs running
/// as the same user: such a program can start the helper with this argument,
/// or talk to the card reader directly. Where that matters, the card's own
/// PIN, asked by the card for every use, is the protection.
public enum Callers {
    /// The extension's origins: the ID pinned by the manifest key, and later
    /// the Web Store's. Kept equal to `extension/EXTENSION_ID` (a test checks).
    public static let extensionOrigins: Set<String> = [
        "chrome-extension://defphbpcaojddchfaoikelipnpippcnk/",
    ]

    /// True when the arguments the helper was started with name the HID-HOP
    /// extension as the caller.
    public static func allowed(_ arguments: [String]) -> Bool {
        guard let caller = arguments.first else { return false }
        return extensionOrigins.contains(caller)
    }
}
