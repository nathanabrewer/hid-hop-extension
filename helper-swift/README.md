# HID-HOP helper for macOS

The program a browser starts so that a web page can sign in with a FIDO2 card
in a USB reader. Chrome, Edge and Brave on a Mac only look for security keys
over USB HID, so a card in a reader is invisible to them; this is the missing
link. Windows reaches such cards by itself and does not need it.

    swift test                      # the client, the card PIN and the message format, against a software card
    swift run hidhop-host --status  # which reader and card this Mac sees
    ../packaging/build_pkg.sh       # the signed installer, in ../dist

It registers with the browsers as `com.hidhop.host` and serves only a caller
the browser names as the HID-HOP extension (`Callers.swift`). That keeps out
other extensions and web pages; it is not a barrier against programs running
as the same user, which can start it too or reach the reader directly.

What it does for one request from the extension:

- takes the page's origin as Chrome reported it, and refuses a relying party
  the page may not ask for (WebAuthn's rule, with the public suffix list: at
  or below the page's own site, never above it; none for a page on an IP
  address, as in the browser);
- uses the reader holding a card that answers as a FIDO2 card, whatever make
  the reader is, and holds that card in a PC/SC transaction from its first
  command to its last, so no other program's command lands in the middle of
  a PIN exchange; with FIDO2 cards on two readers it uses neither and says so;
- answers a status check from the readers' state alone, without speaking to
  the card (selecting the FIDO application makes many cards start over);
- asks for no PIN when the site does not ask for the user to be verified;
  when it does, exchanges the card's PIN for a token (PIN protocol two, or
  one on cards that only have that) and returns a response with the "user
  verified" flag set, or says plainly why it cannot;
- hands back to the browser when the card has no key for the site;
- logs one line per card operation (version, operation, outcome) to
  `~/Library/Logs/HID-HOP/helper.log`, never the site, key or PIN.

`Sources/HIDHopCard` and `PublicSuffix.swift` are shared with the iPhone app
(`hid-hop-ios/VaultKit`); change them there first.

Not in this program: relaying the focused login field to a phone through a
HID-HOP stick. The Python helper in `../helper` still does that.

State on 2026-12-02: the tests pass, and registering a key and signing in
were run through the built program against a real card on a Cryptnox NFC
reader. The PIN path has only been run against the software card.
