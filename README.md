# HID-HOP for the browser

The HID-HOP browser extension and its Mac helper. Together they let a **FIDO2
card on a USB NFC reader** sign in on web pages in Chrome on macOS. Chrome on
a Mac does not reach a card on a reader by itself; the extension offers the
card to the page, and a small native helper talks to the card. The same
extension can also tell a paired iPhone running the HID-HOP app which login
field has focus, so the app can offer the right login (see "The phone relay"
below).

HID-HOP is a hardware security key project: <https://hidhop.dftz.org>.

## Install on a Mac

1. **The helper.** `HID-HOP-Helper-<version>.pkg` is signed with a Developer
   ID and notarized by Apple. It installs one program in
   `/Library/Application Support/HID-HOP/` and registers it with Chrome (and
   with Edge, Brave and Chromium, where it has not been tried yet). No
   published download exists yet; until one does, build it as described
   under "Building the installer".
2. **The extension.** It is not in the Chrome Web Store yet. Until it is:
   open `chrome://extensions`, turn on Developer mode, choose **Load
   unpacked** and pick the `extension/` folder.
3. Plug in the reader, put the card on it, and reload the page that asks for
   a security key.

To remove the helper: `sudo "/Library/Application Support/HID-HOP/uninstall.sh"`.
Remove the extension in the browser.

## How it decides to use the card

- **The site is named by the browser, not the page.** The extension takes the
  page's origin from Chrome (`sender.origin`). The helper refuses a relying
  party the page may not claim, by WebAuthn's rule and the public suffix list:
  `dev.example.com` may ask for `example.com`; a page on `someone.github.io`
  may not ask for `github.io`, nor a page on `x.members.linode.com` for
  `linode.com`; an IP address may only ask for itself.
- **The browser's own rules come first.** Only the page in front is served:
  the active tab of the focused window, top-level document (frames get the
  browser's own flow, which applies the page's permission policy). One request
  at a time. A site that asks for a passkey built into the device ("platform"
  attachment, the `client-device` hint, or saved keys marked internal) gets the
  browser's own flow, unless you allowed security keys on that site in the
  extension's popup.
- **Every use is a click.** A small window names the site (and the site the
  card signs for, when that differs) and offers **Use card**, **Use another
  method** (the browser's own flow, for a USB key, a phone or a passkey) or
  **Cancel**. Cancel has the focus; **Use card** only works once the window
  has been in front for a second, and from the keyboard only after it has held
  the focus for a moment. Before you choose, the window closes if the page
  that asked goes away (it loads a new page, or its tab closes) or the
  request's time runs out. Once the window has used the card, nothing closes
  it for you: if the request ends then, the window empties and disables the
  PIN field, sends nothing more to the card and waits for you to close it, so
  the rest of a PIN you are typing can't land in the page. A card operation
  you started finishes, and its answer reaches the page if the page still
  waits.
- **No PIN unless the site asks for one.** When a site requires the user to be
  verified, the window asks for the card's PIN, which goes to the card (PIN
  protocol 2, or 1 on cards that only have that) and is never kept.
- **No key for this site on the card:** the browser's own flow takes over.
- **The page learns as little as the browser would tell it:** when the card
  path fails, the page gets the error's name and the browser's usual message;
  the window says what actually went wrong.
- **Only through a helper that keeps these rules.** The extension and the
  helper update separately, so the extension asks the helper's version before
  anything else and uses the card only through helper 0.6.0 or later. With an
  older helper, sites get the browser's own sign-in and the extension's popup
  says the helper needs updating. The Python helper in `helper/` is a
  development helper: the card is not offered through it, except its software
  card in the tests, and the window says when a development helper answers.

### What this does not protect against

- **Programs on your Mac.** The window is a check against *web pages*. Any
  program running as you can start the helper itself (it serves only callers
  that name the HID-HOP extension, but a program can name it too), or talk to
  the card reader directly. If that matters to you, set a PIN on the card,
  turn on the card's own "always ask for the PIN" option if it has one, and
  take the card off the reader when you're done.
- **A card left on a reader is "present" for every request.** The window is
  then the only check. Tapping the card and taking it away is safer than
  leaving it there.
- **Another helper standing in.** Chrome prefers a helper registered for one
  account over one installed for the whole Mac, so a program running as you
  can register its own and receive what the extension sends, including a PIN.
  On Macs you manage, set Chrome's policy `NativeMessagingUserLevelHosts` to
  false (and Edge's of the same name), so only helpers installed for the whole
  Mac are used.

Pages can tell the extension is active: `navigator.credentials.__cryptnox` is
`true`.

### The helper's log

`~/Library/Logs/HID-HOP/helper.log`, readable only by you: one line per card
operation with the helper's version, the operation and how it ended (`ok`,
`pin-needed`, `handed-to-browser`, `failed NotAllowedError` and so on). No
site, no key, no PIN, nothing a page wrote. It is kept under 256 KB with one
older file. Helpers before 0.5.0 logged the site of each request in
`native-host.log`; 0.5.0 deletes that file.
The Python helper used in development keeps the same kind of line in
`~/Library/Logs/HID-HOP/python-helper.log` and deletes its old
`~/Library/Logs/Cryptnox/native-host.log`, which named sites.

## What has been seen working

| What | Seen | Notes |
|---|---|---|
| A Cryptnox FIDO2 card on a Cryptnox NFC reader: register a key and sign in, in Chrome on macOS | 2026-11-09 (Python helper), 2026-12-02 and 12-03 (Swift helper) | Apple's built-in CCID driver; nothing else to install |
| The helper refusing a relying party the page may not claim | 2026-12-03 | from the helper's log |
| A card PIN asked for and used | software card only | on a real card only the "no PIN set" case has run |
| A blank JCOP4 card with FIDO2Applet answering as a FIDO2 card on the reader | 2026-12-02 | `scripts/javacard_check.py`; not yet used for a sign-in in a browser |
| Edge, Brave | not yet tried | the installer registers the helper for both |
| The installer: install on a Mac with an earlier developer setup | 2026-12-03 | upgrade, uninstall and a fresh Mac not yet tried |
| The phone relay: pairing, and the app typing a username through a HID-HOP dongle | 2026-11-14 (Python helper) | later message changes run in tests only; the Swift helper does not relay yet |

## The phone relay

The extension can tell a paired iPhone running the HID-HOP app when a login
field has focus, so the app can put the right login on top and the dongle can
type it. It never holds a password and never fills a page.

- The site is sent as a fingerprint keyed with a secret only the browser
  and the phone share, never as an address. The message is authenticated (a
  counter, a timestamp and a MAC), not encrypted: the helper and the dongle
  can see that a message passed, what kind of field it is about and whether
  the fingerprint repeats, not which site it is. The design, message layout and limits are written up with the iPhone
  app.
- `extension/fieldguard.js` reports the focused field; `context-bg.js`
  decides whose focus counts and builds the message (`hopctx.js`); `pair.html`
  pairs with the phone, which types the key through the dongle.
- `helper/dongle_link.py` writes the lines to the dongle's serial port and
  refuses anything that is not a relay line. It holds no key.
- The relay goes through the Python helper (`helper/`), registered for
  development as `com.hidhop.cryptnox` by `scripts/install_native_host.sh`.
  The installed helper (`com.hidhop.host`) does not relay yet; its relay is
  in design review.

## The repository

| Path | What |
|---|---|
| `extension/` | the extension (Manifest V3): the `navigator.credentials` wrapper (`inject.js`), the confirm window, the field labels and the phone relay |
| `helper-swift/` | the Mac helper in Swift: PC/SC, CTAP2 over ISO 7816, the WebAuthn client, the PIN protocols ([README](helper-swift/README.md)) |
| `helper/` | the earlier Python helper: the same card operations plus the phone relay, and a localhost helper for the signing console |
| `packaging/` | the installer: `build_pkg.sh`, its post-install script and `uninstall.sh` |
| `scripts/` | card tools: `probe_card.py`, `card_survey.py`, `javacard_check.py`, `card_pin.py`; `install_native_host.sh` for development |
| `tools/` | `signing-console/` (RFC 9421 request signing with a card-opened session), `card-on-phone/`, `exercises/` (try the card path at your desk, with live timings: `.venv/bin/python tools/exercises/server.py`, then http://localhost:18788/) |
| `tests/` | the tests below |
| `applets/pq-desk/` | desk prototype measuring post-quantum building blocks as Java Card applet code: Keccak, ML-KEM-512 decapsulation (test keys only, not loaded onto cards); its own README |
| `applets/lms-card/` | a bench test of a stateful hash-based signer (RFC 8554 HSS/LMS) as a Java Card applet: the design note, the applet, desk tests in jCardSim and an independent verifier (test keys only; nothing here loads it onto a card); its own README |
| `docs/` | what the Cryptnox card can do, FIDO2 on a blank Java Card, the virtual-HID research, how password managers hook WebAuthn, and the [research](docs/card-research.md) the project started from |
| `reference/` | the signing-session protocol v2 on the card path, and why the signing console (protocol v3) refuses its sessions; `signature_input.py`, the strict Signature-Input reader the signing console's server uses (the dongle's own design and demo are in `hid-hop-firmware`) |

## Development

```sh
cd helper-swift && swift test                 # the WebAuthn client, PIN protocols and message format, against a software card
swift run hidhop-host --status                # which reader and card this Mac sees

python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python tests/test_flow.py           # the localhost helper's session rules (protocol v2), software card (free ports)
.venv/bin/python tests/console_v3_test.py     # the signing console's protocol v3: binding required, shared vectors, the helper refused
.venv/bin/python tests/signature_params_test.py   # signature parameters and base rules, as the signers read them
(cd tests && ../.venv/bin/python loopback_binding_test.py)   # helper and console hold 127.0.0.1 and ::1, answer only to localhost
.venv/bin/python tests/dongle_link_test.py    # the relay accepts one line shape and nothing else
node tests/hopctx_test.js                     # the relay message format against an independent vector
```

The browser tests (`tests/*_browser_test.py`, `tests/pm_compat/`) run in
Playwright's Chromium. Those that need a helper register a private copy of
the Python helper, with a software card, in their own temporary browser
profile, so no browser outside the test sees it:

```sh
python3 -m venv /tmp/hidhop-pw && /tmp/hidhop-pw/bin/pip install playwright pyserial fido2==2.0.0 cryptography && /tmp/hidhop-pw/bin/playwright install chromium
/tmp/hidhop-pw/bin/python tests/ext_site.py &          # a plain WebAuthn site on http://localhost:18770
/tmp/hidhop-pw/bin/python tests/ext_browser_test.py "$PWD"     # register, sign in, password managers
/tmp/hidhop-pw/bin/python tests/card_rules_browser_test.py "$PWD"   # the rules applied before the card is used
.venv/bin/python tests/fake_stack.py &                 # the signing console and its helper, software card (18766/18767)
/tmp/hidhop-pw/bin/python tests/console_browser_mode_test.py  # the console page in both modes: refused by v3, then v2 via a test stand-in
```

A program the browser starts can't read `~/Documents`, `~/Desktop` or
`~/Downloads` (macOS privacy protection), so the Python those helpers run with
must live elsewhere, as `/tmp/hidhop-pw` does.

`scripts/install_native_host.sh` installs the Python helper for your own
account, for the phone relay (`--remove` takes it away). It is copied to
`~/Library/Application Support/Cryptnox/native-host`: macOS privacy protection
stops programs a browser starts from reading `~/Documents`, `~/Desktop` or
`~/Downloads`.

Run browser pages on `http://localhost`, not `127.0.0.1`: WebAuthn's RP ID is
`localhost`.

### Building the installer

```sh
packaging/build_pkg.sh
```

It builds a universal helper, signs it with the first "Developer ID
Application" certificate in the keychain and the package with the first
"Developer ID Installer" one (`SIGN_NAME`, `SIGN_APP` and `SIGN_PKG` choose
others), and writes `dist/HID-HOP-Helper-<version>.pkg`. With an App Store
Connect API key (`NOTARY_KEY_ID`, `NOTARY_ISSUER`, and the key file in
`~/.appstoreconnect/private_keys/` or `NOTARY_KEY`) or a stored notary profile
(`NOTARY_PROFILE`) it also notarizes and staples it. No signing material lives
in this repository.

## Continuous request signing (experiment)

`helper/cryptnox_helper.py` is a localhost helper for the signing console
(`tools/signing-console/`). After one FIDO2 sign-in with the card, every
request to an API is signed (RFC 9421, `ecdsa-p256-sha256`) with a session key
whose public half the card's sign-in vouched for, and a time counted from the
server's clock. Lifting the card off the reader ends the session. The session
key lives in the helper process, not on the card: per-request signatures are
as safe as that process. With the first version of the protocol, on 2026-11-09,
a real card opened a session in Chrome and 362 requests were signed and
accepted in it; the current version (v2: a session handle, the server's time,
a clock check) is checked against a software card only so far. Design:
`reference/continuous-signing-design.md`.

```sh
CONSOLE_PORT=8768 .venv/bin/python tools/signing-console/server.py
.venv/bin/python helper/cryptnox_helper.py --allow-origin http://localhost:8768 --say
open http://localhost:8768/
```

## License

Copyright 2026 The HID-HOP authors.

The extension, the helpers, the installer scripts, the tools and the tests are
licensed under the [Apache License, Version 2.0](LICENSE). Each source file
says so in its first lines (`SPDX-License-Identifier: Apache-2.0`).

### Third-party material

`helper-swift/Sources/HIDHopHostKit/Resources/public_suffix_list.dat` is the
[Public Suffix List](https://publicsuffix.org), used unmodified under the
Mozilla Public License 2.0 (its header carries the notice). It is not covered
by the Apache License.

Product names in `tests/pm_compat/` and `docs/` belong to their owners. They
name the software whose behaviour a test simulates or a document describes;
the simulations were written for this project.
