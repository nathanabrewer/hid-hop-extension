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
  party the page may not claim, using WebAuthn's rule and the public suffix
  list: `dev.example.com` may ask for `example.com`, a page on
  `someone.github.io` may not ask for `github.io`.
- **Every use is a click.** When a page asks for a security key and a reader
  is connected, a small window names the site and offers **Use card**, **Use
  another method** (the browser's own flow, for a USB key, a phone or a
  passkey) or **Cancel**. A card left on the reader is never used silently.
- **No PIN unless the site asks for one.** When a site requires the user to
  be verified, the window asks for the card's PIN, which goes to the card
  (PIN protocol 2, or 1 on cards that only have that) and is never kept.
- **No key for this site on the card:** the browser's own flow takes over.
- **The helper keeps a log** at `~/Library/Logs/HID-HOP/native-host.log`, on
  this Mac only: one line per request with the operation, the site's origin,
  how it ended and the first characters of the credential ID. Never the PIN,
  the challenge or the whole credential.

Pages can tell the extension is active: `navigator.credentials.__cryptnox` is
`true`.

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

- What is sent is a keyed fingerprint of the site, different in every
  message, with a counter, a timestamp and a MAC; not the address. The
  design, message layout and limits are written up with the iPhone app.
- `extension/fieldguard.js` reports the focused field; `context-bg.js`
  decides whose focus counts and builds the message (`hopctx.js`); `pair.html`
  pairs with the phone, which types the key through the dongle.
- `helper/dongle_link.py` writes the lines to the dongle's serial port and
  refuses anything that is not a relay line. It holds no key.
- The relay goes through the Python helper (`helper/`). The Swift helper
  answers relay requests with "no dongle" for now.

## The repository

| Path | What |
|---|---|
| `extension/` | the extension (Manifest V3): the `navigator.credentials` wrapper (`inject.js`), the confirm window, the field labels and the phone relay |
| `helper-swift/` | the Mac helper in Swift: PC/SC, CTAP2 over ISO 7816, the WebAuthn client, the PIN protocols ([README](helper-swift/README.md)) |
| `helper/` | the earlier Python helper: the same card operations plus the phone relay, and a localhost helper for the signing console |
| `packaging/` | the installer: `build_pkg.sh`, its post-install script and `uninstall.sh` |
| `scripts/` | card tools: `probe_card.py`, `card_survey.py`, `javacard_check.py`, `card_pin.py`; `install_native_host.sh` for development |
| `tools/` | `signing-console/` (RFC 9421 request signing with a card-opened session), `webauthn-testbench/`, `card-on-phone/` |
| `tests/` | the tests below |
| `docs/` | what the Cryptnox card can do, FIDO2 on a blank Java Card, the virtual-HID research, how password managers hook WebAuthn, and the [research](docs/card-research.md) the project started from |
| `reference/` | the dongle's continuous-signing design |

## Development

```sh
cd helper-swift && swift test                 # the WebAuthn client, PIN protocols and message format, against a software card
swift run hidhop-host --status                # which reader and card this Mac sees

python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python tests/test_flow.py           # the localhost helper's session rules, software card (ports 8767/8768)
.venv/bin/python tests/dongle_link_test.py    # the relay accepts one line shape and nothing else
node tests/hopctx_test.js                     # the relay message format against an independent vector
```

The browser tests (`tests/*_browser_test.py`, `tests/pm_compat/`) run in
Playwright's Chromium and use the Python helper:

```sh
python3 -m venv /tmp/hidhop-pw && /tmp/hidhop-pw/bin/pip install playwright pyserial && /tmp/hidhop-pw/bin/playwright install chromium
scripts/install_native_host.sh                # registers the Python helper for this account
.venv/bin/python tests/ext_site.py &          # a plain WebAuthn site on http://localhost:18770
/tmp/hidhop-pw/bin/python tests/ext_browser_test.py "$PWD"
scripts/install_native_host.sh --remove       # afterwards
```

A helper registered for one account takes precedence over the one installed
for the whole Mac, so remove it when done. The development helper is copied to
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
whose public half the card's sign-in vouched for. Lifting the card off the
reader ends the session. The session key lives in the helper process, not on
the card: per-request signatures are as safe as that process. On 2026-11-09 a
real card opened a session in Chrome and 362 requests were signed and accepted
in it. Design: `reference/continuous-signing-design.md`.

```sh
CONSOLE_PORT=8768 .venv/bin/python tools/signing-console/server.py
.venv/bin/python helper/cryptnox_helper.py --allow-origin http://localhost:8768 --say
open http://localhost:8768/
```
