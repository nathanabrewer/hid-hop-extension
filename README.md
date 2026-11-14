# HID-HOP × Cryptnox helper

Investigate making a **Cryptnox smart card in its USB card reader** do what the
HID-HOP dongle does in the browser:

1. **Sign in with FIDO2/WebAuthn** in Chrome/Edge (and Safari if possible), on
   macOS and Windows.
2. **Continuous request signing:** after one sign-in, every AJAX call to an API
   is signed by the card (RFC 9421, the card's own nonce/time where possible).
   This is the same experience as the dongle's signing console.

It will probably need a helper or driver on macOS and Windows. Finding out
exactly which, and how small it can be, is the point of this project.

## What already exists (the dongle side)

The HID-HOP dongle work this mirrors lives in
`~/Documents/git/nathanabrewer/hid-hop-firmware`:

- `docs/continuous-signing-design.md` (copied to `reference/`): a session key
  opened by a FIDO2 sign-in whose challenge commits to it. The device signs
  RFC 9421 bases with its own nonce/created. Attacks, limits, phase-2
  encryption.
- `tools/signing-console/` (copied to `tools/`): a local API (`server.py`,
  python-fido2 + cryptography) and a page that verifies every request with live
  checks, attack buttons and a latency benchmark. On the dongle it talks
  **Web Serial**. For the card, the transport is the thing to replace.
- `scripts/continuous_signing_demo.py` (copied to `reference/`): the same flow
  from Python.
- `docs/MILESTONES.md`: what's verified on the dongle (~20 ms per signed
  request from a precomputed ECDSA pool).

## The helper (built, 2026-11-09)

`helper/cryptnox_helper.py` is approach A below: a small localhost service,
no driver. The signing console (`tools/signing-console/`) now uses it in
place of the dongle's Web Serial link.

- **FIDO2 with card placement.** `POST /webauthn/create` and `/webauthn/get`
  take the same JSON options as `navigator.credentials`. The helper waits for
  the card on the reader, runs CTAP2 on its FIDO applet over PC/SC, and
  returns WebAuthn JSON. The client-data origin is the request's `Origin`
  header (set by the browser, not page script); only `--allow-origin` origins
  are served. On NFC, the card being on the reader is user presence.
- **RFC 9421 continuous signing.** `POST /sess` speaks the dongle's session
  messages byte for byte (design doc §2–3): PREPARE makes a P-256 session key;
  ACTIVATE needs the client data the card signed through this helper in the
  last 60 s, whose challenge commits to that key; BEGIN/SIGN sign
  `ecdsa-p256-sha256` bases only with the nonce/created/keyid the helper
  issued, and only for `@target-uri`s on the session's origin. **Lifting the
  card off the reader ends the session.**
- **Trust, stated plainly:** the session key is in the helper process, not on
  the card. The card vouches for who opened the session and that it's still
  on the reader. Per-request signatures are as safe as this process. Moving
  the signing onto the card needs an applet that signs arbitrary P-256
  digests (Phase 1b).

```sh
CONSOLE_PORT=8768 .venv/bin/python tools/signing-console/server.py
.venv/bin/python helper/cryptnox_helper.py --allow-origin http://localhost:8768 --say
open http://localhost:8768/          # helper defaults to localhost:8767 (?helper= to change)
.venv/bin/python tests/test_flow.py  # headless, software card: 15 checks
.venv/bin/python tests/fake_stack.py # the page with a software card (ports 18766/18767)
```

| Claim | Status |
|---|---|
| macOS sees the reader ("Cryptnox NFC", Apple `ifd-ccid` 1.5.1), no driver needed | verified |
| Helper session rules, RFC 9421 signing, all console attacks, removal ends session | verified with a software card (test + Chromium) |
| The Cryptnox card has a FIDO2 applet over this reader: FIDO 2.0/2.1 + U2F, ES256 only, no PIN set, AAGUID 1d1b4e33-76a1-47fb-97a0-14b10d0933f1, ATR 3b8580018073c821100e | verified 2026-11-09 |
| Real card in Chrome: register, sign in, signed requests accepted (7.1 ms), 362 signed in one session, lifting the card ends it | verified 2026-11-09 |
| Attack buttons and benchmark numbers on the real card | to record (the card isn't involved per request, so expect the software-card results) |
| Chrome on macOS can't use the card for WebAuthn by itself (no PC/SC FIDO transport) | to verify (`chrome://device-log`) |
| Windows Chrome/Edge use it natively via `webauthn.dll` | to verify |

## Any site: the Chrome/Edge extension (built, 2026-11-09)

`extension/` makes the card usable for passkeys and security keys on **any
site** in Chrome, Edge, Brave or Chromium on macOS, with no driver and no
Apple entitlement. It wraps `navigator.credentials`. When a site asks and a
reader is connected, a small window names the site and offers **Use Cryptnox
card**, **Use another method** (the browser's normal flow) or **Cancel**. The
click is the approval, so a card left on the reader can't be used silently.
The origin comes from Chrome (`sender.origin`), not the page. A native
messaging host (`helper/native_host.py`) talks to the card over PC/SC.
Passkey autofill (conditional mediation) stays with the browser. If the card
has no credential for the site, the browser takes over.

```sh
scripts/install_native_host.sh       # host -> ~/Library/Application Support/Cryptnox/native-host
# chrome://extensions -> Developer mode -> Load unpacked -> extension/
.venv/bin/python tests/ext_site.py   # a plain WebAuthn site on http://localhost:18770
```

The host is installed outside `~/Documents` on purpose: macOS privacy
protection blocks processes started by the browser from reading it
("Operation not permitted").

Verified in Playwright Chromium with a software card (`tests/ext_browser_test.py`):
the site's server accepted the registration and the sign-in; the page saw a
real `PublicKeyCredential` (transports `nfc`, ES256 public key); closing the
window gave the site `NotAllowedError`. Real card in real Chrome: to verify.

Making every browser and app see the card (a virtual USB FIDO key) needs
Apple's restricted `com.apple.developer.hid.virtual.device` entitlement; see
`docs/macos-virtual-hid.md`.

## Telling the phone which login field has focus (built, 2026-11-14)

The extension is now the one HID-HOP extension (same ID). Besides the card and
the field label, it tells a paired iPhone when a login field has focus, so the
HID-HOP app can put the right login on top and the dongle can type it. It
never holds a password and never fills a page.

- What is sent is a keyed fingerprint of the site, different every message,
  with a counter, a timestamp and a MAC. Not the address. Design, message
  layout and limits: `hid-hop-ios/docs/browser-context.md`.
- `extension/fieldguard.js` reports the focused field; `context-bg.js` decides
  whose focus counts and builds the message (`hopctx.js`); `pair.html` pairs
  with the phone, which types the key through the dongle.
- `helper/dongle_link.py` writes the lines to the dongle's serial port and
  refuses anything that is not a relay line. It holds no key.
- Re-run `scripts/install_native_host.sh` after changing `helper/*.py`, and
  reload the extension in `chrome://extensions`.

```sh
node tests/hopctx_test.js                      # message format against an independent vector
.venv/bin/python tests/dongle_link_test.py     # the helper relays one line shape and nothing else
python -m venv /tmp/hidhop-pw && /tmp/hidhop-pw/bin/pip install playwright pyserial && /tmp/hidhop-pw/bin/playwright install chromium
/tmp/hidhop-pw/bin/python tests/context_browser_test.py "$PWD"   # Chromium + the real helper + a stand-in dongle
```

Not yet run against a real dongle and phone.

## Why the card is harder

Status: **K** = known from our own work · **V** = to verify early in this
project.

| Path from the browser | Dongle | Card in a USB CCID reader |
|---|---|---|
| WebAuthn (navigator.credentials) | Works: the dongle is a USB **HID** FIDO key (K) | The reader is **CCID** (USB class 0x0B), not HID. On macOS, browsers' FIDO stacks don't use smart-card readers, as far as we know (V). Windows' WebAuthn API supports FIDO2 over smart-card/NFC readers (V: Windows 10 1903+). |
| Web Serial | The dongle has a CDC serial port (K) | No serial port (V: confirm the reader's interfaces) |
| WebUSB | n/a | Chrome blocks protected interface classes, which include smart card (V) |
| WebHID | FIDO usage page is blocked (K) | n/a, not HID |
| Native helper (PC/SC) | n/a | macOS (CryptoTokenKit / PC/SC) and Windows (WinSCard) talk to CCID readers with no extra driver (V) |

## Approaches to evaluate

**A. Helper app, no driver.** A small native helper (Python first, later Rust or
Swift/C#) talks to the card over PC/SC. The page reaches it through
`http://localhost` / WebSocket, as the signing console's API does, or through
Native Messaging from an extension. Fastest to prototype and the same on
macOS and Windows. Doesn't make `navigator.credentials` see the card. It
covers continuous signing, and FIDO sign-in only through the helper's own
flow.

**B. Make the browser's WebAuthn see the card.**
- **Windows:** first test whether it works natively (Windows Hello/WebAuthn with
  a smart-card reader). If it does, nothing to build for sign-in.
- **macOS:** a virtual **CTAPHID** device that bridges HID reports to the card's
  CTAP-over-APDU (`NFCCTAP_MSG`). Options:
  - `IOHIDUserDevice` (user space; needs Apple's restricted virtual-HID
    entitlement, V);
  - a **DriverKit** HID system extension (entitlements, notarization, user
    approval, V).

  Lead time for entitlements is the risk. Find out first.
- **Windows (if not native):** a Virtual HID Framework (VHF) driver, or a UMDF
  HID minidriver (needs driver signing, V).

**C. Card-side capabilities decide the signing story.** Does the card have a
FIDO2 applet (AID `A0000006472F0001`)? Does a wallet/signing applet expose
generic ECDSA? On which curve? RFC 9421 registers `ecdsa-p256-sha256`.
secp256k1 would need a non-standard alg. Can it hold a session key, or only
sign with a fixed key? This decides whether we can copy the dongle's session
model or need a variant.

## Plan

**Phase 0: identify the hardware.** Exact reader model (VID/PID, `system_profiler
SPUSBDataType`, `SPSmartCardsDataType`) and card model/applets. Cryptnox's public
docs and SDKs: what APDUs they document.

**Phase 1: probe from Python** (`scripts/probe_card.py`). ATR, SELECT FIDO
applet, CTAP2 GetInfo over PC/SC (`fido2.pcsc`). Then make and get an assertion
from Python. Phase 1b if there's no FIDO applet: the vendor applet's
sign-digest APDU.

**Phase 2: approach A end to end.** Point the signing console's page at a
local helper that talks to the card. Same checks, attacks and benchmark, so
the numbers compare directly with the dongle's.

**Phase 3: browser WebAuthn with the card.** Windows native test, then the
macOS virtual-HID bridge feasibility (entitlement answer before code).

**Phase 4: package.** Decide helper vs driver per OS, installer and signing.

## Setup

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/probe_card.py
# Signing console (still dongle/Web Serial until Phase 2 swaps the transport):
.venv/bin/python tools/signing-console/server.py   # http://localhost:8766
# WebAuthn test bench (any FIDO key): serve tools/webauthn-testbench on localhost
python3 -m http.server 8765 --directory tools/webauthn-testbench
```

Run browser pages on `http://localhost`, not `127.0.0.1`: WebAuthn's RP ID is
`localhost`.
