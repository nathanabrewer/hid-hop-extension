# Reaching a FIDO2 card from a Mac browser: the research (November 2026)

The notes this project started from, kept for the reasoning. The project then
took approach A through Native Messaging: the browser extension and its
native helper in this repository. The virtual-HID route is researched in
`macos-virtual-hid.md`. **K** = known, **V** = to verify, as of the time of
writing; the marks have not been updated since.

## Why the card is harder than the dongle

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
