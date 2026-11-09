# Handoff: starting the Cryptnox helper investigation (2026-11-09)

Seeded from the HID-HOP dongle session. Read `README.md` first: goal,
known-vs-to-verify table, approaches A/B/C, phases.

## The ask (from the owner)

Make the **Cryptnox USB card reader + card** work for the same browser
experiments as the HID-HOP dongle:
- FIDO2/WebAuthn sign-in;
- continuous request signing of AJAX calls to a local API, with live checks,
  attacks and latency analytics.

The owner expects a **driver for macOS and Windows** may be needed, to "behave
how we want". Establish what's truly needed before writing one.

## State

- Nothing about the card is verified yet. No reader was attached when this was
  seeded (`system_profiler SPUSBDataType` showed none).
- Tools copied from `hid-hop-firmware` (master `0cd3afe`):
  - `tools/signing-console/`: unchanged; it still talks to the dongle over Web
    Serial. The API side (RFC 9421 verification, checks, attacks, benchmark) is
    transport-agnostic. Replace the page's `Dongle` class (Web Serial) with a
    card transport.
  - `tools/webauthn-testbench/`: register / sign in with UV required; shows
    UP/UV flags.
  - `reference/`: the dongle's continuous-signing design and Python demo.
  - `scripts/probe_card.py`: new, untested. Lists PC/SC readers, SELECTs the
    FIDO AID, runs CTAP2 GetInfo via `fido2.pcsc`. Read-only.
- Python venv: create `.venv` here from `requirements.txt`. The dongle repo
  used `/tmp/hidhop-fido-check`, which may be gone after a reboot.

## Update 2026-11-09: helper built

`helper/cryptnox_helper.py` + console swapped to it; see README "The helper".
Verified with a software card (`tests/test_flow.py`, and the page in
Chromium). Reader verified as "Cryptnox NFC" on Apple's CCID driver. Card not
yet tested: next is placing it and running `scripts/probe_card.py`, then the
console against the real card. Port 8766 is often taken by the dongle
console from `hid-hop-firmware`; use `CONSOLE_PORT=8768`.

## First steps

1. Plug in the reader and card. Record the models: `system_profiler
   SPUSBDataType SPSmartCardsDataType`.
2. `python scripts/probe_card.py`, and note the ATR, whether there's a FIDO
   applet, and GetInfo.
3. Look up Cryptnox's documentation and SDK for the card's applets/APDUs.
   Confirm curve support (P-256?) and whether it can sign arbitrary digests.
4. Windows: test whether Chrome/Edge WebAuthn uses the card through the reader
   natively.
5. macOS: find out what a virtual CTAPHID device needs (entitlement /
   DriverKit) before coding one.

## Working agreements carried over

- Work on a single `master` branch; commit locally; **don't push** without the
  owner's go-ahead.
- File a doc (`doc-submit`) with a screenshot only when something works end to
  end and you've seen it.
- Hardware tests: the owner is at the device. Use spoken prompts (`say`) when a
  physical action is needed at a precise moment.
- Mark claims as verified or to-verify; don't present guesses about Cryptnox
  hardware or OS driver rules as fact.
