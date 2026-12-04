# Security review: card sessions, attestation and the confirm window (2026-12-03)

Reviewed: `feature/card-session` at `1de6efa` (helper 0.6.0, extension 0.5.0), the diff from
`118681b`. Reviewer: an independent critic briefed by the security lane with the code and the
earlier review (`card-path-helper-installer-review-2026-12-03.md`, findings F1–F24 and R-1–R-6),
not with the author's conclusions. The security lane checked the two medium findings against the
code itself.

How it was checked:
- the helper's Swift tests: 34 tests, no failures (the branch's 27 and 7 of the reviewer's), run
  on a copy of `1de6efa`;
- the extension's card rules browser test, 30 of 30;
- proofs of concept in a headless Chromium with a throwaway profile and a stand-in helper;
- `SCARD_READERSTATE` compiled against the macOS SDK's PC/SC header and against `cpcsc.h`: both
  give size 61 and identical field offsets.

No card, reader or other device was used. Nothing here has been seen on hardware.

## Verdict

- **Fit to merge into the line:** yes. Apart from the new time limit (S1, S2), nothing in the
  branch makes the line less safe, and it fixes more than it adds.
- **Fit to release:** no, until S1 and S7 are fixed and F5 is seen on hardware (below). S1 and S7
  were fixed and re-checked the same day (see the re-check section).

## Status of earlier findings at `1de6efa`

| Id | Status | Where | Basis |
|---|---|---|---|
| F5 | Fixed in the Swift helper by reading: `status` makes no connection, and every command to the card sits between one begin and one end of a PC/SC transaction on every exit. Not fixed in the Python helper. Not yet seen on macOS hardware | `Readers.swift:43-65`, `main.swift:61-94`, `cpcsc.h:25-38` | Read; call order and layout run |
| F8 | Fixed in the Swift helper: unless the site asks for `direct` or `indirect`, the response carries format `none`, an empty statement and a zeroed AAGUID, and `getAuthenticatorData()` matches; `enterprise` and unknown values count as none; the window says when a site asks | `WebAuthnClient.swift:295-305`, `confirm.js:55-57` | Read; run; browser PoC |
| F10 | Fixed for what is written now (fixed words, owner-only modes, capped); older logs that name sites can remain (S8) | `Host.swift:106-119`, `main.swift:101-122`, `native_host.py:176-211` | Read; run |
| F15 | Mostly fixed: two FIDO2 cards are both refused and a card that lies about itself cannot win; the reader named in the window is the first one holding any card (S6) | `Readers.swift:43-65` | Read; run |
| F19 | Partly fixed: the `user.id` length limit and enforced credProtect are done; transports never reach the page (S4); the rest is open (S5) | `WebAuthnClient.swift:232-241,317`, `inject.js:52,67` | Read; run; browser PoC |
| F22 | Fixed: the tries left are shown, a blocked PIN is never sent, and a page can cause no PIN tries; S1 is new | `WebAuthnClient.swift:214-222`, `confirm.js:65-98` | Read; run; browser PoC |
| R-1 | Narrowed, not closed (S3) | `confirm.js:19-22,113-119` | Browser PoC |
| R-2 | Fixed: on a hand-back the page learns only that it was handed back | `background.js:114-116` | Read; browser PoC |
| R-3 | Fixed: the 10 s to 5 min limit held against every odd input tried; it also closes a window in use (S1, S2) | `background.js:99-103` | Run; browser PoC |
| R-4 | Fixed in the extension and the helper: 16 spellings of an IP address (IPv6, bracketed, decimal, hex, octal, short, percent-encoded, full-width) are refused | `background.js:24-28`, `WebAuthnClient.swift:47-62` | Run |
| R-5 | Fixed in the Swift helper only | `Readers.swift:43-48` | Read |
| R-6 | Unchanged; errs on the safe side | `background.js:41-47` | Read |

## New findings

| Id | Severity | Finding | Basis |
|---|---|---|---|
| S1 | Medium | The confirm window can be closed while the person types the card PIN: by the time limit (chosen by the page, 10 s at least), or by the page itself, since a `location.hash` change or `history.pushState` makes the tab report `loading` (`background.js:118-127, 158-161`) while the page keeps its document. Where the next keystrokes land needs a desktop check; the likely answer is the page | Browser PoC for both closes; the security lane read the code |
| S7 | Medium | The extension does not check which helper answers. Extension 0.5.0 in front of helper 0.5.0 or the Python helper shows the new attestation promise over the old behaviour (attestation to every site, status commands sent to the card) | Read; the security lane confirmed no version check exists |
| S2 | Low | The time limit fires during a card operation: the page gets `NotAllowedError` while the card goes on and makes the key, and the result is discarded | Browser PoC |
| S3 | Low | R-1 remains in part: a one-pixel pointer change counts as "moved" and is never reset; the page's request decides the window's layout, and with an RP line and the attestation note "Use card" covers 33 of the 41 px where "Cancel" was in the plain window; windows can reopen with no user gesture (four in a row) | Browser PoC; geometry run |
| S4 | Low | `inject.js:52,67` hard-codes the transports as `nfc`, so the helper's answer never reaches the page | Browser PoC |
| S5 | Low | A credProtect that is not enforced is never sent to the card; an enforce flag given as the string `"true"`, or `largeBlob: required`, produces a key without it; the `user.id` check comes only after the click | Run |
| S6 | Low | `status` names the reader of a card that is not FIDO2; such cards get a SELECT every 0.3 s for up to 30 s when no FIDO2 card is found | Run |
| S8 | Low | Older helper logs that name sites are removed only lazily: the old Cryptnox log only by the Python helper, and the installer removes neither it nor an earlier HID-HOP log. The removal itself is safe against symlinks | Read; run |
| S9 | Low | The reader tests use stand-in readers; `PCSC`, `MacReader` and `MacCard` are in no test, so the tests would pass on a helper that took no transaction | Read |

Fixes that loosen nothing:
- **S1:** once a window has shown the PIN field or started a card operation, it is never closed
  by the extension. End the request and leave the window for the person to close. Treat only a
  real navigation to a new document as the page leaving.
- **S2:** the limit bounds the wait for the person, not an operation they started.
- **S3:** require real travel of the pointer into the button after the window arms, give the
  buttons fixed positions, and open no new window after a cancel without fresh user activation.
- **S4:** pass the helper's transports, known values only.
- **S5:** send every credProtect level the site asks for, parse the enforce flag strictly, and
  check `user.id` before the window opens.
- **S6:** status names only a reader that holds a FIDO2 card; stop polling cards that are not
  FIDO2.
- **S7:** ask the helper's version and offer the card only from helper 0.6.0.
- **S8:** the package removes both older logs on install.
- **S9:** add a test, or a bench step, that exercises the real PC/SC calls.

## Before release

1. S1 and S7 fixed.
2. F5 seen on hardware: while one helper process holds a transaction, a second is kept out, and
   `SCardGetStatusChange` with a zero timeout behaves as the code expects.
3. The desktop check of the confirm window (focus order, placement, held keys, full screen),
   extended to where keystrokes go after the window closes (S1).

## Re-check of the fixes (2026-12-03, at `bba2006`)

The same reviewer re-checked the fixes for S1, S2 and S7 (`d238c21`, `d89cca0`). Every browser
run put each page on a virtual authenticator, with a self-check that a deliberate hand-back was
answered by it, so no request could reach a real security key. The extension's card rules browser
test passed 51 of 51. The helper's Swift sources are unchanged since the run above.

| Id | Status at `bba2006` | Basis |
|---|---|---|
| S1 | Closed. With the PIN field showing, a fragment change, `pushState`, `window.stop()`, `document.open`/`write` and adding or removing frames all leave the request alive. A reload, a navigation, the asking tab being closed, and the time limit leave the window open with the PIN field emptied and disabled; digits and Enter typed then reach neither the helper nor the page. A request ends only when the page's document goes away or its tab closes (`background.js:144-145, 168`) | Browser PoC; read (the security lane checked the lines) |
| S2 | Closed. An operation started at 6 s under a 10 s limit delivered its result at 12.1 s; if the card then asks for a PIN, no PIN field shows and the request ends; nothing starts after the limit; nothing is delivered to a page that has navigated away | Browser PoC; read |
| S7 | Closed. Eleven old or malformed version answers got no window, and the helper was sent nothing but the version request; a development helper is announced on its own alert line; the package script refuses a version that is not a plain `X.Y.Z` | Browser PoC; read; the package check line run |
| S3, S4, S5, S6, S8 | Unchanged | Read |

New, all Low:
- **U1:** a running operation has no ceiling, so a busy or stuck helper holds the card path past
  the limit until the person closes the window. A page cannot cause this alone. Fix: a ceiling on
  the working state, after which the window is told (never closed), and a transaction timeout in
  the helper.
- **U2:** Escape closes the ended window. Fix: ignore Escape once the request has ended.
- **U3:** the package script's version check is line-based, so a version with an embedded newline
  passes. Fix: match the whole string.

Verdict after the re-check:
- **Install on a Mac with helper 0.6.0:** fit, judged with a stand-in helper; the package was
  not examined.
- **Release:** fit apart from the F5 hardware check and the desktop check of the confirm window.
  The desktop check also covers S1 with a person typing, whether a page's `alert()` or the
  browser's own sign-in sheet can take the keyboard from the confirm window, and the
  back-forward cache.

## Found sound

- Nothing in the diff registers a native host, changes `allowed_origins`, or widens what pages
  may send.
- The diff's content is fit to publish.
- The `SCARD_READERSTATE` layout matches the macOS header.
- A page can cause no PIN tries, and a blocked PIN is never sent.

## Not settled

- PC/SC transaction exclusion on macOS, and `SCardGetStatusChange` with a zero timeout (hardware).
- Where the keyboard goes when the window closes, and where successive windows appear (desktop).
- Whether the service worker's five-minute event limit races the 300 s timer.
- Whether any supported card has a per-card attestation certificate.
- Which `fido2` library version the Python helper runs with.
