# Security review: signing sessions v2 in the helper and the signing console (2026-12-06)

Scope: the native helper's `/sess` frames (`helper/cryptnox_helper.py`), the signing console
(`tools/signing-console/server.py`, `index.html`, including the browser-only signer) and
`reference/signature_input.py`, ported to session protocol v2 (frames draft 3), to land together
with the stick's v2 firmware. Reviewed at `9b9098e`; fixes re-checked at `ceaf734`; the re-check's
three Low items closed in `f0b27b4`.

Method: an independent critic, briefed with the code, the frames draft, the helper requirements
and the stick's reviewed implementation, not with the author's conclusions. Desktop only: no
browser, no real card or reader, no stick, no real sleep. Shared test vectors recomputed
independently. Sessions remain a lab feature.

## Verdict

Cleared to land after the re-check, with three Low items (R1 to R3 below) fixed in the same
change. All three are closed in `f0b27b4`.

## Findings at 9b9098e and their status at ceaf734 and f0b27b4

| # | Severity | Finding | Status |
|---|---|---|---|
| H1 | High | The helper listened on 127.0.0.1 only while the page called `localhost`; a local program holding `[::1]` on the same port could relay ACTIVATE and learn the session handle. | Closed: both servers hold the port on 127.0.0.1 and ::1 without reuse, refuse to start if either is taken, and answer only to `Host: localhost:<port>`. The page stays on `localhost` because a WebAuthn RP ID cannot be an IP address. A program holding the port before the helper starts is outside what the handle covers (design note). |
| H2 | Medium | All limits ran on a monotonic clock that stops while the computer sleeps. | Closed: a session ends when wall and monotonic time part by more than 2 s; the console forgets pending sign-ins after such a jump. |
| H3 | Medium | `/status` gave recent events to any caller and did not check Host. | Closed: other callers get only `{"running": true}`, a wrong Host gets 421; the rest closed with R1 (`f0b27b4`). |
| H4 | Low | The helper signed signature bases the stick refuses. | Closed: the stick's base rules, with the remaining differences refusing more. |
| H5 | Medium | A `?helper=` link could point the console, PIN prompt included, at any server. | Closed: the page no longer reads `?helper=` (R2, `f0b27b4`). |
| H6 | Low | An expired session kept its key until the next message. | Closed: expiry ends the session at once and drops the key. |
| H7 | Low | The right handle from another allowed origin left the session alive. | Closed: it ends the session. |
| H8 | Low | Cross-site POSTs could fill the console's pending table. | Closed: a POST with a foreign Origin is refused. |
| H9 | Low | The page's own signer did not apply the base rules its comment claimed. | Closed: the same checks as the helper. |
| H10 | Low | The console page could be framed. | Closed: `frame-ancestors 'none'` and `X-Frame-Options: DENY`. |
| H11 | Low | Page failure paths left helper sessions open. | Closed, the last two paths with R3 (`f0b27b4`). |
| H14 | Info | Verifier details (range of `created`, low-S). | Closed. |

## Found at the re-check (all Low)

- **R1.** A second allowed origin still sees "session opened" and "session ended" in the events
  list, while the design note says whether a session is open is told only to the origin that
  opened it. Fix the filter (or the sentence) before the note is published.
  **Closed in `f0b27b4`:** events that belong to one page origin (its session opening and ending,
  its sign-ins, its failed requests) are listed only to that origin; tested with a second allowed
  origin reading the events.
- **R2.** `?helper=` accepts any localhost port, so a local program that opens the console with its
  own port receives what the page sends the helper. Accept only the helper's own port, or drop the
  parameter. **Closed in `f0b27b4`:** the page no longer reads `?helper=`; the console server writes
  the helper's port into the page from its own settings, on `localhost`. Tested with three links,
  another localhost port among them.
- **R3.** Two page paths drop a session without CLOSE: the status poll racing ACTIVATE, and the
  drop before PREPARE. **Closed in `f0b27b4`:** the poll ends only the session it asked about and
  sends CLOSE; a new sign-in sends CLOSE for the open session first (tested in the browser).

## Notes

- The 2 s clock tripwire fails closed. Normal clock steering can use it up over several hours, so
  a long session may end early.
- Python cannot wipe every copy of a secret; the handle's buffer is overwritten on end.
- Not checked: browsers, a real sleep, the real card and its reader path. Those come with the
  bench run of the stick's v2 firmware.
