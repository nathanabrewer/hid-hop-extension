# Signing sessions on the card path: protocol v2

Status: experiment. The helper (`helper/cryptnox_helper.py`, `/sess`) and the
signing console (`tools/signing-console/`) speak protocol v2, checked against a
software card (`tests/test_flow.py`). Protocol v1 opened a session with a real
Cryptnox card in Chrome on 2026-11-09; v2 has not run on a real card yet.

This is the HID-HOP dongle's signing-session protocol, byte for byte, so the
console only swaps its transport. The dongle's own design, with its log, its
transports and what its hardware adds, is `docs/continuous-signing-design.md`
in the `hid-hop-firmware` repository; this note keeps to what the card path
does.

## 1. Goal

A web application signs every API request (RFC 9421, `ecdsa-p256-sha256`)
with a session key, after one FIDO2 sign-in with the card. The server can tell
that each request was signed in that session, in order, while the sign-in was
valid. A stolen cookie or bearer token is useless on its own.

## 2. Flow

```
page                        helper (/sess)                      server
 |-- PREPARE -------------->|  new P-256 session key; sid = SHA-256(pub)[0..8]
 |<-- sid, pub -------------|
 |-- start(session_pub, ttl) --------------------------------------->|
 |<-- server_nonce, server_time, sid ---------------------------------|
 |   challenge = SHA-256("hidhop-session-v2" || server_nonce || pub
 |                       || ttl u32 BE || server_time u64 BE)
 |-- sign-in with the card (/webauthn/get, challenge) ->|  card on the reader = presence
 |-- ACTIVATE(server_nonce, ttl, server_time, page_secret, clientDataJSON) ->|
 |       helper checks: the client data is what the card signed for this
 |       origin in the last 60 s, with presence; the challenge commits to
 |       this key, ttl and server_time; type webauthn.get; not cross-origin
 |<-- expires_in, helper_half, origin
 |   handle = SHA-256("hidhop-session-v2-handle" || page_secret || helper_half)[0..16]
 |-- finish(session_pub, assertion) -------------------------------->|  verifies the sign-in,
 |<-- clock_token -----------------------------------------------------|  recomputes the challenge
 |-- the clock check: a signed POST /api/session/clock, tag=clock_token ->|  takes the clock offset
 |== per request ======================================================
 |-- SIGN(handle, signature base) ->|  checks the base carries the nonce,
 |<-- r||s, next nonce, next created |  created and keyid it issued
 |-- request + Signature-Input + Signature ------------------------->|  verifies; nonce > last
```

## 3. Frames

Status byte first in every answer. The same frames as the dongle's.

| Op | Request | Answer (after the status byte) |
|---|---|---|
| 0x01 PREPARE | (empty) | sid[8] pub[64] |
| 0x02 ACTIVATE | nlen u8, server_nonce[nlen] (16 to 64 bytes), ttl_s u32 LE, server_time_s u64 LE, page_secret[16], clientDataJSON | expires_in_s u32 LE, helper_half[16], origin |
| 0x03 BEGIN | handle[16] | nonce u32 LE, created u64 LE, sid[8] |
| 0x04 DATA, 0x05 FINISH | handle[16], ... | the helper has neither: 0x01 (SIGN takes the whole base) |
| 0x06 CLOSE | handle[16] | (empty) |
| 0x07 INFO | handle[16] | active u8, expires_in_s u32 LE, signed u32 LE, origin |
| 0x08 SIGN | handle[16], base | r‖s[64], next nonce u32 LE, next created u64 LE |

Statuses: 0x00 ok, 0x01 invalid, 0x02 no session, 0x03 not authorized,
0x04 expired, 0x05 parameters mismatch, 0x06 too long, 0x07 clock, 0x08
random, 0x09 no card on the reader (the dongle uses 0x09 for its log), 0x0A
issued values too old.

Shared vectors, which the dongle, the helper, the console's server and its
page all compute: server_nonce 00..0f, pub 40..7f, ttl 900, server_time
1767225600 give the challenge
`47d5db0c44bf2d0843db295047525ccf2d42c46c262680b60b94fba3c7f1dd81`;
page_secret a0..af and half b0..bf give the handle
`de4b9d57e7d0d006b5b40c5568a95364`.

## 4. What the helper enforces

- **No session without a real sign-in.** ACTIVATE needs the client data the
  card signed through this helper, for the same origin, with presence, in the
  last 60 seconds, and one sign-in opens one session.
- **The server's time is the session's clock.** Every `created` is the
  server_time the challenge commits to, plus whole seconds of the helper's
  monotonic clock since ACTIVATE. Nothing the page sends later moves it. A
  host that passes another server_time changes the challenge, and the
  server's check of the sign-in then fails. A server_time outside 1 to
  999999999999999 (an RFC 8941 integer) is refused with 0x07.
- **A handle only the opener holds.** The page sends a fresh 16-byte secret
  in ACTIVATE (one repeated byte, such as zeros, is refused with 0x01); the
  helper answers with its own half, a hash of 32 bytes from the system
  generator, never raw generator output. Every later message starts with
  the handle, compared in constant time. A wrong, short or missing handle
  while a session is open ends that session and gets 0x02, the same answer
  as when no session is open, so the sender learns nothing. The handle is
  never logged, and its buffer is overwritten when the session ends.
- **Its own nonce and time.** The nonce is a per-session counter from 1. The
  helper refuses a base whose parameters differ from what it issued, and
  signs issued values only within 5 seconds of issuing them (0x0A, after
  which the page asks again with BEGIN). Each signing attempt spends the
  issued values, whatever its outcome.
- **One origin.** Only requests whose `@target-uri` is on the origin that
  opened the session are signed, and a message whose Origin header names
  another origin is refused. (A local program can send any Origin header; the
  handle, not the header, is what keeps it out of the session.)
- **Ends.** Lifting the card off the reader, the time limit (at most 8
  hours), CLOSE, a message without the handle, or a new PREPARE (logged as
  "replaced") ends the session. Its key and handle are not reused.
- **The generator.** Every draw for a session key and for the helper's half
  passes a draw check across sessions: a draw of one repeated byte, or one
  whose first 16 bytes repeat any of the last 64, fails it, and nothing more
  is drawn until the helper restarts. A signature whose r repeats one of the
  last 64, or equals the session key's own x, is not sent (0x08) and ends
  the session. A failed draw at ACTIVATE opens nothing and drops the
  prepared key.
- **What it shows.** `GET /status` tells an allowed page only whether a
  session is open. The session's details go only to the page holding its
  handle (INFO).

## 5. What the server does

- `start` returns `server_nonce` and `server_time` (its own clock, whole
  seconds) and remembers both with the key and ttl. The session id is the
  server's own, derived from the key.
- After the sign-in: verifies the assertion and recomputes the challenge from
  what it stored, within 120 seconds of the start; then trusts the key for
  at most 8 hours and hands out a clock token.
- The clock check: the session's first signed request must carry
  `tag="<clock_token>"` and arrive within 5 seconds of the token. The offset
  between the session's clock and the server's is taken from it. Before it,
  every other request is refused; a late one makes the server forget the
  session.
- Each later request: `created` at most 300 seconds old and at most 5 seconds
  ahead, both allowing for 600 ppm of clock drift since the clock check, in
  the direction that refuses more; a verified request further ahead makes the
  server forget the session. `expires` is refused: freshness comes from
  `created`. The nonce must rise. A session idle for 10 minutes is forgotten.
- Every interval is measured on the server's monotonic clock.

## 6. Limits to state plainly

- **On the card path the helper is the signer.** The session key lives in the
  helper process, not on the card, and the session's clock is this computer's.
  The card proves who opened the session and that it is still on the reader.
  The per-request signatures are only as safe as the helper process: software
  on the same computer that can read its memory can sign with the key. These
  limits belong to the helper; the dongle keeps its key and its clock to
  itself.
- The helper's monotonic clock does not count time the computer sleeps. After
  a sleep, a verifier on another machine sees `created` as old and refuses the
  requests: sign in again.
- While a session is open, the helper signs whatever that origin's page asks,
  with no tap per request. That is what "continuous" means; the time limit,
  the single origin and the card on the reader bound it.
- Python cannot promise that no copy of a secret stays in memory; the helper
  overwrites the handle's buffer and drops the key object when a session ends.
