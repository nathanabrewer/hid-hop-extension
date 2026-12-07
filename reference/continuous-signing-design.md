# Signing sessions on the card path: protocol v2

Status: experiment, lab only. The helper (`helper/cryptnox_helper.py`,
`/sess`) and the signing console's page signer speak protocol v2, checked
against a software card (`tests/test_flow.py`). The console's server
(`tools/signing-console/server.py`) speaks protocol v3, the dongle's fix for
the first limit in section 6: it opens a session only with the stick's
binding, which v2 can't make, so it refuses every session the helper or the
page signer starts (`tests/console_v3_test.py`). The v2 tests reach the
console's request verifier through a stand-in for the removed v2 sign-in that
exists only in the tests. Protocol v1 opened a session with a real Cryptnox
card in Chrome on 2026-11-09; v2 has not run on a real card yet, and v3 has
not been seen working on a stick.

Protocol v2 was the HID-HOP dongle's signing-session protocol, byte for byte.
The dongle has moved to v3; its design, with its log, its transports and what
its hardware adds, is `docs/continuous-signing-design.md` in the
`hid-hop-firmware` repository. This note keeps to what the card path does.

## 1. Goal

A web application signs every API request (RFC 9421, `ecdsa-p256-sha256`)
with a session key, after one FIDO2 sign-in with the card. The server can tell
that each request was signed in that session, in order, while the sign-in was
valid. A stolen cookie or bearer token is useless on its own.

## 2. Flow

The v2 flow, as the helper and the page signer run it. The console's finish
now also requires the stick's binding (section 5), so this flow ends there.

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
issued values too old. A session past its time limit has ended, so the
helper, like the stick, answers 0x02 to every message after it; 0x04 is
kept for other signers.

Shared vectors, which the dongle, the helper, the console's server and its
page all compute: server_nonce 00..0f, pub 40..7f, ttl 900, server_time
1767225600 give the challenge
`47d5db0c44bf2d0843db295047525ccf2d42c46c262680b60b94fba3c7f1dd81`;
page_secret a0..af and half b0..bf give the handle
`de4b9d57e7d0d006b5b40c5568a95364`.

## 4. What the helper enforces

- **Where it listens.** The page calls `http://localhost:8767`, and
  `localhost` can resolve to 127.0.0.1 or ::1. The helper holds the port on
  both, with address and port reuse off, and refuses to start if either is
  taken (it closes whatever it bound and says why). Every request must carry
  `Host: localhost:8767`; any other name, an IP literal included, gets 421,
  so a DNS name rebound to this computer reaches nothing.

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
  as when no session is open, so the sender learns nothing. The right handle
  from another allowed page origin has leaked: it gets 0x03 and the session
  ends. The handle is never logged, and its buffer is overwritten when the
  session ends.
- **Its own nonce and time.** The nonce is a per-session counter from 1. The
  helper refuses a base whose parameters differ from what it issued, and
  signs issued values only within 5 seconds of issuing them (0x0A, after
  which the page asks again with BEGIN). Each signing attempt spends the
  issued values, whatever its outcome.
- **The stick's base rules.** A base is at most 1536 bytes of printable
  ASCII and line breaks; one line per covered component, in the listed
  order, then the parameters; at most 16 components, each named `@?[a-z0-9._-]+`,
  listed once, never `@signature-params`; parameters read structurally (RFC
  8941 strings and integers), exactly `created`, `nonce`, `keyid`, `alg` and
  an optional `tag`, each once; no `#` in the target. Three rules are
  stricter than the stick's, and stay so: `expires` is refused (freshness
  comes from `created`, and the verifiers refuse it too); a tag is at most 64
  of `A-Z a-z 0-9 . _ -` (the stick also takes `:` and `/`); and the target
  must have a path after the origin (the stick also takes `origin?query`).
  The page signer applies the same rules.
- **One origin.** Only requests whose `@target-uri` is on the origin that
  opened the session are signed, and a message whose Origin header names
  another origin is refused. (A local program can send any Origin header; the
  handle, not the header, is what keeps it out of the session. A program
  that held the port before the helper started is outside what the handle
  covers: see section 6.)
- **Ends.** Lifting the card off the reader, the time limit (at most 8
  hours), CLOSE, a message without the handle, the handle from another
  origin, a new PREPARE (logged as "replaced"), or the computer's two clocks
  parting (below) ends the session. A watcher checks twice a second, so the
  key goes at the time limit even when no message comes. Its key and handle
  are not reused.
- **Sleep and clock changes.** Every interval runs on the monotonic clock,
  which stops while the computer sleeps. Beside it the helper keeps the wall
  clock: when the two have moved apart by more than 2 seconds since
  ACTIVATE, in either direction (a sleep, or the clock set), the session
  ends, as the stick's does when USB suspends. A sign-in from before such a
  change opens nothing after it.
- **The generator.** Every draw for a session key and for the helper's half
  passes a draw check across sessions: a draw of one repeated byte, or one
  whose first 16 bytes repeat any of the last 64, fails it, and nothing more
  is drawn until the helper restarts. A signature whose r repeats one of the
  last 64, or equals the session key's own x, is not sent (0x08) and ends
  the session. A failed draw at ACTIVATE opens nothing and drops the
  prepared key.
- **What it shows.** `GET /status` gives the reader, the card and recent
  events only to an allowed page origin; any other caller learns only that
  the helper runs. The events never name an origin or a session, and those
  that belong to one page origin (its session opening and ending, its
  sign-ins, its failed requests) are listed only to that origin; the shared
  ones are the reader, the card and the random generator. Whether a
  session is open is told only to the origin that opened it. The session's
  details go only to the page holding its handle (INFO).
- **Where the page finds the helper.** The console server writes the
  helper's port into the page from its own settings (`CONSOLE_HELPER_PORT`,
  8767 by default); the host is always `localhost`. The page sends the helper
  the session's secret and the card's PIN, so no link can choose that
  address. Every way the page lets go of a session sends CLOSE first.

## 5. What the server does

- **Protocol v3 only.** The challenge is SHA-256("hidhop-session-v3" ||
  server_nonce || session_pub || ttl u32 BE || server_time u64 BE), and the
  finish must carry the stick's binding: 64 bytes, r‖s, an ES256 signature
  on P-256 by the passkey that made the sign-in (the credential the FIDO2
  check returned, matched by its id), over "hidhop-session-bind-v3"
  zero-padded to 37 bytes, the RP ID hash, the client data hash, the server
  nonce with its length, ttl, server_time and SHA-256(session_pub). The
  started sign-in is spent before anything in the finish is read, so every
  refusal leaves nothing behind. There is no v2 route. The vectors are the
  firmware's (`tests/signing/verifier_test.py` there; `tests/console_v3_test.py`
  here).
- `start` returns `server_nonce` and `server_time` (its own clock, whole
  seconds) and remembers both with the key and ttl. The session id is the
  server's own, derived from the key.
- After the sign-in: verifies the assertion and recomputes the challenge from
  what it stored, within 120 seconds of the start, then the binding; then
  trusts the key for at most 8 hours and hands out a clock token.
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
- Every interval is measured on the server's monotonic clock, with the wall
  clock beside it: when the two part by more than 2 seconds between
  requests (a sleep, or the clock set), every session and pending sign-in is
  forgotten.
- Only low-S signatures are accepted, so one signature has one form, and
  `created` must be 1 to 999999999999999.
- Like the helper, the console holds its port on 127.0.0.1 and ::1, refuses
  to start if either is taken, and answers only `Host: localhost:<port>`
  (421 otherwise). A POST whose Origin is another page's is refused (403),
  so another site can't fill its pending sign-ins. Its page is sent with
  `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options:
  DENY`.

## 6. Limits to state plainly

- **Under v2, nothing proves where the session key was made.** The server
  takes `session_pub` from the page and binds the sign-in's challenge to it,
  but nothing shows that the stick or the helper made that key. A script
  running in the origin when the session starts can send its own P-256 key
  instead: the one press then vouches for that key, which signs from
  anywhere, with no stick or card, for up to 8 hours. The helper's checks at
  ACTIVATE do not stop this, because such a script never needs the helper's
  session key. Protocol v3 is the fix: at ACTIVATE the stick signs, with the
  passkey's key, a domain-separated message over the session key it made,
  and the server checks it before trusting the key. The console now requires
  it (section 5). The card's FIDO2 applet signs only standard assertions, so
  the card path can't make a binding and the console refuses its sessions.
  The binding is built and tested on a computer, not yet seen on a stick;
  until it is, sessions are for the lab only.
- **On the card path the helper is the signer.** The session key lives in the
  helper process, not on the card, and the session's clock is this computer's.
  The card proves who opened the session and that it is still on the reader.
  The per-request signatures are only as safe as the helper process: software
  on the same computer that can read its memory can sign with the key. These
  limits belong to the helper; the dongle keeps its key and its clock to
  itself.
- The monotonic clocks do not count time the computer sleeps. The helper,
  the page signer and the console end their sessions when wall and
  monotonic time part by more than 2 seconds, so a sleep ends a session
  instead of stretching its limits: sign in again after waking. A change of
  less than 2 seconds passes.
- **A program that holds the port first.** The helper refuses to start
  beside a program holding 8767 on either loopback address, and no program
  can take either address once it runs. But a program that holds the port
  before the helper starts, or while it is stopped, receives whatever the
  page sends there, the page secret included: the handle does not cover it.
  The helper's refusal to start is the sign of it.
- **Framing is the page's check.** On the card path the helper writes the
  client data itself from the Origin header, so `crossOrigin` is always false
  there and the helper cannot tell whether another site frames the page. The
  console page refuses to be framed (`frame-ancestors 'none'`); a page using
  the helper must do the same.
- While a session is open, the helper signs whatever that origin's page asks,
  with no tap per request. That is what "continuous" means; the time limit,
  the single origin and the card on the reader bound it.
- Python cannot promise that no copy of a secret stays in memory; the helper
  overwrites the handle's buffer and drops the key object when a session ends.
