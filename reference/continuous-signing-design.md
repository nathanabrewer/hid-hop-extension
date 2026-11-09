# Continuous request signing: design

Status: design, 2026-11-08. Nothing here is built yet.

## 1. Goal

A web application we control signs **every API request** with a key held in
the HID-HOP dongle, after one FIDO2 sign-in. The server can then tell that
each request came from the dongle, in order, while the sign-in was valid. A
stolen cookie or bearer token is useless on its own, because each request
needs a fresh dongle signature.

This is the hardware equivalent of Device Bound Session Credentials: the
session key is generated in the dongle and cannot leave it.

Non-goals: signing for arbitrary websites. A session belongs to one origin and
one sign-in.

## 2. Flow

```
page                     dongle (WebHID)              server
 |-- SESSION_PREPARE ------>|  new P-256 session key      |
 |<-- session_pub, sid -----|  (inactive)                 |
 |-- start(session_pub, ttl) -------------------------->  |
 |<-- server_nonce ------------------------------------   |
 |   challenge = SHA-256("hidhop-session-v1" || server_nonce || session_pub || ttl)
 |-- WebAuthn get(challenge) --> (FIDO2 over USB HID; one button press)
 |<-- assertion (authData, sig, clientDataJSON)          |
 |-- SESSION_ACTIVATE(clientDataJSON, server_nonce, ttl) ->|
 |       dongle checks SHA-256(clientDataJSON) is the clientDataHash it signed
 |       last, with UP, within 60 s; challenge matches; type is webauthn.get;
 |       records origin; session active until min(ttl, cap)
 |-- assertion + session_pub ------------------------->  |  verifies assertion
 |                                                      |  with the registered
 |                                                      |  credential, recomputes
 |                                                      |  challenge: trusts
 |                                                      |  session_pub until ttl
 |== per request ==========================================================
 |-- SIGN_BEGIN ----------->|  nonce = counter, created = dongle clock
 |<-- nonce, created, keyid |
 |   page builds the RFC 9421 signature base with those exact params
 |-- SIGN_DATA (chunks) ---->|  streaming SHA-256
 |-- SIGN_FINISH ---------->|  checks the "@signature-params" line carries the
 |<-- signature (r||s) -----|  issued nonce/created/keyid, alg ecdsa-p256-sha256
 |-- request + Signature-Input + Signature -----------> |  verifies, requires
                                                         nonce > last nonce
```

## 3. What the dongle enforces

- **No session without a real sign-in.** Activation needs the client data the
  dongle actually signed, with user presence, in the last 60 seconds, and its
  challenge must commit to this session key. A page can't open a session by
  itself, and can't reuse someone else's assertion.
- **One origin per session.** Taken from the client data. Requests are signed
  only for the session that page opened. (The page origin is what the browser
  put in client data; the dongle trusts the browser for it, the same way FIDO2
  does.)
- **Its own nonce and time.** The nonce is a per-session counter starting at 1.
  `created` is the dongle's clock (from the phone's time anchor). If there is no
  anchor in this power session, the host's time is accepted, but only if it
  never goes backwards. The dongle refuses to sign a base whose parameters
  differ from what it issued.
- **Limits.** The time limit is capped (default 15 minutes, at most 8 hours).
  There's an optional request-count cap. A button press, unplugging or
  SESSION_CLOSE ends it. Only one session at a time in the prototype.
- **The session key never leaves.** It's generated in RAM per session and
  wiped on close. Later it moves into the ATECC608B.

## 4. What the server does

- Registers the user's FIDO2 credential normally (the existing passkey).
- `start`: returns a random `server_nonce` bound to `session_pub` and `ttl`.
- After the assertion: verifies it with the registered credential (RP ID,
  origin, UP, signCount if used). Recomputes the challenge from
  `server_nonce || session_pub || ttl`, then stores
  `{sid, session_pub, expires, last_nonce = 0}`.
- Each request: verifies the RFC 9421 signature (`ecdsa-p256-sha256`, covered
  components at least `@method @target-uri content-digest` and `created`,
  `nonce`, `keyid`). Requires `nonce > last_nonce` and `created` within a
  small window, and that the session hasn't expired. Then updates
  `last_nonce`.

## 5. Audit log

One record per session, not per request, so the 64-entry ring doesn't fill
up: origin, opened (dongle time), closed, number of signatures, how it ended.
The phone syncs it like sign-ins.

## 6. Transports

1. **Prototype: USB serial (JSONL)**, driven by a Python demo that plays the
   browser (python-fido2 for WebAuthn) and the server. Proves the protocol.
2. **WebHID:** a 5th, vendor-defined HID interface (usage page 0xFF00) for
   Chrome/Edge pages. Browsers block FIDO and keyboard collections in WebHID,
   so it needs its own interface. It carries the same messages. WebUSB is
   possible but needs a vendor-class interface and WinUSB descriptors on
   Windows, for no gain over WebHID.
3. **iOS:** the same messages over the BLE command link, for a native app.

## 7. Limits to state plainly

- While a session is open, the dongle signs whatever that origin's page asks,
  with no press per request. That's what "continuous" means; the time limit,
  the single origin and the log bound it.
- On today's dongle (plain flash) the device is the trust anchor only against
  software attackers. Physical key extraction needs the secure element to
  resist it. Session keys are in RAM only, so extracting them needs a live
  attack during the session.

## 8. Phase 2: encryption with the same session key

Signing stops a man-in-the-middle from changing, forging or replaying
requests, but not from reading them. TLS already encrypts on the wire; what
encryption adds is protection from a middlebox that can see inside TLS: a
TLS-inspecting proxy, a rogue root CA, or a compromised CDN or load balancer.

- At `start`, the server also sends an ephemeral P-256 public key. It's
  included in the challenge the FIDO2 sign-in commits to, so it's
  authenticated by the same button press.
- The dongle runs ECDH between the session key and the server key, and derives
  per-direction AEAD keys with HKDF. Bodies are encrypted in HPKE (RFC 9180)
  style with AES-256-GCM; the request signature then covers the ciphertext
  (`content-digest` of the encrypted body).
- **Where the plaintext lands decides who is protected:**
  - Decrypted in the **page**: this beats network and TLS-inspecting
    attackers, but not malware in that browser.
  - Decrypted **only on the dongle or the phone** (a secret shown on the
    phone, or typed by the dongle): this also beats a compromised computer.
    This is the mode the password-fill design wants.
- The dongle does the AEAD itself, so the session secret never leaves it.
  Throughput is bounded by USB HID (~64 KB/s), which is fine for API payloads
  but not for bulk data. Bulk data should use a per-message key the dongle
  unwraps for the page, which gives up the compromised-computer property.
