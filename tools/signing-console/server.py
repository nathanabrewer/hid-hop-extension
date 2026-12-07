#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Local API service for the HID-HOP continuous-signing console.

A local demonstration, not a service to copy as it is: registration and
session start need no authentication, there is one user, and all state is in
memory. A real service authenticates its users, keys sessions to them, and
keeps the checks below.

Serves the console page and a small "bank" API on http://localhost:8766.
`localhost` can resolve to 127.0.0.1 or ::1, and a program holding the other
address would get the console's origin. So the server holds the port on both
loopback addresses, without sharing it, and refuses to start if either is
taken. The page stays at localhost because a WebAuthn RP ID cannot be an IP
address. Every request must name localhost and the port in its Host header,
and a POST from another page origin is refused.
Every /api/* call except the sign-in endpoints must carry an RFC 9421
signature made with the session key (signing-session protocol v3, see
reference/continuous-signing-design.md). A session key is trusted only with
its binding: a signature, by the passkey that made the sign-in, over a
message naming that key. Without one, a script in the page could have sent
a key of its own. There is no session without a binding and no older
protocol to fall back to. Only the stick makes a binding, with the passkey's
own key: the card behind the extension's helper signs only standard
assertions, and the page signer has no passkey key, so this server refuses
their sessions. That refusal is intended. Each response
reports the checks the server ran, and how long verification took
(Server-Timing).

    python server.py            # needs: fido2, cryptography
    CONSOLE_PORT=8768 python server.py   # another port; start the helper with
                                         # --allow-origin http://localhost:8768

State is in memory: restart the server to forget passkeys and sessions.
"""
import base64
import collections
import errno
import hashlib
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from fido2.cose import ES256
from fido2.server import Fido2Server
from fido2.webauthn import (AuthenticationResponse, PublicKeyCredentialRpEntity,
                            PublicKeyCredentialUserEntity, RegistrationResponse)

PORT = int(os.environ.get("CONSOLE_PORT", "8766"))
# The page's origin as the browser sees it. Behind an HTTPS proxy (e.g.
# `tailscale serve`, to reach it from a phone) set CONSOLE_ORIGIN to the
# public origin; the WebAuthn RP ID is its host name.
ORIGIN = os.environ.get("CONSOLE_ORIGIN", f"http://localhost:{PORT}").rstrip("/")
RP_ID = urlparse(ORIGIN).hostname
# The helper's port, written into the page. The page sends the helper the
# session's secret and the card's PIN, so its address comes from here, where
# the console starts, and never from a link.
HELPER_PORT = int(os.environ.get("CONSOLE_HELPER_PORT", "8767"))
if not 0 < HELPER_PORT < 65536:
    raise SystemExit("CONSOLE_HELPER_PORT must be a TCP port")
TAG = b"hidhop-session-v3"
BIND_TAG = b"hidhop-session-bind-v3"
BIND_TAG_LEN = 37          # the tag, zero-padded (see binding_message)
BINDING_LEN = 64           # ES256 r || s
MAX_AGE_S = 300            # a signature is accepted at most this long after its created
MAX_AHEAD_S = 5            # created may be ahead of this server's clock by this much at most
TTL_CAP_S = 8 * 3600       # the longest session the stick and the helpers open
PENDING_MAX = 16           # sign-ins started and not yet finished
PENDING_AGE_S = 120        # how long a started sign-in may take to finish
IDLE_S = 600               # a session with no accepted request for this long is forgotten
CLOCK_CHECK_S = 5          # a session's first request, the clock check, must come within this
DRIFT_PPM = 600            # allowance for the signer's clock rate (see verify)
CLOCK_SLIP_S = 2           # wall and monotonic time may part by this much (see forget_stale)
SF_INT_MAX = 999_999_999_999_999            # the largest RFC 8941 integer
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
# Every interval here (sign-in time, clock check, age, drift, idle, lifetime)
# is measured on time.monotonic(), which a change to the computer's clock
# does not move. The wall clock gives only server_time, the label the
# challenge commits to; a signature's created is put on the monotonic clock
# through the offset the clock check measures. The `now` arguments below are
# monotonic seconds.
COMPONENTS = ("@method", "@target-uri", "content-digest", "content-type")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "reference"))
from signature_input import SignatureInputError, parse_signature, session_fields  # noqa: E402

rp = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name="Cryptnox signing console"),
                 verify_origin=lambda o: o == ORIGIN)
lock = threading.Lock()
creds = []                 # registered FIDO2 credentials
pending = {}               # sid -> {state, pub, ttl, nonce, server_time, started}
sessions = {}              # sid -> {sid, key, expires, offset, clock_token, clock_at,
                           #         last_used, last_nonce, signed}
reg_state = {}
ledger = {"checking": 1000, "savings": 250}
log = collections.deque(maxlen=300)
clock_ref = None           # (wall, monotonic) at the last forget_stale


def note(msg, level="info"):
    log.append({"t": time.time(), "level": level, "msg": msg})


def b64(b):
    return base64.b64encode(b).decode()


def content_digest(body):
    return f"sha-256=:{b64(hashlib.sha256(body).digest())}:"


def session_id(session_pub):
    """The signer's session id: the first 8 bytes of SHA-256 of the session
    key, so the server derives it from the key the sign-in vouched for
    instead of taking the page's word for it."""
    return hashlib.sha256(session_pub).digest()[:8].hex()


def effective_ttl(ttl):
    """The lifetime the stick and the helpers give a session asked for `ttl` seconds."""
    return min(max(ttl, 1), TTL_CAP_S)


def session_challenge(server_nonce, session_pub, ttl, server_time):
    """The challenge the sign-in must carry (protocol v3): SHA-256 of the tag,
    the nonce, the session key (x || y), ttl as 4 bytes and this server's
    time as 8 bytes, both big-endian. The signer counts every `created` from
    that time, so the host has no say in the session's clock."""
    return hashlib.sha256(TAG + server_nonce + session_pub + ttl.to_bytes(4, "big")
                          + server_time.to_bytes(8, "big")).digest()


def binding_message(rp_id_hash, client_data_hash, server_nonce, session_pub, ttl, server_time):
    """What the stick signs at ACTIVATE with the key of the credential that
    made the sign-in (protocol v3): the tag zero-padded to 37 bytes, the RP
    ID hash, the client data hash, the nonce's length and the nonce, ttl (as
    the page sent it) as 4 bytes and the server's time as 8 bytes, both
    big-endian, and last SHA-256 of the session key (x || y). Built here
    only from this server's own values."""
    if len(server_nonce) > 64:
        raise ValueError("a server nonce is at most 64 bytes")
    return (BIND_TAG.ljust(BIND_TAG_LEN, b"\0") + rp_id_hash + client_data_hash
            + bytes([len(server_nonce)]) + server_nonce + ttl.to_bytes(4, "big")
            + server_time.to_bytes(8, "big") + hashlib.sha256(session_pub).digest())


def check_binding(cred, binding, p, client_data_hash):
    """The binding must be a signature by `cred`, the credential whose
    assertion was just verified (never another credential of the same
    person), over the message built from what this server stored when the
    sign-in started. Only ES256 on P-256 is accepted, as the stick makes."""
    if not isinstance(binding, (bytes, bytearray)) or len(binding) != BINDING_LEN:
        raise ValueError("the session's binding is missing or not 64 bytes")
    key = cred.public_key
    if not isinstance(key, ES256) or key.get(-1) != 1:
        raise ValueError("the credential is not ES256 on P-256")
    msg = binding_message(hashlib.sha256(RP_ID.encode()).digest(), client_data_hash,
                          p["nonce"], p["pub"], p["ttl"], p["server_time"])
    der = encode_dss_signature(int.from_bytes(binding[:32], "big"),
                               int.from_bytes(binding[32:], "big"))
    try:
        key.verify(msg, der)
    except InvalidSignature:
        raise ValueError("the binding does not verify: the stick did not make this session key")


def forget_stale(now=None, wall=None):
    """Drop sign-ins started more than PENDING_AGE_S ago, sessions whose
    clock check did not come in time, and sessions idle for more than IDLE_S
    or past their lifetime. A session the signer has ended (the card lifted,
    a message without its handle) can no longer sign a close, so the idle
    limit is what makes the server stop trusting its key soon.

    The monotonic clock stops while the computer sleeps, which would stretch
    every one of those limits. So the wall clock is kept beside it: if the
    two have moved apart by more than CLOCK_SLIP_S since the last call (a
    sleep, or the clock set), every session and pending sign-in is
    forgotten."""
    global clock_ref
    now = time.monotonic() if now is None else now
    wall = time.time() if wall is None else wall
    with lock:
        ref, clock_ref = clock_ref, (wall, now)
        if ref and abs((wall - ref[0]) - (now - ref[1])) > CLOCK_SLIP_S:
            if sessions or pending:
                note(f"the computer slept or its clock changed: {len(sessions)} sessions and "
                     f"{len(pending)} sign-ins forgotten", "bad")
            sessions.clear()
            pending.clear()
            return
        for sid in [k for k, p in pending.items() if now - p["started"] > PENDING_AGE_S]:
            del pending[sid]
        for sid in [k for k, s in sessions.items()
                    if now - s["last_used"] > IDLE_S or now >= s["expires"]
                    or (s["offset"] is None and now - s["clock_at"] > CLOCK_CHECK_S)]:
            del sessions[sid]


class InUse(ValueError):
    """A session with this key is already open, or its sign-in started."""


class Busy(ValueError):
    """Too many sign-ins are waiting."""


def start_session(pub, ttl, now=None, wall=None):
    """Start a sign-in that opens a session for `pub`; returns (sid,
    server_nonce, server_time, WebAuthn options). The id is the server's own,
    from the key. The challenge commits to the ttl the page asked for, as the
    signer computes it (the signer and this server both cap it), and to this
    server's wall-clock time, which fixes the session's clock."""
    now = time.monotonic() if now is None else now
    wall = time.time() if wall is None else wall
    sid = session_id(pub)
    nonce, server_time = os.urandom(32), int(wall)
    challenge = session_challenge(nonce, pub, ttl, server_time)
    with lock:
        if sid in sessions or sid in pending:
            raise InUse("a session with this key is already open or signing in")
        if len(pending) >= PENDING_MAX:
            raise Busy("too many sign-ins waiting; finish one first")
        opts, state = rp.authenticate_begin(creds, user_verification="discouraged", challenge=challenge)
        pending[sid] = {"state": state, "pub": pub, "ttl": ttl, "nonce": nonce,
                        "server_time": server_time, "started": now}
    return sid, nonce, server_time, opts


def activate_session(sid, assertion, binding, now=None):
    """The sign-in for a started session came back with the stick's binding.
    The started sign-in is spent first, before anything in the request is
    read, so every refusal (a malformed assertion or binding included) leaves
    nothing behind. Then the sign-in is checked within PENDING_AGE_S of the
    start and against the challenge stored then (the FIDO2 library compares
    the client data's challenge with it, so an older challenge or another
    time is refused), then the binding under the credential that made the
    sign-in, and only then is the key trusted. `assertion` is the
    credential's JSON as the page sent it; `binding` is hex. Returns the
    session's lifetime in seconds and the token for its clock check."""
    with lock:
        p = pending.pop(sid, None)
    if p is None:
        raise ValueError("no sign-in was started for this key")
    now = time.monotonic() if now is None else now
    if now - p["started"] > PENDING_AGE_S:
        raise ValueError(f"the sign-in took more than {PENDING_AGE_S} s; start again")
    if not isinstance(binding, str) or len(binding) != 2 * BINDING_LEN:
        raise ValueError("the stick's binding (64 bytes, hex) is required")
    binding = bytes.fromhex(binding)
    response = AuthenticationResponse.from_dict(assertion)
    cred = rp.authenticate_complete(p["state"], creds, response)
    # The library returns the credential whose id is the response's rawId;
    # match it here as well, so the binding is checked under that key and no
    # other whatever the library does.
    matched = [c for c in creds if c.credential_id == response.raw_id]
    if len(matched) != 1 or matched[0] is not cred:
        raise ValueError("the sign-in's credential is not the one registered under its id")
    check_binding(cred, binding, p, response.response.client_data.hash)
    return trust_key(sid, p["pub"], p["ttl"], now)


def trust_key(sid, pub, ttl, now):
    """Trust a session key whose sign-in and binding have been checked (only
    activate_session calls it; no request reaches it otherwise), from `now`.
    Returns the session's lifetime in seconds and the token for its clock
    check."""
    accepted = now
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + pub)
    ttl = effective_ttl(ttl)
    # created is server_time plus the signer's clock since ACTIVATE. How far
    # that runs behind this server's clock depends on when the page sent
    # ACTIVATE, which this server cannot see: measuring it from when the
    # sign-in arrived would let a host that held the sign-in back stretch the
    # freshness window by up to PENDING_AGE_S. So the offset is measured by a
    # clock check: the session's first request must carry this token as its
    # tag and arrive within CLOCK_CHECK_S of it. That signature was made after
    # the token went out, on values the signer issued at most 5 s earlier, so
    # the offset taken from it is right to within about 5 s whatever the host
    # does.
    token = base64.urlsafe_b64encode(os.urandom(16)).rstrip(b"=").decode()
    with lock:
        if sid in sessions:
            raise InUse("a session with this key is already open")
        sessions[sid] = {"sid": sid, "key": key, "expires": accepted + ttl,
                         "offset": None, "clock_token": token, "clock_at": accepted,
                         "last_used": accepted, "last_nonce": 0, "signed": 0}
    return ttl, token


def verify(handler, body, now=None):
    """Returns (ok, checks, session) for a signed request."""
    checks = []
    now = time.monotonic() if now is None else now

    def check(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        return ok

    h = handler.headers
    inputs, sigs = h.get_all("Signature-Input") or [], h.get_all("Signature") or []
    if not check("signature headers present, once each", len(inputs) == 1 and len(sigs) == 1):
        return False, checks, None
    # Values are read by the structured-field rules the signer used; see
    # reference/signature_input.py for why splitting on ";" is not enough.
    # It refuses `expires`: freshness comes from created alone.
    try:
        label, params, keyid, nonce, created, tag = session_fields(inputs[0], COMPONENTS)
        raw = parse_signature(sigs[0], label)
    except SignatureInputError as e:
        check("Signature-Input parses", False, str(e))
        return False, checks, None
    check("Signature-Input parses", True, f"keyid {keyid}, nonce {nonce}")
    if not check("created is a time a signer can issue", 1 <= created <= SF_INT_MAX, str(created)):
        return False, checks, None
    with lock:
        s = sessions.get(keyid)
    if not check("keyid is a session a FIDO2 sign-in vouched for", s, keyid):
        return False, checks, None
    idle = now - s["last_used"]
    if not check("session not idle", idle <= IDLE_S, f"{int(idle)} s since its last request"):
        with lock:
            if sessions.get(keyid) is s:
                del sessions[keyid]
        return False, checks, s
    left = s["expires"] - now
    if not check("session not expired", left > 0, f"{int(left)} s left"):
        return False, checks, s
    # created is on the session's clock; + offset puts it on this server's
    # (monotonic) clock. The offset comes from the session's first request,
    # the clock check (see activate_session), and is right to within -6 to
    # +5 s: 5 s of issued age, and up to 1 s of created being whole seconds.
    # After that the signer's clock may drift (a stick's RC oscillator is
    # declared to 500 ppm; the helper's is this computer's): drift is
    # DRIFT_PPM of the time since the clock check, and each limit allows for
    # it in the direction that refuses more. While the clock keeps within
    # DRIFT_PPM, a request is never accepted more than MAX_AGE_S + about 6 s
    # after it was signed. A request that reads further ahead than the
    # allowance, once its signature verifies, shows a clock running faster
    # than that: the session is forgotten, so a fast clock cannot stretch
    # the window.
    clock_check = s["offset"] is None
    too_far_ahead = False
    if clock_check:
        if not check("first request is the clock check", tag == s["clock_token"],
                     "its tag must be the token from the sign-in"):
            return False, checks, s
        late = now - s["clock_at"]
        if not check("clock check came back in time", late <= CLOCK_CHECK_S,
                     f"{late:.1f} s after its token (at most {CLOCK_CHECK_S} s)"):
            with lock:
                if sessions.get(keyid) is s:
                    del sessions[keyid]
            return False, checks, s
        offset = s["clock_at"] - created
    else:
        offset = s["offset"]
        drift = DRIFT_PPM * 1e-6 * max(0.0, now - s["clock_at"])
        age = now - (created + offset)
        # Judged after the signature: an unsigned request must not be able to
        # make the server forget someone's session.
        too_far_ahead = age < -(MAX_AHEAD_S + drift)
        if not too_far_ahead and not check("created is fresh", age <= MAX_AGE_S - drift,
                                           f"made {age:.1f} s ago"):
            return False, checks, s
    if not check("Content-Digest matches body", h.get("Content-Digest") == content_digest(body),
                 f"{len(body)} bytes"):
        return False, checks, s
    target = ORIGIN + handler.path
    comp = {"@method": handler.command, "@target-uri": target,
            "content-digest": h.get("Content-Digest"), "content-type": h.get("Content-Type", "")}
    base = "\n".join(f'"{c}": {comp[c]}' for c in COMPONENTS) + f'\n"@signature-params": {params}'
    try:
        if len(raw) != 64:
            raise ValueError("an ecdsa-p256-sha256 signature is 64 bytes")
        # Signers send low S; the other form of the same signature would be a
        # second copy the nonce check lets through once.
        if int.from_bytes(raw[32:], "big") > P256_N // 2:
            raise ValueError("high S")
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        s["key"].verify(der, base.encode(), ec.ECDSA(hashes.SHA256()))
        good = True
    except (InvalidSignature, ValueError, IndexError):
        good = False
    if not check("signature verifies (ecdsa-p256-sha256, low S)", good, "over method, URL, digest, type"):
        return False, checks, s
    if too_far_ahead:
        with lock:
            if sessions.get(keyid) is s:
                del sessions[keyid]
        check("created not ahead of the server's clock", False,
              f"{-age:+.1f} s ahead, beyond the {MAX_AHEAD_S + drift:.1f} s allowed: the "
              f"signer's clock runs faster than {DRIFT_PPM} ppm; session forgotten")
        return False, checks, s
    # The replay check and the update are one locked step: two copies of one
    # request sent together can't both pass, and last_nonce only ever rises
    # (a request finishing late can't lower it and reopen a replay). A
    # session closed meanwhile accepts nothing.
    with lock:
        still_open = sessions.get(keyid) is s
        before = s["last_nonce"]
        fresh = still_open and nonce > before and (s["offset"] is None) == clock_check
        if fresh:
            if clock_check:
                s["offset"] = offset
            s["last_nonce"] = nonce
            s["signed"] += 1
            s["last_used"] = max(s["last_used"], now)
    if not check("session still open", still_open, keyid):
        return False, checks, s
    if not check("nonce increases (no replay)", fresh, f"{nonce} after {before}"):
        return False, checks, s
    return True, checks, s


def close_session(s):
    """Forget a session, so nothing it signed is accepted any more. Called
    for a request signed with the session's own key, so only its holder can
    end it; after it, nothing signed earlier in the session (and not yet
    sent) is accepted."""
    with lock:
        if sessions.get(s["sid"]) is s:
            del sessions[s["sid"]]
    note(f"session {s['sid']}: closed by the page ({s['signed']} signed); its key is no longer trusted", "ok")
    return {"closed": s["sid"]}


class Handler(BaseHTTPRequestHandler):
    server_version = "hidhop-signing-console"

    def log_message(self, *a):
        pass

    def send(self, code, obj, server_ms=None):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if server_ms is not None:
            self.send_header("Server-Timing", f"verify;dur={server_ms:.2f}")
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def host_ok(self):
        """The request must name this server as localhost and its port (or
        the public name set in CONSOLE_ORIGIN, behind a proxy): a page
        reaching it under another name (a DNS name rebound to this computer,
        an IP literal) is not the console's origin."""
        host = self.headers.get("Host")
        if host in (f"localhost:{self.server.server_address[1]}", urlparse(ORIGIN).netloc):
            return True
        note(f"{self.command} {self.path}: refused, Host {host!r}", "bad")
        self.send(421, {"error": "the console answers only to its own origin"})
        return False

    def do_GET(self):
        if not self.host_ok():
            return
        forget_stale()
        if self.path.split("?", 1)[0] in ("/", "/index.html"):
            page = (HERE / "index.html").read_bytes().replace(
                b'<meta name="helper-port" content="8767">',
                b'<meta name="helper-port" content="%d">' % HELPER_PORT, 1)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            # No other site may frame the console: on the card path no tap
            # is needed per request, so a framing page could make clicks land
            # on "Open session" or "Transfer".
            self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(page)
        elif self.path.startswith("/api/log"):
            try:
                since = float(self.path.split("since=")[1]) if "since=" in self.path else 0
            except ValueError:
                return self.send(400, {"error": "since must be a number"})
            self.send(200, [e for e in list(log) if e["t"] > since])
        elif self.path == "/api/status":
            self.send(200, {"credentials": len(creds), "sessions": len(sessions)})
        elif self.path == "/api/balance":
            self.protected(b"", lambda s, body: dict(ledger))
        else:
            self.send(404, {"error": "not found"})

    def do_POST(self):
        if not self.host_ok():
            return
        # Browsers send Origin with every POST. One from another page origin
        # is refused before it is read, so no other site can start sign-ins
        # here (and fill the pending limit) or register a passkey.
        if self.headers.get("Origin") not in (None, ORIGIN):
            note(f"POST {self.path}: refused, Origin {self.headers.get('Origin')!r}", "bad")
            return self.send(403, {"error": "only the console's own page may post here"})
        body = self.body()
        forget_stale()
        try:
            if self.path == "/api/register/begin":
                opts, state = rp.register_begin(
                    PublicKeyCredentialUserEntity(id=b"console-user", name="console", display_name="Console user"),
                    creds, user_verification="discouraged", authenticator_attachment="cross-platform")
                reg_state["s"] = state
                return self.send(200, dict(opts))
            if self.path == "/api/register/complete":
                auth = rp.register_complete(reg_state.pop("s"), RegistrationResponse.from_dict(json.loads(body)))
                creds.append(auth.credential_data)
                note("passkey registered", "ok")
                return self.send(200, {"ok": True, "credentials": len(creds)})
            if self.path == "/api/session/start":
                if not creds:
                    return self.send(400, {"error": "register a passkey first (step 2)"})
                req = json.loads(body)
                pub, ttl = bytes.fromhex(req["session_pub"]), int(req["ttl"])
                # The page names the session's length, so it is checked; the
                # id is the server's own, from the key, and an id the page
                # sends must be that one.
                if len(pub) != 64:
                    return self.send(400, {"error": "session_pub must be 64 bytes"})
                if not 1 <= ttl <= 0xFFFFFFFF:
                    return self.send(400, {"error": "ttl must be 1 to 4294967295 seconds"})
                if "sid" in req and req["sid"] != session_id(pub):
                    return self.send(400, {"error": "sid must be the first 8 bytes of SHA-256(session_pub)"})
                try:
                    sid, nonce, server_time, opts = start_session(pub, ttl)
                except InUse as e:
                    return self.send(409, {"error": str(e)})
                except Busy as e:
                    return self.send(429, {"error": str(e)})
                note(f"session {sid}: challenge bound to its key and the server's time "
                     f"(ttl {effective_ttl(ttl)} s)")
                return self.send(200, {"options": dict(opts), "server_nonce": nonce.hex(),
                                       "server_time": server_time, "sid": sid})
            if self.path == "/api/session/finish":
                req = json.loads(body)
                sid = session_id(bytes.fromhex(req["session_pub"]))
                # Everything else in the request is read inside
                # activate_session, after the started sign-in is spent.
                try:
                    ttl, token = activate_session(sid, req.get("assertion"), req.get("binding"))
                except InUse as e:
                    return self.send(409, {"error": str(e)})
                note(f"session {sid}: sign-in and binding verified; key trusted for {ttl} s once its "
                     f"clock check arrives within {CLOCK_CHECK_S} s "
                     f"(forgotten after {IDLE_S} s without a request)", "ok")
                return self.send(200, {"ok": True, "sid": sid, "expires_in": ttl,
                                       "clock_token": token})
            if self.path == "/api/session/clock":
                # The clock check is the session's first signed request, with
                # the token as its tag, whichever endpoint it goes to (see
                # verify). This endpoint is for a clock check that does
                # nothing else, which is how the page makes it.
                return self.protected(body, lambda s, b: {"clock": "set"})
            if self.path == "/api/session/close":
                return self.protected(body, lambda s, b: close_session(s))
            if self.path == "/api/transfer":
                return self.protected(body, self.transfer)
            if self.path == "/api/echo":
                return self.protected(body, lambda s, b: {"received_bytes": len(b),
                                                          "sha256": hashlib.sha256(b).hexdigest()[:16]})
            self.send(404, {"error": "not found"})
        except Exception as e:  # demo service: report, don't crash
            note(f"{self.path}: {type(e).__name__}: {e}", "bad")
            self.send(400, {"error": f"{type(e).__name__}: {e}"})

    def transfer(self, s, body):
        req = json.loads(body)
        amount, frm, to = int(req["amount"]), req.get("from", "checking"), req.get("to", "savings")
        if to not in ledger or frm not in ledger or amount <= 0 or ledger[frm] < amount:
            raise ValueError(f"can't move {amount} from {frm} to {to}")
        with lock:
            ledger[frm] -= amount
            ledger[to] += amount
        return {"moved": amount, "from": frm, "to": to, "balances": dict(ledger)}

    def protected(self, body, action):
        t0 = time.perf_counter()
        ok, checks, s = verify(self, body)
        ms = (time.perf_counter() - t0) * 1000
        if not ok:
            failed = next(c for c in checks if not c["ok"])
            note(f"{self.command} {self.path}: REJECTED ({failed['check']}: {failed['detail']})", "bad")
            return self.send(401, {"ok": False, "checks": checks}, ms)
        result = action(s, body)
        note(f"{self.command} {self.path}: accepted ({len(body)} B, verify {ms:.1f} ms)", "ok")
        self.send(200, {"ok": True, "checks": checks, "result": result}, ms)


class _Loopback4(ThreadingHTTPServer):
    # Never share the port: with address or port reuse, another program
    # could hold it beside the console.
    allow_reuse_address = False
    allow_reuse_port = False


class _Loopback6(_Loopback4):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


def bind_loopback(port, handler=None):
    """Bind `port` on 127.0.0.1 and ::1. Refuses (SystemExit) if either is
    taken, closing what it bound; a computer with no IPv6 loopback serves
    127.0.0.1 alone, since nothing can hold ::1 there either."""
    servers = []
    for cls, host in ((_Loopback4, "127.0.0.1"), (_Loopback6, "::1")):
        try:
            servers.append(cls((host, port), handler or Handler))
        except OSError as e:
            if host == "::1" and e.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                continue
            for srv in servers:
                srv.server_close()
            raise SystemExit(f"{host} port {port}: {e.strerror}. Refusing to start: whatever holds it "
                             f"would receive the console's origin. (A copy that stopped a moment ago "
                             f"frees it within a minute.)") from None
    return servers


def serve(servers):
    for srv in servers[1:]:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    servers[0].serve_forever()


if __name__ == "__main__":
    servers = bind_loopback(PORT)
    note(f"listening on {ORIGIN} (127.0.0.1 and ::1)")
    print(f"Signing console: {ORIGIN}")
    serve(servers)
