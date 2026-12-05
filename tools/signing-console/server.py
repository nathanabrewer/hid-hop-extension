#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Local API service for the HID-HOP continuous-signing console.

Serves the console page and a small "bank" API on http://localhost:8766.
Every /api/* call except the sign-in endpoints must carry an RFC 9421
signature made by the dongle's session key (see
docs/continuous-signing-design.md). Each response reports the checks the
server ran, and how long verification took (Server-Timing).

    python server.py            # needs: fido2, cryptography
    CONSOLE_PORT=8768 python server.py   # another port; start the helper with
                                         # --allow-origin http://localhost:8768

State is in memory: restart the server to forget passkeys and sessions.
"""
import base64
import collections
import hashlib
import json
import os
import re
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
from fido2.server import Fido2Server
from fido2.webauthn import (AuthenticationResponse, PublicKeyCredentialRpEntity,
                            PublicKeyCredentialUserEntity, RegistrationResponse)

PORT = int(os.environ.get("CONSOLE_PORT", "8766"))
# The page's origin as the browser sees it. Behind an HTTPS proxy (e.g.
# `tailscale serve`, to reach it from a phone) set CONSOLE_ORIGIN to the
# public origin; the WebAuthn RP ID is its host name.
ORIGIN = os.environ.get("CONSOLE_ORIGIN", f"http://localhost:{PORT}").rstrip("/")
RP_ID = urlparse(ORIGIN).hostname
TAG = b"hidhop-session-v1"
MAX_SKEW_S = 300
TTL_CAP_S = 8 * 3600       # the longest session the stick and the helpers open
PENDING_MAX = 16           # sign-ins started and not yet finished
PENDING_AGE_S = 120        # how long a started sign-in may take to finish
COMPONENTS = ("@method", "@target-uri", "content-digest", "content-type")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "reference"))
from signature_input import SignatureInputError, parse_signature, session_fields  # noqa: E402

rp = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name="Cryptnox signing console"),
                 verify_origin=lambda o: o == ORIGIN)
lock = threading.Lock()
creds = []                 # registered FIDO2 credentials
pending = {}               # sid -> (state, session_pub, ttl, server_nonce, started)
sessions = {}              # sid -> {sid, key, expires, last_nonce, signed}
reg_state = {}
ledger = {"checking": 1000, "savings": 250}
log = collections.deque(maxlen=300)


def note(msg, level="info"):
    log.append({"t": time.time(), "level": level, "msg": msg})


def b64(b):
    return base64.b64encode(b).decode()


def content_digest(body):
    return f"sha-256=:{b64(hashlib.sha256(body).digest())}:"


def forget_stale():
    """Drop expired sessions and abandoned sign-ins. Call with the lock held."""
    now = time.time()
    for sid in [k for k, v in sessions.items() if v["expires"] <= now]:
        del sessions[sid]
    for sid in [k for k, v in pending.items() if now - v[4] > PENDING_AGE_S]:
        del pending[sid]


def verify(handler, body):
    """Returns (ok, checks, session) for a signed request."""
    checks = []

    def check(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        return ok

    h = handler.headers
    inputs, sigs = h.get_all("Signature-Input") or [], h.get_all("Signature") or []
    if not check("signature headers present, once each", len(inputs) == 1 and len(sigs) == 1):
        return False, checks, None
    # Values are read by the structured-field rules the signer used; see
    # reference/signature_input.py for why splitting on ";" is not enough.
    try:
        label, params, keyid, nonce, created = session_fields(inputs[0], COMPONENTS)
        raw = parse_signature(sigs[0], label)
    except SignatureInputError as e:
        check("Signature-Input parses", False, str(e))
        return False, checks, None
    check("Signature-Input parses", True, f"keyid {keyid}, nonce {nonce}")
    with lock:
        s = sessions.get(keyid)
    if not check("keyid is a session a FIDO2 sign-in vouched for", s, keyid):
        return False, checks, None
    left = s["expires"] - time.time()
    if not check("session not expired", left > 0, f"{int(left)} s left"):
        with lock:
            forget_stale()
        return False, checks, s
    skew = time.time() - created
    if not check("created is fresh", abs(skew) <= MAX_SKEW_S, f"{skew:+.1f} s vs server clock"):
        return False, checks, s
    if not check("nonce increases (no replay)", nonce > s["last_nonce"],
                 f"{nonce} after {s['last_nonce']}"):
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
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        s["key"].verify(der, base.encode(), ec.ECDSA(hashes.SHA256()))
        good = True
    except (InvalidSignature, ValueError, IndexError):
        good = False
    if not check("signature verifies (ecdsa-p256-sha256)", good, "over method, URL, digest, type"):
        return False, checks, s
    # The nonce is checked again and recorded in one step: two copies of one
    # request arriving together must not both pass, and the recorded nonce
    # must never go backwards. A session closed meanwhile accepts nothing.
    with lock:
        if not check("session still open", sessions.get(keyid) is s, keyid):
            return False, checks, s
        if nonce <= s["last_nonce"]:
            check("nonce increases (no replay)", False, f"{nonce} after {s['last_nonce']}")
            return False, checks, s
        s["last_nonce"] = nonce
        s["signed"] += 1
    return True, checks, s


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

    def do_GET(self):
        if self.path.split("?", 1)[0] in ("/", "/index.html"):
            page = (HERE / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)
        elif self.path.startswith("/api/log"):
            since = float(self.path.split("since=")[1]) if "since=" in self.path else 0
            self.send(200, [e for e in list(log) if e["t"] > since])
        elif self.path == "/api/status":
            self.send(200, {"credentials": len(creds), "sessions": len(sessions)})
        elif self.path == "/api/balance":
            self.protected(b"", lambda s, body: dict(ledger))
        else:
            self.send(404, {"error": "not found"})

    def do_POST(self):
        body = self.body()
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
                pub, sid, ttl = bytes.fromhex(req["session_pub"]), req["sid"], int(req["ttl"])
                # The page names the session and its length, so both are checked:
                # an ID is the signer's 8 random bytes and is used once, and the
                # server trusts a key no longer than the signer keeps it.
                if not (isinstance(sid, str) and re.fullmatch(r"[0-9a-f]{16}", sid)) or len(pub) != 64:
                    return self.send(400, {"error": "sid must be 16 hex digits and session_pub 64 bytes"})
                if not 1 <= ttl <= 0xFFFFFFFF:
                    return self.send(400, {"error": "ttl must be 1 to 4294967295 seconds"})
                nonce = os.urandom(32)
                challenge = hashlib.sha256(TAG + nonce + pub + ttl.to_bytes(4, "big")).digest()
                with lock:
                    forget_stale()
                    if sid in pending or sid in sessions:
                        return self.send(409, {"error": "that session ID is already in use"})
                    if len(pending) >= PENDING_MAX:
                        return self.send(429, {"error": "too many sign-ins waiting; finish one first"})
                    opts, state = rp.authenticate_begin(creds, user_verification="discouraged", challenge=challenge)
                    pending[sid] = (state, pub, ttl, nonce, time.time())
                note(f"session {sid}: challenge bound to its key (ttl {ttl} s)")
                return self.send(200, {"options": dict(opts), "server_nonce": nonce.hex()})
            if self.path == "/api/session/finish":
                req = json.loads(body)
                sid = req["sid"]
                with lock:
                    forget_stale()
                    entry = pending.pop(sid, None)
                if entry is None:
                    return self.send(400, {"error": "no sign-in is waiting for that session"})
                state, pub, ttl, _, _ = entry
                rp.authenticate_complete(state, creds, AuthenticationResponse.from_dict(req["assertion"]))
                key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + pub)
                trusted = min(ttl, TTL_CAP_S)
                with lock:
                    if sid in sessions:
                        return self.send(409, {"error": "that session ID is already in use"})
                    sessions[sid] = {"sid": sid, "key": key, "expires": time.time() + trusted,
                                     "last_nonce": 0, "signed": 0}
                note(f"session {sid}: sign-in verified; key trusted for {trusted} s", "ok")
                return self.send(200, {"ok": True, "expires_in": trusted})
            if self.path == "/api/session/close":
                return self.protected(body, self.close_session)
            if self.path == "/api/transfer":
                return self.protected(body, self.transfer)
            if self.path == "/api/echo":
                return self.protected(body, lambda s, b: {"received_bytes": len(b),
                                                          "sha256": hashlib.sha256(b).hexdigest()[:16]})
            self.send(404, {"error": "not found"})
        except Exception as e:  # demo service: report, don't crash
            note(f"{self.path}: {type(e).__name__}: {e}", "bad")
            self.send(400, {"error": f"{type(e).__name__}: {e}"})

    def close_session(self, s, body):
        # A signed request from the session itself: after it, nothing signed
        # earlier in the session (and not yet sent) is accepted.
        with lock:
            sessions.pop(s["sid"], None)
        note(f"session {s['sid']}: closed by the page ({s['signed']} signed)", "ok")
        return {"closed": s["sid"]}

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
            note(f"{self.command} {self.path}: REJECTED ({failed['check']})", "bad")
            return self.send(401, {"ok": False, "checks": checks}, ms)
        result = action(s, body)
        note(f"{self.command} {self.path}: accepted ({len(body)} B, verify {ms:.1f} ms)", "ok")
        self.send(200, {"ok": True, "checks": checks, "result": result}, ms)


if __name__ == "__main__":
    note(f"listening on {ORIGIN}")
    print(f"Signing console: {ORIGIN}")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
