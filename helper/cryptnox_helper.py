#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Cryptnox card helper: FIDO2 sign-in and RFC 9421 request signing for a
browser page, through a USB NFC/CCID card reader.

Chrome and Safari on macOS only find security keys over USB HID, so a card
in a CCID reader is invisible to `navigator.credentials`. This helper is the
missing link. The page calls it on http://localhost:8767, and it talks to
the card over PC/SC (CryptoTokenKit on macOS, WinSCard on Windows), so no
driver is needed.

  * /webauthn/create, /webauthn/get: the same JSON options the page would
    pass to navigator.credentials. The helper runs CTAP2 on the card's FIDO
    applet and returns a RegistrationResponse / AuthenticationResponse in
    WebAuthn JSON form. The client data origin is the request's Origin
    header. The browser sets that header and page script can't forge it, so
    the origin binding is as strong as the browser's own. Placing the card on
    the reader is the user-presence gesture (as with any NFC FIDO card).

  * /sess: the HID-HOP dongle's session protocol, byte for byte (see
    reference/continuous-signing-design.md), so the signing console only
    swaps its transport. One FIDO2 sign-in whose challenge commits to a
    fresh P-256 session key opens the session. After that the helper signs
    each RFC 9421 signature base, with the nonce and time it issued itself.
    The session ends when the card leaves the reader, on timeout, or on
    close.

Trust note: the session key lives in this process, not on the card. The
card proves who opened the session and that it is still on the reader. The
per-request signatures are only as safe as this process (software
attackers on the same machine can read its memory). If the card has an
applet that signs arbitrary P-256 digests, the signing step can move onto
the card; see README.

    python helper/cryptnox_helper.py [--allow-origin http://localhost:8766] [--say]
"""
import argparse
import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

TAG = b"hidhop-session-v1"
ASSERTION_MAX_AGE_S = 60
TTL_CAP_S = 8 * 3600
BASE_MAX = 16 * 1024
CARD_WAIT_S = 30

# Status codes shared with the dongle (the console's ERR table).
OK, INVALID, NO_SESSION, NOT_AUTHORIZED, EXPIRED, MISMATCH, TOO_LONG, CLOCK, RANDOM, NO_CARD = range(10)
OP_PREPARE, OP_ACTIVATE, OP_BEGIN, OP_CLOSE, OP_STATUS, OP_SIGN = 0x01, 0x02, 0x03, 0x06, 0x07, 0x08

events = []            # recent helper events, for /status
events_lock = threading.Lock()


def note(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)
    with events_lock:
        events.append({"t": time.time(), "msg": msg})
        del events[:-50]


def say(text, enabled):
    if enabled and sys.platform == "darwin":
        subprocess.Popen(["say", text])


# --------------------------------------------------------------- the reader
class Reader:
    """Watches every PC/SC reader (optionally filtered by name) for card
    placement, and runs CTAP on the card.

    Presence comes from SCardGetStatusChange, so placement and removal are
    seen within ~0.3 s without touching the card. With several readers, the
    first one holding a card is used; readers plugged in or out are picked up
    within a second. `on_removed` fires on every removal; the session uses it
    to end itself.
    """

    def __init__(self, name_filter="", on_removed=None):
        self.name_filter = name_filter
        self.on_removed = on_removed or (lambda: None)
        self.name = None                 # the reader holding the card
        self.readers = []                # all readers being watched
        self.present = threading.Event()
        self.atr = None
        self.lock = threading.Lock()     # one card conversation at a time
        self.info = None                 # CTAP2 GetInfo, cached per placement
        threading.Thread(target=self._watch, daemon=True).start()

    def _list(self, s, ctx):
        hr, names = s.SCardListReaders(ctx, [])
        return sorted(n for n in (names or []) if self.name_filter in n) if hr == s.SCARD_S_SUCCESS else []

    def _watch(self):
        from smartcard import scard as s
        while True:
            try:
                hr, ctx = s.SCardEstablishContext(s.SCARD_SCOPE_USER)
                if hr != s.SCARD_S_SUCCESS:
                    raise OSError(s.SCardGetErrorMessage(hr))
                names = self.readers = self._list(s, ctx)
                if not names:
                    self._set(None, None, False)
                    s.SCardReleaseContext(ctx)
                    time.sleep(1)
                    continue
                states = [(n, s.SCARD_STATE_UNAWARE) for n in names]
                while True:
                    hr, states = s.SCardGetStatusChange(ctx, 300, states)
                    if hr == s.SCARD_E_TIMEOUT:
                        if self._list(s, ctx) != names:
                            break        # a reader was plugged in or out
                        continue
                    if hr != s.SCARD_S_SUCCESS or any(st & s.SCARD_STATE_UNKNOWN for _, st, _ in states):
                        break            # reader unplugged or PC/SC restarted
                    held = [(n, atr) for n, st, atr in states if st & s.SCARD_STATE_PRESENT]
                    if held:
                        self._set(held[0][0], bytes(held[0][1]) if held[0][1] else None, True)
                    else:
                        self._set(None, None, False)
                    states = [(n, st & ~s.SCARD_STATE_CHANGED) for n, st, _ in states]
                s.SCardReleaseContext(ctx)
            except Exception as e:  # keep watching whatever happens
                note(f"reader watch: {type(e).__name__}: {e}")
            self._set(None, None, False)
            time.sleep(1)

    def _set(self, name, atr, present):
        was = self.present.is_set()
        if present and not was:
            self.name, self.atr, self.info = name, atr, None
            self.present.set()
            note(f"card placed on {name.strip()} (ATR {atr.hex() if atr else '?'})")
        elif not present and was:
            self.present.clear()
            self.atr, self.info = None, None
            note(f"card removed from {self.name.strip() if self.name else 'the reader'}")
            self.on_removed()

    def wait(self, timeout, speak=False):
        if not self.present.is_set():
            note("waiting for the card on the reader")
            say("Place the card on the reader", speak)
        return self.present.wait(timeout)

    def ctap(self, fn):
        """Run fn(CtapPcscDevice) with the card, holding the card lock."""
        from fido2.pcsc import CtapPcscDevice
        from smartcard.System import readers
        with self.lock:
            r = next((r for r in readers() if r.name == self.name), None)
            if r is None:
                raise CardError("reader not found")
            try:
                dev = CtapPcscDevice(r.createConnection(), r.name)
            except Exception as e:
                raise CardError(f"no FIDO applet answered on this card ({e})")
            try:
                return fn(dev)
            finally:
                try:
                    dev.close()
                except Exception:
                    pass


class CardError(Exception):
    pass


class NeedPin(Exception):
    pass


# ------------------------------------------------------------ authenticator
def make_client(dev, origin, pin=None):
    """A WebAuthn client for one origin over a card. On NFC the card being
    on the reader is user presence, so there is nothing to prompt for."""
    from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction

    class UI(UserInteraction):
        def prompt_up(self):
            pass

        def request_pin(self, permissions, rp_id):
            if pin is None:
                raise NeedPin()
            return pin

        def request_uv(self, permissions, rp_id):
            return True

    return Fido2Client(dev, DefaultClientDataCollector(origin), user_interaction=UI())


class CardAuthenticator:
    """WebAuthn client over the card: a browser's job, done for one origin."""

    def __init__(self, reader, speak=False):
        self.reader, self.speak = reader, speak

    def _run(self, origin, pin, fn):
        if not self.reader.wait(CARD_WAIT_S, self.speak):
            raise CardError("no card placed on the reader")
        return self.reader.ctap(lambda dev: fn(make_client(dev, origin, pin)))

    def info(self):
        from fido2.ctap2 import Ctap2
        if self.reader.info is None and self.reader.present.is_set():
            gi = self.reader.ctap(lambda dev: Ctap2(dev).get_info())
            self.reader.info = {"versions": list(gi.versions), "aaguid": str(gi.aaguid),
                                "options": dict(gi.options),
                                "algorithms": [a.get("alg") for a in (gi.algorithms or [])]}
        return self.reader.info

    def register(self, options, origin, pin=None):
        resp = self._run(origin, pin, lambda c: c.make_credential(options))
        return dict(resp)

    def sign_in(self, options, origin, pin=None):
        """Returns (AuthenticationResponse JSON, clientDataHash, user present)."""
        sel = self._run(origin, pin, lambda c: c.get_assertion(options))
        resp = sel.get_response(0)
        r = resp.response
        return dict(resp), r.client_data.hash, r.authenticator_data.is_user_present()


# ------------------------------------------------------------------ session
class Session:
    """The dongle's session state machine (design doc §3), in the helper."""

    def __init__(self):
        self.lock = threading.Lock()
        self.last_assertion = None   # (clientDataHash, at, user_present, origin)
        self.card_present = lambda: True
        self._reset()

    def _reset(self):
        self.key = self.sid = self.pub = None
        self.active = False
        self.origin = None
        self.expires = 0
        self.counter = 0
        self.issued = None           # (nonce, created) for the next signature
        self.last_created = 0
        self.signed = 0

    def close(self, why):
        with self.lock:
            if self.sid:
                note(f"session {self.sid.hex()} closed: {why} ({self.signed} signed)")
            self._reset()

    def saw_assertion(self, cdh, user_present, origin):
        with self.lock:
            self.last_assertion = (cdh, time.time(), user_present, origin)

    def summary(self):
        with self.lock:
            if not self.active:
                return None
            return {"sid": self.sid.hex(), "origin": self.origin, "signed": self.signed,
                    "expires_in": max(0, int(self.expires - time.time()))}

    def call(self, op, body, origin):
        with self.lock:
            st, out = self._call(op, body, origin)
            return bytes([st]) + out

    def _issue(self):
        self.counter += 1
        self.last_created = max(int(time.time()), self.last_created)
        self.issued = (self.counter, self.last_created)
        return struct.pack("<IQ", *self.issued)

    def _call(self, op, body, origin):
        if op == OP_STATUS:
            return OK, bytes([1 if self.active else 0])
        if op == OP_CLOSE:
            if self.sid:
                note(f"session {self.sid.hex()} closed by the page ({self.signed} signed)")
            self._reset()
            return OK, b""
        if op == OP_PREPARE:
            self._reset()
            self.key = ec.generate_private_key(ec.SECP256R1())
            self.sid = os.urandom(8)
            n = self.key.public_key().public_numbers()
            self.pub = n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")
            return OK, self.sid + self.pub
        if op == OP_ACTIVATE:
            return self._activate(body, origin)
        # Everything below needs an active session for this origin.
        if not self.active:
            return NO_SESSION, b""
        if origin != self.origin:
            return NOT_AUTHORIZED, b""
        if time.time() > self.expires:
            note(f"session {self.sid.hex()} expired")
            self._reset()
            return EXPIRED, b""
        if op == OP_BEGIN:
            if len(body) != 8:
                return INVALID, b""
            return OK, self._issue() + self.sid
        if op == OP_SIGN:
            return self._sign(body)
        return INVALID, b""

    def _activate(self, body, origin):
        if not self.key or self.active:
            return NO_SESSION, b""
        try:
            nlen = body[0]
            server_nonce = body[1:1 + nlen]
            ttl = struct.unpack("<I", body[1 + nlen:5 + nlen])[0]
            cdj = body[5 + nlen:]
            cd = json.loads(cdj)
            challenge = base64.urlsafe_b64decode(cd["challenge"] + "=" * (-len(cd["challenge"]) % 4))
        except (IndexError, struct.error, ValueError, KeyError):
            return INVALID, b""
        if not self.card_present():
            return NO_CARD, b""
        la = self.last_assertion
        # Same rule as the dongle: activation needs the client data this
        # helper itself had the card sign, with user presence, just now.
        if (la is None or la[0] != hashlib.sha256(cdj).digest() or not la[2]
                or time.time() - la[1] > ASSERTION_MAX_AGE_S or la[3] != origin):
            return NOT_AUTHORIZED, b""
        want = hashlib.sha256(TAG + server_nonce + self.pub + ttl.to_bytes(4, "big")).digest()
        if cd.get("type") != "webauthn.get" or challenge != want or cd.get("origin") != origin:
            return NOT_AUTHORIZED, b""
        self.last_assertion = None   # one assertion opens one session
        ttl = min(ttl, TTL_CAP_S)
        self.active, self.origin, self.expires = True, origin, time.time() + ttl
        note(f"session {self.sid.hex()} open for {origin}, {ttl} s, while the card stays on the reader")
        return OK, struct.pack("<I", ttl) + origin.encode()

    def _sign(self, base):
        if len(base) > BASE_MAX:
            return TOO_LONG, b""
        if not self.issued:
            return MISMATCH, b""
        try:
            text = base.decode()
        except UnicodeDecodeError:
            return INVALID, b""
        lines = text.split("\n")
        last = lines[-1]
        if not last.startswith('"@signature-params": '):
            return INVALID, b""
        params = last[len('"@signature-params": '):]
        m = re.fullmatch(r'\(([^)]*)\)((?:;[a-z]+=(?:"[^"]*"|\d+))*)', params)
        if not m:
            return INVALID, b""
        pairs = re.findall(r';([a-z]+)=(?:"([^"]*)"|(\d+))', m.group(2))
        fields = {k: q or d for k, q, d in pairs}
        # As the stick does: each name once (verifiers differ on which of two
        # copies they read), only the names checked here, created an integer
        # and the rest strings (RFC 9421 section 2.3). A tag is a plain label,
        # so it can't look like parameter syntax to anyone.
        if (len(fields) != len(pairs) or not set(fields) <= {"created", "nonce", "keyid", "alg", "tag"}
                or any((k == "created") != (d != "") for k, _, d in pairs)
                or ("tag" in fields and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", fields["tag"]))):
            return INVALID, b""
        nonce, created = self.issued
        if (fields.get("nonce") != str(nonce) or fields.get("created") != str(created)
                or fields.get("keyid") != self.sid.hex() or fields.get("alg") != "ecdsa-p256-sha256"):
            return MISMATCH, b""
        # The base is exactly one line per covered component, in the listed
        # order, then the parameters (RFC 9421 section 2.5): what is signed is
        # what a verifier rebuilds, and the origin check reads the one
        # "@target-uri" line there is.
        covered = m.group(1).split(" ")
        if (not all(re.fullmatch(r'"[a-z0-9@._-]+"', c) for c in covered) or len(set(covered)) != len(covered)
                or not {'"@method"', '"@target-uri"'} <= set(covered) or len(lines) != len(covered) + 1
                or any(not ln.startswith(c + ": ") for c, ln in zip(covered, lines))):
            return INVALID, b""
        # Only requests to the origin that opened the session.
        target = lines[covered.index('"@target-uri"')].split(": ", 1)[1]
        if not target.startswith(self.origin + "/"):
            return NOT_AUTHORIZED, b""
        der = self.key.sign(base, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        self.signed += 1
        return OK, r.to_bytes(32, "big") + s.to_bytes(32, "big") + self._issue()


# --------------------------------------------------------------------- HTTP
def make_handler(auth, session, reader, allowed):
    class Handler(BaseHTTPRequestHandler):
        server_version = "cryptnox-helper"

        def log_message(self, *a):
            pass

        def origin(self):
            o = self.headers.get("Origin")
            return o if o in allowed else None

        def send(self, code, obj):
            data = json.dumps(obj).encode()
            self.send_response(code)
            o = self.origin()
            if o:
                self.send_header("Access-Control-Allow-Origin", o)
                self.send_header("Vary", "Origin")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_OPTIONS(self):
            self.send_response(204 if self.origin() else 403)
            if self.origin():
                self.send_header("Access-Control-Allow-Origin", self.origin())
                self.send_header("Access-Control-Allow-Methods", "GET, POST")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Access-Control-Max-Age", "600")
                # Chrome's Private Network Access preflight.
                self.send_header("Access-Control-Allow-Private-Network", "true")
            self.end_headers()

        def do_GET(self):
            if self.path != "/status":
                return self.send(404, {"error": "not found"})
            info, err = None, None
            try:
                info = auth.info()
            except Exception as e:
                err = str(e)
            with events_lock:
                recent = list(events[-10:])
            card = reader.present.is_set()
            self.send(200, {"reader": (reader.name if card else ", ".join(reader.readers)) or None,
                            "readers": reader.readers, "card": card,
                            "atr": reader.atr.hex() if reader.atr else None,
                            "fido": info, "fido_error": err,
                            "session": session.summary(), "events": recent})

        def do_POST(self):
            origin = self.origin()
            if not origin:
                return self.send(403, {"error": f"origin {self.headers.get('Origin')!r} not allowed "
                                                "(start the helper with --allow-origin)"})
            n = int(self.headers.get("Content-Length") or 0)
            try:
                req = json.loads(self.rfile.read(n) or b"{}")
                if self.path == "/sess":
                    msg = bytes.fromhex(req["h"])
                    out = session.call(msg[0], msg[1:], origin)
                    return self.send(200, {"h": out.hex()})
                if self.path in ("/webauthn/create", "/webauthn/get"):
                    opts = req["publicKey"]
                    if self.path.endswith("create"):
                        out = auth.register(opts, origin, req.get("pin"))
                        note(f"credential created for {origin}")
                    else:
                        out, cdh, up = auth.sign_in(opts, origin, req.get("pin"))
                        session.saw_assertion(cdh, up, origin)
                        note(f"assertion for {origin} (user present: {up})")
                    return self.send(200, out)
                return self.send(404, {"error": "not found"})
            except NeedPin:
                return self.send(428, {"error": "the card wants its FIDO PIN", "need": "pin"})
            except CardError as e:
                return self.send(409, {"error": str(e)})
            except Exception as e:
                note(f"{self.path}: {type(e).__name__}: {e}")
                return self.send(400, {"error": f"{type(e).__name__}: {e}"})

    return Handler


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8767)
    ap.add_argument("--allow-origin", action="append",
                    help="page origin allowed to use the card (repeatable; default http://localhost:8766)")
    ap.add_argument("--reader", default="", help="reader name filter, e.g. Cryptnox")
    ap.add_argument("--say", action="store_true", help="speak 'place the card' prompts (macOS)")
    a = ap.parse_args()
    allowed = set(a.allow_origin or ["http://localhost:8766"])

    session = Session()
    reader = Reader(a.reader, on_removed=lambda: session.close("card removed from the reader"))
    session.card_present = reader.present.is_set
    auth = CardAuthenticator(reader, a.say)
    note(f"Cryptnox helper on http://localhost:{a.port}, for {', '.join(sorted(allowed))}")
    ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(auth, session, reader, allowed)).serve_forever()


if __name__ == "__main__":
    main()
