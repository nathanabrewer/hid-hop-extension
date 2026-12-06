#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""End-to-end test of the helper without hardware.

A software authenticator stands in for the card. Everything else is real:
the helper's HTTP API and session rules, and the signing console's API
service (tools/signing-console/server.py), which verifies the FIDO2 sign-in
and every RFC 9421 signature. The test plays the page, sending the same
requests and Origin headers a browser would.

    .venv/bin/python tests/test_flow.py
"""
import base64
import hashlib
import importlib.util
import json
import os
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
API_PORT, HELPER_PORT = 18766, 18767
ORIGIN = f"http://localhost:{API_PORT}"
HELPER = f"http://localhost:{HELPER_PORT}"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


helper = load("cryptnox_helper", ROOT / "helper/cryptnox_helper.py")
sys.path.insert(0, str(ROOT / "tests"))
from fake_card import FakeCard, FakeReader  # noqa: E402
api = load("console_server", ROOT / "tools/signing-console/server.py")
api.ORIGIN = ORIGIN   # the API checks client data and @target-uri against this


def http(method, url, body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def to_helper(path, obj, origin=ORIGIN):
    return http("POST", HELPER + path, json.dumps(obj).encode(), {"Origin": origin, "Content-Type": "application/json"})


def sess(op, body=b"", origin=ORIGIN):
    code, r = to_helper("/sess", {"h": (bytes([op]) + body).hex()}, origin)
    assert code == 200, r
    out = bytes.fromhex(r["h"])
    return out[0], out[1:]


def to_api(path, obj=None):
    return http("POST", ORIGIN + path, json.dumps(obj).encode() if obj is not None else b"")


COMPONENTS = ("@method", "@target-uri", "content-digest", "content-type")
# The shared vectors of protocol v2 (server_nonce 00..0f, pub 40..7f, ttl 900,
# server_time 1767225600; page_secret a0..af, stick_half b0..bf).
CHALLENGE_VECTOR = "47d5db0c44bf2d0843db295047525ccf2d42c46c262680b60b94fba3c7f1dd81"
HANDLE_VECTOR = "de4b9d57e7d0d006b5b40c5568a95364"


class Page:
    """What the console page keeps for one session: the handle and the
    values the helper issued last."""

    def __init__(self):
        self.handle, self.sid, self.issued = None, None, None

    def call(self, op, body=b"", origin=ORIGIN):
        return sess(op, self.handle + body, origin)

    def begin(self):
        st, r = self.call(helper.OP_BEGIN)
        if st == 0:
            self.issued = struct.unpack("<IQ", r[:12])
        return st, r

    def signed(self, path, body, own_nonce=False, url=None, tag=None):
        """Sign a request with the issued values; returns (status, headers)."""
        digest = f"sha-256=:{base64.b64encode(hashlib.sha256(body).digest()).decode()}:"
        nonce, created = self.issued
        if own_nonce:
            nonce += 5
        comp = {"@method": "POST", "@target-uri": url or ORIGIN + path, "content-digest": digest,
                "content-type": "application/json"}
        params = (f'({" ".join(chr(34) + c + chr(34) for c in COMPONENTS)});created={created};'
                  f'nonce="{nonce}";keyid="{self.sid}";alg="ecdsa-p256-sha256"' + (f';tag="{tag}"' if tag else ""))
        base = "\n".join(f'"{c}": {comp[c]}' for c in COMPONENTS) + f'\n"@signature-params": {params}'
        st, r = self.call(helper.OP_SIGN, base.encode())
        self.issued = struct.unpack("<IQ", r[64:76]) if st == 0 else None
        if st:
            return st, None
        return st, {"Content-Type": "application/json", "Content-Digest": digest,
                    "Signature-Input": f"sig1={params}", "Signature": f"sig1=:{base64.b64encode(r[:64]).decode()}:"}


def send(path, body, headers):
    return http("POST", ORIGIN + path, body, headers)


def activate_body(nonce, ttl, server_time, secret, cdj):
    return bytes([len(nonce)]) + nonce + struct.pack("<IQ", ttl, server_time) + secret + cdj


def main():
    reader = FakeReader()
    session = helper.Session()
    session.card_present = reader.present.is_set
    card = FakeCard(reader)
    allowed = {ORIGIN}
    servers = [ThreadingHTTPServer(("127.0.0.1", API_PORT), api.Handler),
               ThreadingHTTPServer(("127.0.0.1", HELPER_PORT), helper.make_handler(card, session, reader, allowed))]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    passed = []

    def ok(cond, what):
        assert cond, what
        passed.append(what)
        print("  ✓", what)

    # The shared vectors: the dongle, the helper, the console's server and
    # its page must all compute these.
    pub = bytes(range(0x40, 0x80))
    ok(helper.challenge(bytes(range(16)), pub, 900, 1767225600).hex() == CHALLENGE_VECTOR
       and api.session_challenge(bytes(range(16)), pub, 900, 1767225600).hex() == CHALLENGE_VECTOR,
       "helper and server compute the shared challenge vector")
    ok(helper.make_handle(bytes(range(0xa0, 0xb0)), bytes(range(0xb0, 0xc0))).hex() == HANDLE_VECTOR,
       "helper computes the shared handle vector")

    # Register through the helper, as the page does.
    opts = to_api("/api/register/begin")[1]
    code, cred = to_helper("/webauthn/create", {"publicKey": opts["publicKey"]})
    ok(code == 200 and to_api("/api/register/complete", cred)[1].get("ok"), "passkey registered via the helper")

    code, _ = to_helper("/webauthn/create", {"publicKey": opts["publicKey"]}, origin="http://evil.localhost")
    ok(code == 403, "a page origin that isn't allowed is refused")

    # Open a session: PREPARE -> start -> sign-in -> ACTIVATE -> finish ->
    # the clock check.
    def open_session(ttl=900, clock_check=True):
        page = Page()
        st, r = sess(helper.OP_PREPARE)
        assert st == 0, st
        page.sid, pub = r[:8].hex(), r[8:72]
        assert page.sid == hashlib.sha256(pub).digest()[:8].hex(), "sid is derived from the key"
        code, start = to_api("/api/session/start", {"session_pub": pub.hex(), "ttl": ttl})
        assert code == 200 and start["sid"] == page.sid, start
        code, a = to_helper("/webauthn/get", {"publicKey": start["options"]["publicKey"]})
        assert code == 200, a
        nonce = bytes.fromhex(start["server_nonce"])
        cdj = base64.urlsafe_b64decode(a["response"]["clientDataJSON"] + "==")
        secret = os.urandom(16)
        st, r = sess(helper.OP_ACTIVATE, activate_body(nonce, ttl, start["server_time"], secret, cdj))
        if st:
            return st, r, None, page, (nonce, cdj, ttl, start)
        page.handle = helper.make_handle(secret, r[4:20])
        fin = to_api("/api/session/finish", {"session_pub": pub.hex(), "assertion": a})[1]
        if clock_check:
            assert page.begin()[0] == 0
            st2, h = page.signed("/api/session/clock", b"{}", tag=fin["clock_token"])
            code, res = send("/api/session/clock", b"{}", h)
            assert code == 200, res
        return st, r, fin, page, (nonce, cdj, ttl, start)

    st, r, fin, page, parts = open_session(clock_check=False)
    ok(st == 0 and r[20:].decode() == ORIGIN and fin.get("ok") and fin.get("clock_token"),
       "card sign-in opens a session bound to the page origin; the server hands out a clock token")
    ok(len(r) == 4 + 16 + len(ORIGIN) and r[4:20] != page.handle,
       "ACTIVATE answers with the helper's half, never the handle")

    nonce, cdj, ttl, start = parts
    st, _ = sess(helper.OP_ACTIVATE, activate_body(nonce, ttl, start["server_time"], os.urandom(16), cdj))
    ok(st == helper.NO_SESSION, "the same assertion can't activate twice")

    st, r = page.begin()
    ok(st == 0 and r[12:].hex() == page.sid, "BEGIN with the handle issues a nonce")
    ok(start["server_time"] <= page.issued[1] <= start["server_time"] + 2,
       "created counts from the server's time at sign-in")
    st, _ = page.signed("/api/transfer", b'{"amount":1}')
    code, res = send("/api/transfer", b'{"amount":1}', _)
    ok(code == 401 and any(c["check"] == "first request is the clock check" and not c["ok"] for c in res["checks"]),
       "before the clock check the server accepts nothing else")
    st, h = page.signed("/api/session/clock", b"{}", tag=fin["clock_token"])
    code, res = send("/api/session/clock", b"{}", h)
    ok(code == 200, "the clock check, signed with the token as its tag, is accepted")

    sent = []
    for amount in (10, 25, 40):
        body = json.dumps({"amount": amount, "from": "checking", "to": "savings"}).encode()
        st, h = page.signed("/api/transfer", body)
        code, res = send("/api/transfer", body, h)
        assert code == 200, res
        sent.append((body, h))
    ok(True, "3 signed transfers accepted by the API (RFC 9421 ecdsa-p256-sha256)")

    code, _ = send("/api/transfer", *sent[0])
    ok(code == 401, "replay rejected by the API")

    st, r = page.call(helper.OP_INFO)
    left, count = struct.unpack("<II", r[1:9])
    ok(st == 0 and r[0] == 1 and 0 < left <= 900 and count == 5 and r[9:].decode() == ORIGIN,
       "INFO with the handle reports the session")

    st, _ = page.call(helper.OP_BEGIN, b"\x00")
    ok(st == helper.INVALID, "BEGIN with anything after the handle is refused (0x01)")
    for op, name in ((0x04, "DATA"), (0x05, "FINISH")):
        st, _ = page.call(op)
        ok(st == helper.INVALID and session.is_open(), f"{name} with the handle: 0x01, the session stays")

    code, r = to_api("/api/session/start", {"session_pub": "04" * 64, "sid": "00" * 8, "ttl": 900})
    ok(code == 400, "a sid that isn't derived from the key is refused")
    code, _ = to_api("/api/session/start", {"session_pub": "04" * 64, "ttl": 0})
    ok(code == 400, "a zero ttl is refused")

    page.begin()
    body = b'{"amount":5,"from":"checking","to":"savings"}'
    st, h = page.signed("/api/transfer", body)
    code, res = send("/api/transfer", b'{"amount":900,"from":"checking","to":"savings"}', h)
    ok(code == 401, "body edited in transit rejected")

    kept = page.issued
    st, _ = page.signed("/api/transfer", body, own_nonce=True)
    ok(st == helper.MISMATCH, "page choosing its own nonce refused by the helper")
    page.issued = kept
    st, _ = page.signed("/api/transfer", body)
    ok(st == helper.NO_SESSION and session.is_open(),
       "a refused SIGN spends the issued values (0x02 until the next BEGIN), as on the dongle")

    page.begin()
    st, _ = page.signed("/api/transfer", body, url="https://bank.example/api/transfer")
    ok(st == helper.NOT_AUTHORIZED, "signing for another origin's URL refused")

    # Issued values older than 5 s are not signed; BEGIN again and it works.
    page.begin()
    with session.lock:
        session.issued = (*session.issued[:2], session.issued[2] - 5.5)
    st, _ = page.signed("/api/transfer", body)
    ok(st == helper.STALE, "issued values older than 5 s: 0x0A")
    page.begin()
    st, h = page.signed("/api/transfer", body)
    ok(st == 0 and send("/api/transfer", body, h)[0] == 200, "after 0x0A, BEGIN and sign again")

    code, _ = to_helper("/sess", {"h": "03" + page.handle.hex()}, origin="http://127.0.0.1:1")
    ok(code == 403, "another origin can't drive the session")

    code, status = http("GET", HELPER + "/status", headers={"Origin": ORIGIN})
    ok(code == 200 and status["session"] is True and status["card"]
       and not any(page.sid in e["msg"] or ORIGIN in e["msg"] for e in status["events"]
                   if "session" in e["msg"]),
       "/status says only that a session is open, for an allowed origin")
    code, status = http("GET", HELPER + "/status")
    ok(code == 200 and "session" not in status, "/status says nothing about sessions to other callers")

    # A signed close: afterwards the API accepts nothing from the session,
    # not even a request signed before it and sent later.
    body = b'{"amount":2,"from":"checking","to":"savings"}'
    st, banked = page.signed("/api/transfer", body)
    st, h = page.signed("/api/session/close", b"")
    code, res = send("/api/session/close", b"", h)
    ok(code == 200 and res["result"]["closed"] == page.sid, "a signed close ends the session at the API")
    code, _ = send("/api/transfer", body, banked)
    ok(code == 401, "a request signed before the close is refused after it")
    st, _ = page.call(helper.OP_CLOSE)
    ok(st == 0 and not session.is_open(), "CLOSE with the handle ends the helper's session")
    st, _ = page.call(helper.OP_BEGIN)
    ok(st == helper.NO_SESSION, "the closed session's handle opens nothing")

    # The handle. A message without it, or with a wrong one, gets the answer
    # for "no session" and ends the session.
    for what, msg in (("a wrong handle", os.urandom(16)), ("no handle", b""),
                      ("a v1 BEGIN (8 bytes of host time)", struct.pack("<Q", int(time.time())))):
        _, _, _, page, _ = open_session()
        st, _ = sess(helper.OP_BEGIN, msg)
        ok(st == helper.NO_SESSION and not session.is_open(), f"BEGIN with {what} while a session is live: 0x02, and it ends")
        st, _ = page.begin()
        ok(st == helper.NO_SESSION, f"after {what}, the page's own handle opens nothing either")
    _, _, _, page, _ = open_session()
    st, r = sess(helper.OP_INFO)
    ok(st == helper.NO_SESSION and r == b"" and not session.is_open(), "INFO without the handle: 0x02 only, and the session ends")
    st, r = sess(helper.OP_INFO, os.urandom(16))
    ok(st == helper.NO_SESSION and r == b"", "a wrong handle with no session live: 0x02, nothing changes")

    # PREPARE replaces an open session; it never reuses its key or handle.
    _, _, _, page, _ = open_session()
    old_sid = page.sid
    st, r = sess(helper.OP_PREPARE)
    ok(st == 0 and r[:8].hex() != old_sid and not session.is_open(), "PREPARE replaces an open session")
    st, _ = page.begin()
    ok(st == helper.NO_SESSION, "the replaced session's handle opens nothing")

    # ACTIVATE's frame.
    def try_activate(secret=None, server_time=None, nonce_len=32):
        st, r = sess(helper.OP_PREPARE)
        pub = r[8:72]
        code, start = to_api("/api/session/start", {"session_pub": pub.hex(), "ttl": 900})
        code, a = to_helper("/webauthn/get", {"publicKey": start["options"]["publicKey"]})
        cdj = base64.urlsafe_b64decode(a["response"]["clientDataJSON"] + "==")
        n = bytes.fromhex(start["server_nonce"])[:nonce_len]
        return sess(helper.OP_ACTIVATE, activate_body(n, 900, start["server_time"] if server_time is None else server_time,
                                                      os.urandom(16) if secret is None else secret, cdj))[0]
    ok(try_activate(secret=bytes(16)) == helper.INVALID, "a page secret of zeros is refused (0x01)")
    ok(try_activate(secret=b"\x5a" * 16) == helper.INVALID, "a page secret of one repeated byte is refused (0x01)")
    ok(try_activate(server_time=10 ** 15) == helper.CLOCK, "a server time past the largest RFC 8941 integer: 0x07")
    ok(try_activate(server_time=1767225600) == helper.NOT_AUTHORIZED,
       "a server time other than the one the challenge commits to: not authorized")
    ok(try_activate(nonce_len=8) == helper.INVALID, "a server nonce shorter than 16 bytes is refused")

    # The generator. A failed draw at ACTIVATE opens nothing and drops the key.
    _, _, _, page, _ = open_session()
    sess(helper.OP_PREPARE)
    real = session.draws.source
    session.draws.source = lambda n: (_ for _ in ()).throw(OSError("no generator"))
    st, r = sess(helper.OP_PREPARE)
    ok(st == helper.RANDOM, "PREPARE with a failing generator: 0x08")
    session.draws.source = real
    st, r = sess(helper.OP_PREPARE)
    pub = r[8:72]
    code, start = to_api("/api/session/start", {"session_pub": pub.hex(), "ttl": 900})
    code, a = to_helper("/webauthn/get", {"publicKey": start["options"]["publicKey"]})
    cdj = base64.urlsafe_b64decode(a["response"]["clientDataJSON"] + "==")
    session.draws.source = lambda n: (_ for _ in ()).throw(OSError("no generator"))
    body = activate_body(bytes.fromhex(start["server_nonce"]), 900, start["server_time"], os.urandom(16), cdj)
    st, _ = sess(helper.OP_ACTIVATE, body)
    ok(st == helper.RANDOM and not session.prepared, "ACTIVATE with a failing generator: 0x08, and the prepared key is dropped")
    session.draws.source = real
    stuck = helper.DrawCheck(source=lambda n: b"\x07" * n)
    ok(stuck.draw() is None and stuck.failed and stuck.draw() is None, "a stuck generator fails the draw check for good")
    seq = iter([b"\x01" * 15 + b"\x02" + os.urandom(16), b"\x01" * 15 + b"\x02" + os.urandom(16)])
    twice = helper.DrawCheck(source=lambda n: next(seq))
    ok(twice.draw() is not None and twice.draw() is None, "a draw repeating an earlier one fails the draw check")

    # A repeated r means a repeated k: nothing is signed and the session ends.
    _, _, _, page, _ = open_session()

    class SameK:
        def __init__(self, key):
            self.key, self.der = key, None

        def sign(self, data, alg):
            self.der = self.der or self.key.sign(data, alg)
            return self.der

        def public_key(self):
            return self.key.public_key()
    session.key = SameK(session.key)
    page.begin()
    st1, _ = page.signed("/api/echo", b"{}")
    st2, _ = page.signed("/api/echo", b"{}")
    ok(st1 == 0 and st2 == helper.RANDOM and not session.is_open(), "a repeated r: 0x08, and the session ends")
    session.draws = helper.DrawCheck()   # the check stays failed until a restart; start afresh for the rest

    # The server's clock check must come within 5 s of the token.
    _, _, fin, page, _ = open_session(clock_check=False)
    with api.lock:
        api.sessions[page.sid]["clock_at"] -= 6
    page.begin()
    st, h = page.signed("/api/session/clock", b"{}", tag=fin["clock_token"])
    code, res = send("/api/session/clock", b"{}", h)
    ok(code == 401 and page.sid not in api.sessions, "a clock check more than 5 s late is refused and the session forgotten")

    # Card removal ends the session, like unplugging the dongle.
    _, _, _, page, _ = open_session()
    reader.present.clear()
    session.close("card removed from the reader")
    st, _ = page.begin()
    ok(st == helper.NO_SESSION, "removing the card ends the session")
    code, r = to_helper("/webauthn/get", {"publicKey": {"challenge": "AAAA", "rpId": "localhost"}})
    ok(code == 409, "sign-in without a card on the reader fails cleanly")

    reader.present.set()
    st, _, fin, *_ = open_session(ttl=36000)
    ok(st == 0, "card placed again: a new sign-in opens a new session")
    ok(fin.get("expires_in") == 8 * 3600, f"the API trusts a session key for 8 h at most ({fin.get('expires_in')} s)")

    for s in servers:
        s.shutdown()
    print(f"\nALL {len(passed)} CHECKS PASSED")


if __name__ == "__main__":
    sys.exit(main())
