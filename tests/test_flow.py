#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""End-to-end test of the helper without hardware.

A software authenticator stands in for the card. Everything else is real:
the helper's HTTP API and session rules, and the signing console's API
service (tools/signing-console/server.py), which verifies every RFC 9421
signature. The console opens only protocol v3 sessions, which the helper
can't, so the test plays the console's v2 sign-in start and finish itself
(v2_start and v2_finish, with the same FIDO2 library checks) and hands the
key to the console's trust_key. The test plays the page, sending the same
requests and Origin headers a browser would.

    .venv/bin/python tests/test_flow.py

The servers listen on ports the system has free (CONSOLE_TEST_PORT and
HELPER_TEST_PORT name fixed ones, as tests/fake_stack.py does).
"""
import base64
import hashlib
from http.client import HTTPConnection
import importlib.util
import json
import os
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ROOT = Path(__file__).resolve().parent.parent


def free_loopback_port(avoid=()):
    """A port free on both 127.0.0.1 and ::1 at the moment of asking."""
    for _ in range(50):
        with socket.socket() as s4:
            s4.bind(("127.0.0.1", 0))
            port = s4.getsockname()[1]
            if port in avoid:
                continue
            try:
                with socket.socket(socket.AF_INET6) as s6:
                    s6.bind(("::1", port))
                return port
            except OSError:
                continue
    raise RuntimeError("no port free on both loopback addresses")


API_PORT = int(os.environ.get("CONSOLE_TEST_PORT") or 0) or free_loopback_port()
HELPER_PORT = int(os.environ.get("HELPER_TEST_PORT") or 0) or free_loopback_port(avoid=(API_PORT,))
ORIGIN = f"http://localhost:{API_PORT}"
ORIGIN2 = "http://localhost:18799"     # a second page origin the helper allows
# The events that belong to one page origin, listed only to it.
PAGE_EVENTS = ("session opened", "session ended", "assertion", "credential created")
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


def to_api(path, obj=None, origin=None):
    return http("POST", ORIGIN + path, json.dumps(obj).encode() if obj is not None else b"",
                {"Origin": origin} if origin else None)


def raw(port, method, path, host, origin=None, body=None, addr="127.0.0.1"):
    """One request with exactly the Host (and Origin) given; returns (status, JSON)."""
    c = HTTPConnection(addr, port, timeout=5)
    headers = {"Host": host, "Content-Type": "application/json"}
    if origin:
        headers["Origin"] = origin
    c.request(method, path, body=body, headers=headers)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, json.loads(data) if data else None


class Clocks:
    """The helper session's two clocks, each the real one plus an offset a
    test moves: a sleep moves the wall clock only, a clock set moves it
    either way, time passing moves both."""

    def __init__(self):
        self.mono_skew = self.wall_skew = 0.0

    def mono(self):
        return time.monotonic() + self.mono_skew

    def wall(self):
        return time.time() + self.wall_skew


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


# The console speaks session protocol v3 only: a session opens with the
# stick's binding, which this helper (protocol v2, lab-only) can't make, so
# the console refuses the helper's sign-ins (tests/console_v3_test.py checks
# that). To go on testing the helper's session rules against the console's
# RFC 9421 verifier, this test plays the console's v2 start and finish
# itself, in this process: the challenge the helper computes, the same FIDO2
# library checks of the sign-in, then the console's trust_key. Nothing in
# server.py serves a v2 session; this stand-in exists only here.
V2_PENDING = {}


def v2_start(pub, ttl):
    """What the console's start answered under v2: the options for a
    sign-in whose challenge the helper's ACTIVATE accepts."""
    sid = api.session_id(pub)
    nonce, server_time = os.urandom(32), int(time.time())
    challenge = helper.challenge(nonce, pub, ttl, server_time)
    opts, state = api.rp.authenticate_begin(api.creds, user_verification="discouraged", challenge=challenge)
    V2_PENDING[sid] = (state, pub, ttl)
    return {"options": json.loads(json.dumps(dict(opts))), "server_nonce": nonce.hex(),
            "server_time": server_time, "sid": sid}


def v2_finish(pub, assertion):
    """What the console's finish did under v2: the sign-in checked against
    the stored challenge, then the key trusted."""
    sid = api.session_id(pub)
    state, pub, ttl = V2_PENDING.pop(sid)
    api.rp.authenticate_complete(state, api.creds, api.AuthenticationResponse.from_dict(assertion))
    ttl, token = api.trust_key(sid, pub, ttl, time.monotonic())
    return {"ok": True, "sid": sid, "expires_in": ttl, "clock_token": token}


def main():
    reader = FakeReader()
    clocks = Clocks()
    session = helper.Session(mono=clocks.mono, wall=clocks.wall)
    session.card_present = reader.present.is_set
    card = FakeCard(reader)
    allowed = {ORIGIN, ORIGIN2}
    servers = [*api.bind_loopback(API_PORT, api.Handler),
               *helper.bind_loopback(HELPER_PORT, helper.make_handler(card, session, reader, allowed))]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    passed = []

    def ok(cond, what):
        assert cond, what
        passed.append(what)
        print("  ✓", what)

    # The helper's v2 vectors. The console computes v3's (checked with the
    # firmware's vectors in tests/console_v3_test.py), so the two differ.
    pub = bytes(range(0x40, 0x80))
    ok(helper.challenge(bytes(range(16)), pub, 900, 1767225600).hex() == CHALLENGE_VECTOR
       and api.session_challenge(bytes(range(16)), pub, 900, 1767225600).hex() != CHALLENGE_VECTOR,
       "the helper computes the v2 challenge vector; the console's challenge is not v2's")
    ok(helper.make_handle(bytes(range(0xa0, 0xb0)), bytes(range(0xb0, 0xc0))).hex() == HANDLE_VECTOR,
       "helper computes the shared handle vector")

    # Register through the helper, as the page does.
    opts = to_api("/api/register/begin")[1]
    code, cred = to_helper("/webauthn/create", {"publicKey": opts["publicKey"]})
    ok(code == 200 and to_api("/api/register/complete", cred)[1].get("ok"), "passkey registered via the helper")

    code, _ = to_helper("/webauthn/create", {"publicKey": opts["publicKey"]}, origin="http://evil.localhost")
    ok(code == 403, "a page origin that isn't allowed is refused")

    # Open a session: PREPARE -> start -> sign-in -> ACTIVATE -> finish ->
    # the clock check (start and finish by the v2 stand-in above).
    def open_session(ttl=900, clock_check=True):
        page = Page()
        st, r = sess(helper.OP_PREPARE)
        assert st == 0, st
        page.sid, pub = r[:8].hex(), r[8:72]
        assert page.sid == hashlib.sha256(pub).digest()[:8].hex(), "sid is derived from the key"
        start = v2_start(pub, ttl)
        assert start["sid"] == page.sid, start
        code, a = to_helper("/webauthn/get", {"publicKey": start["options"]["publicKey"]})
        assert code == 200, a
        nonce = bytes.fromhex(start["server_nonce"])
        cdj = base64.urlsafe_b64decode(a["response"]["clientDataJSON"] + "==")
        secret = os.urandom(16)
        st, r = sess(helper.OP_ACTIVATE, activate_body(nonce, ttl, start["server_time"], secret, cdj))
        if st:
            return st, r, None, page, (nonce, cdj, ttl, start)
        page.handle = helper.make_handle(secret, r[4:20])
        fin = v2_finish(pub, a)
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
    ok(st == helper.NO_SESSION, "ACTIVATE while the session is open: 0x02")
    # The same assertion can't open a second session. With the session ended
    # and the same key prepared again, only the spent sign-in stands between
    # it and a second session: refused. With the sign-in put back (the
    # control), the same ACTIVATE opens one, which the rest of this part uses.
    with session.lock:
        kept_key = (session.key, session.pub, session.sid)
        session._end("test: end, keep the key")
        session.key, session.pub, session.sid = kept_key
        session.prepared = True
    secret2 = os.urandom(16)
    body2 = activate_body(nonce, ttl, start["server_time"], secret2, cdj)
    st, _ = sess(helper.OP_ACTIVATE, body2)
    ok(st == helper.NOT_AUTHORIZED and session.last_assertion is None and not session.is_open(ORIGIN),
       "the same assertion can't activate twice: the sign-in was spent")
    with session.lock:
        session.last_assertion = (hashlib.sha256(cdj).digest(), clocks.mono(), clocks.wall(), True, ORIGIN)
    st, r2 = sess(helper.OP_ACTIVATE, body2)
    ok(st == 0, "control: with the sign-in put back, the same ACTIVATE opens a session")
    page.handle = helper.make_handle(secret2, r2[4:20])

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
        ok(st == helper.INVALID and session.is_open(ORIGIN), f"{name} with the handle: 0x01, the session stays")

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
    ok(st == helper.NO_SESSION and session.is_open(ORIGIN),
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
    ok(code == 403 and session.is_open(ORIGIN), "a page origin that isn't allowed can't reach the session (403)")

    # /status, unfiltered: the events never carry an origin or a session id.
    code, status = http("GET", HELPER + "/status", headers={"Origin": ORIGIN})
    ok(code == 200 and status["session"] is True and status["card"] and status["events"]
       and not any(page.sid in e["msg"] or ORIGIN in e["msg"] or "localhost" in e["msg"] for e in status["events"]),
       "/status, to the page that opened the session: open, and no origin or id in any event")
    ok(any(e["msg"] == "session opened" for e in status["events"]),
       "/status, to the page that opened the session: its own session's events are listed")
    code, status = http("GET", HELPER + "/status", headers={"Origin": ORIGIN2})
    ok(code == 200 and status["session"] is False,
       "/status, to another allowed origin: no session (it isn't that page's)")
    ok(not any(e["msg"].startswith(PAGE_EVENTS) for e in status["events"]),
       "/status, to another allowed origin: none of the first page's session or sign-in events")
    code, status = http("GET", HELPER + "/status")
    ok(code == 200 and status == {"running": True},
       "/status, to a caller with no allowed Origin: only that the helper runs")
    for host in ("attacker.example:%d" % HELPER_PORT, "127.0.0.1:%d" % HELPER_PORT, "[::1]:%d" % HELPER_PORT, "localhost"):
        code, _ = raw(HELPER_PORT, "GET", "/status", host, origin=ORIGIN)
        code2, _ = raw(HELPER_PORT, "POST", "/sess", host, origin=ORIGIN, body=b'{"h":"07"}')
        ok(code == 421 and code2 == 421, f"helper: Host {host}: 421 (a rebound name or an IP literal is not localhost)")
    ok(session.is_open(ORIGIN), "the refused requests left the session alone")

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
    ok(st == 0 and not session.is_open(ORIGIN), "CLOSE with the handle ends the helper's session")
    st, _ = page.call(helper.OP_BEGIN)
    ok(st == helper.NO_SESSION, "the closed session's handle opens nothing")

    # The handle. A message without it, or with a wrong one, gets the answer
    # for "no session" and ends the session.
    for what, msg in (("a wrong handle", os.urandom(16)), ("no handle", b""),
                      ("a v1 BEGIN (8 bytes of host time)", struct.pack("<Q", int(time.time())))):
        _, _, _, page, _ = open_session()
        st, _ = sess(helper.OP_BEGIN, msg)
        ok(st == helper.NO_SESSION and not session.is_open(ORIGIN), f"BEGIN with {what} while a session is live: 0x02, and it ends")
        st, _ = page.begin()
        ok(st == helper.NO_SESSION, f"after {what}, the page's own handle opens nothing either")
    _, _, _, page, _ = open_session()
    st, r = sess(helper.OP_INFO)
    ok(st == helper.NO_SESSION and r == b"" and not session.is_open(ORIGIN), "INFO without the handle: 0x02 only, and the session ends")
    st, r = sess(helper.OP_INFO, os.urandom(16))
    ok(st == helper.NO_SESSION and r == b"", "a wrong handle with no session live: 0x02, nothing changes")

    # PREPARE replaces an open session; it never reuses its key or handle.
    _, _, _, page, _ = open_session()
    old_sid = page.sid
    st, r = sess(helper.OP_PREPARE)
    ok(st == 0 and r[:8].hex() != old_sid and not session.is_open(ORIGIN), "PREPARE replaces an open session")
    st, _ = page.begin()
    ok(st == helper.NO_SESSION, "the replaced session's handle opens nothing")

    # ACTIVATE's frame.
    def try_activate(secret=None, server_time=None, nonce_len=32):
        st, r = sess(helper.OP_PREPARE)
        pub = r[8:72]
        start = v2_start(pub, 900)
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
    start = v2_start(pub, 900)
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
    ok(st1 == 0 and st2 == helper.RANDOM and not session.is_open(ORIGIN), "a repeated r: 0x08, and the session ends")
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
    st, r, fin, *_ = open_session(ttl=36000)
    ok(st == 0, "card placed again: a new sign-in opens a new session")
    ok(struct.unpack("<I", r[:4])[0] == 8 * 3600, "the helper opens a session for 8 h at most, whatever the ttl asked")
    ok(fin.get("expires_in") == 8 * 3600, f"the API trusts a session key for 8 h at most ({fin.get('expires_in')} s)")

    # DATA and FINISH with a wrong handle end the session like any message.
    for op, name in ((0x04, "DATA"), (0x05, "FINISH")):
        _, _, _, page, _ = open_session()
        st, _ = sess(op, os.urandom(16))
        ok(st == helper.NO_SESSION and not session.is_open(ORIGIN), f"{name} with a wrong handle: 0x02, and the session ends")

    # The right handle from another allowed page origin has leaked: refused,
    # and the session ends.
    _, _, _, page, _ = open_session()
    st, _ = page.call(helper.OP_INFO, origin=ORIGIN2)
    ok(st == helper.NOT_AUTHORIZED and not session.is_open(ORIGIN) and session.key is None,
       "the right handle from another allowed origin: 0x03, and the session ends")
    _, mine = http("GET", HELPER + "/status", headers={"Origin": ORIGIN})
    _, theirs = http("GET", HELPER + "/status", headers={"Origin": ORIGIN2})
    ok(any(e["msg"].startswith("session ended") for e in mine["events"])
       and not any(e["msg"].startswith(PAGE_EVENTS) for e in theirs["events"]),
       "the end is listed to the page whose session it was, not to the other allowed origin")
    st, _ = page.begin()
    ok(st == helper.NO_SESSION, "after that, the handle opens nothing from its own origin either")

    # The time limit. A session past it has ended for everyone (0x02, as on
    # the stick), and its key goes even when no message comes.
    _, _, _, page, _ = open_session()
    clocks.mono_skew += 901
    clocks.wall_skew += 901
    st, _ = page.begin()
    ok(st == helper.NO_SESSION and session.key is None, "past its time limit: 0x02 to the handle holder, the key dropped")
    _, _, _, page, _ = open_session()
    clocks.mono_skew += 901
    clocks.wall_skew += 901
    time.sleep(helper.WATCH_S * 2)
    ok(not session.active and session.key is None, "past its time limit with no message: the watcher drops the key")

    # A sleep, or the clock set: the monotonic clock and the wall clock part,
    # and the session ends rather than stretch its limits.
    _, _, _, page, _ = open_session()
    clocks.wall_skew += 3600
    st, _ = page.begin()
    ok(st == helper.NO_SESSION and session.key is None, "after a sleep (wall clock 1 h ahead of monotonic): the session ends")
    ok(any("slept" in e["msg"] for e in helper.events[-3:]), "the helper says why: the computer slept or its clock changed")
    _, _, _, page, _ = open_session()
    clocks.wall_skew -= 10
    st, _ = page.begin()
    ok(st == helper.NO_SESSION, "the wall clock set 10 s back: the session ends")
    _, _, _, page, _ = open_session()
    clocks.wall_skew += 1
    st, _ = page.begin()
    ok(st == 0 and session.is_open(ORIGIN), "a 1 s step (within the 2 s allowed): the session stays")
    _, _, _, page, _ = open_session()
    clocks.wall_skew += 3600
    time.sleep(helper.WATCH_S * 2)
    ok(not session.active, "after a sleep with no message: the watcher ends the session")
    # A sign-in made before a sleep doesn't open a session after it.
    st, r = sess(helper.OP_PREPARE)
    start = v2_start(r[8:72], 900)
    code, a = to_helper("/webauthn/get", {"publicKey": start["options"]["publicKey"]})
    clocks.wall_skew += 3600
    cdj = base64.urlsafe_b64decode(a["response"]["clientDataJSON"] + "==")
    st, _ = sess(helper.OP_ACTIVATE, activate_body(bytes.fromhex(start["server_nonce"]), 900, start["server_time"],
                                                   os.urandom(16), cdj))
    ok(st == helper.NOT_AUTHORIZED, "a sign-in from before a sleep opens nothing after it")

    # An r equal to the session key's own x means k was the key: not sent.
    _, _, _, page, _ = open_session()

    class OwnX:
        def __init__(self, key, x):
            self.key, self.x = key, x

        def sign(self, data, alg):
            return encode_dss_signature(self.x, 1)

        def public_key(self):
            return self.key.public_key()
    session.key = OwnX(session.key, int.from_bytes(session.pub[:32], "big"))
    page.begin()
    st, _ = page.signed("/api/echo", b"{}")
    ok(st == helper.RANDOM and not session.is_open(ORIGIN) and session.draws.failed,
       "an r equal to the key's own x: 0x08, the session ends, and no new one opens until a restart")
    session.draws = helper.DrawCheck()

    # The console refuses a POST from another page origin, so no other site
    # can fill its pending sign-ins.
    refused = [to_api("/api/session/start", {"session_pub": os.urandom(64).hex(), "ttl": 900},
                      origin="https://attacker.example")[0] for _ in range(20)]
    ok(set(refused) == {403}, "console: 20 sign-in starts from another page origin are refused (403)")
    st, r = sess(helper.OP_PREPARE)
    code, start = to_api("/api/session/start", {"session_pub": r[8:72].hex(), "ttl": 900}, origin=ORIGIN)
    ok(code == 200, "console: its own page still starts a sign-in after them")

    # The console forgets every session when its two clocks part.
    _, _, _, page, _ = open_session()
    api.forget_stale()
    held = len(api.sessions)
    api.forget_stale(wall=time.time() + 3600)
    ok(held > 0 and not api.sessions and not api.pending,
       "console: after a sleep (wall clock 1 h ahead), every session and sign-in is forgotten")
    api.forget_stale()   # back on the real clocks

    for s in servers:
        s.shutdown()
    print(f"\nALL {len(passed)} CHECKS PASSED")


if __name__ == "__main__":
    sys.exit(main())
