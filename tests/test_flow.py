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


def signed(path, body, issued, keyid, own_nonce=False, url=None):
    digest = f"sha-256=:{base64.b64encode(hashlib.sha256(body).digest()).decode()}:"
    nonce, created = issued
    if own_nonce:
        nonce += 5
    comp = {"@method": "POST", "@target-uri": url or ORIGIN + path, "content-digest": digest,
            "content-type": "application/json"}
    params = (f'({" ".join(chr(34) + c + chr(34) for c in COMPONENTS)});created={created};'
              f'nonce="{nonce}";keyid="{keyid}";alg="ecdsa-p256-sha256"')
    base = "\n".join(f'"{c}": {comp[c]}' for c in COMPONENTS) + f'\n"@signature-params": {params}'
    st, r = sess(helper.OP_SIGN, base.encode())
    if st:
        return st, None, None
    headers = {"Content-Type": "application/json", "Content-Digest": digest,
               "Signature-Input": f"sig1={params}", "Signature": f"sig1=:{base64.b64encode(r[:64]).decode()}:"}
    nxt = struct.unpack("<IQ", r[64:76])
    return st, headers, nxt


def send(path, body, headers):
    return http("POST", ORIGIN + path, body, headers)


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

    # Register through the helper, as the page does.
    opts = to_api("/api/register/begin")[1]
    code, cred = to_helper("/webauthn/create", {"publicKey": opts["publicKey"]})
    ok(code == 200 and to_api("/api/register/complete", cred)[1].get("ok"), "passkey registered via the helper")

    code, _ = to_helper("/webauthn/create", {"publicKey": opts["publicKey"]}, origin="http://evil.localhost")
    ok(code == 403, "a page origin that isn't allowed is refused")

    # Open a session: PREPARE -> start -> sign-in -> ACTIVATE -> finish.
    def open_session(ttl=900):
        st, r = sess(helper.OP_PREPARE)
        sid, pub = r[:8].hex(), r[8:72].hex()
        start = to_api("/api/session/start", {"sid": sid, "session_pub": pub, "ttl": ttl})[1]
        code, a = to_helper("/webauthn/get", {"publicKey": start["options"]["publicKey"]})
        assert code == 200, a
        nonce = bytes.fromhex(start["server_nonce"])
        cdj = base64.urlsafe_b64decode(a["response"]["clientDataJSON"] + "==")
        st, r = sess(helper.OP_ACTIVATE, bytes([len(nonce)]) + nonce + struct.pack("<I", ttl) + cdj)
        fin = to_api("/api/session/finish", {"sid": sid, "assertion": a})[1]
        return st, r, fin, sid, (nonce, cdj, ttl)

    st, r, fin, sid, replay_parts = open_session()
    ok(st == 0 and r[4:].decode() == ORIGIN and fin.get("ok"), "card sign-in opens a session bound to the page origin")

    st, _ = sess(helper.OP_ACTIVATE, bytes([32]) + replay_parts[0] + struct.pack("<I", 900) + replay_parts[1])
    ok(st != 0, "the same assertion can't activate twice")

    st, r = sess(helper.OP_BEGIN, struct.pack("<Q", int(time.time())))
    issued = struct.unpack("<IQ", r[:12])
    ok(st == 0 and r[12:].hex() == sid, "BEGIN issues nonce 1 and the helper's time")

    sent = []
    for amount in (10, 25, 40):
        body = json.dumps({"amount": amount, "from": "checking", "to": "savings"}).encode()
        st, h, issued = signed("/api/transfer", body, issued, sid)
        code, res = send("/api/transfer", body, h)
        assert code == 200, res
        sent.append((body, h))
    ok(True, "3 signed transfers accepted by the API (RFC 9421 ecdsa-p256-sha256)")

    code, _ = send("/api/transfer", *sent[0])
    ok(code == 401, "replay rejected by the API")

    pub = "04" * 64
    code, r = to_api("/api/session/start", {"sid": sid, "session_pub": pub, "ttl": 900})
    ok(code == 409, "a session ID already in use can't start another sign-in")
    code, _ = to_api("/api/session/start", {"sid": "not-hex", "session_pub": pub, "ttl": 900})
    ok(code == 400, "a malformed session ID is refused")
    code, _ = to_api("/api/session/start", {"sid": "00" * 8, "session_pub": pub, "ttl": 0})
    ok(code == 400, "a zero ttl is refused")

    body = b'{"amount":5,"from":"checking","to":"savings"}'
    st, h, issued2 = signed("/api/transfer", body, issued, sid)
    code, res = send("/api/transfer", b'{"amount":900,"from":"checking","to":"savings"}', h)
    ok(code == 401, "body edited in transit rejected")
    issued = issued2

    st, _, _ = signed("/api/transfer", body, issued, sid, own_nonce=True)
    ok(st == helper.MISMATCH, "page choosing its own nonce refused by the helper")

    st, _, _ = signed("/api/transfer", body, issued, sid, url="https://bank.example/api/transfer")
    ok(st == helper.NOT_AUTHORIZED, "signing for another origin's URL refused")

    code, _ = to_helper("/sess", {"h": "03" + "00" * 8}, origin="http://127.0.0.1:1")
    ok(code == 403, "another origin can't drive the session")

    # A signed close: afterwards the API accepts nothing from the session,
    # not even a request signed before it and sent later.
    body = b'{"amount":2,"from":"checking","to":"savings"}'
    st, banked, issued = signed("/api/transfer", body, issued, sid)
    st, h, issued = signed("/api/session/close", b"", issued, sid)
    code, res = send("/api/session/close", b"", h)
    ok(code == 200 and res["result"]["closed"] == sid, "a signed close ends the session at the API")
    code, _ = send("/api/transfer", body, banked)
    ok(code == 401, "a request signed before the close is refused after it")

    # Card removal ends the session, like unplugging the dongle.
    reader.present.clear()
    session.close("card removed from the reader")
    st, _ = sess(helper.OP_BEGIN, struct.pack("<Q", int(time.time())))
    ok(st == helper.NO_SESSION, "removing the card ends the session")
    code, r = to_helper("/webauthn/get", {"publicKey": {"challenge": "AAAA", "rpId": "localhost"}})
    ok(code == 409, "sign-in without a card on the reader fails cleanly")

    reader.present.set()
    st, _, fin, *_ = open_session(ttl=36000)
    ok(st == 0, "card placed again: a new sign-in opens a new session")
    ok(fin.get("expires_in") == 8 * 3600, f"the API trusts a session key for 8 h at most ({fin.get('expires_in')} s)")

    code, status = http("GET", HELPER + "/status", headers={"Origin": ORIGIN})
    ok(code == 200 and status["session"] and status["card"], "/status reports card and session")

    for s in servers:
        s.shutdown()
    print(f"\nALL {len(passed)} CHECKS PASSED")


if __name__ == "__main__":
    sys.exit(main())
