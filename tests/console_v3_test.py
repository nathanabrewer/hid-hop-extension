#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0
"""Signing-session protocol v3 in the signing console's service
(tools/signing-console/server.py): a session key is trusted only with the
stick's binding, a signature by the passkey that made the sign-in over a
message naming the key.

- The challenge and binding vectors shared with the stick's tests
  (hid-hop-firmware: fido/authenticator/tests/session.rs and
  tests/signing/verifier_test.py), and the binding message written out here
  independently.
- The binding's rules: required and exactly 64 bytes, under the sign-in's own
  credential only, ES256 on P-256 only, over this server's values; a
  substituted key, a replayed binding, a v2 challenge, swapped signatures and
  a binding dressed as an assertion are refused; each refusal leaves neither a
  started sign-in nor a session.
- The same refusals through the HTTP handler, where the started sign-in is
  spent before anything else in the request is read.
- The extension's helper can't make a binding (it holds its session key in
  software, and the card signs only assertions), so a helper session is
  refused. That refusal is intended.

A software passkey stands in for the stick; its keys are invented.

    .venv/bin/python tests/console_v3_test.py
"""
import base64
import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from fido2.cose import ES256, EdDSA
from fido2.webauthn import AttestedCredentialData, AuthenticatorData, CollectedClientData

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_flow as t  # noqa: E402  (the console module, the helper, the software card, free ports)

api, helper = t.api, t.helper
M0, WALL = 1000.0, 1767225600.0

# Shared with the stick's tests: nonce 00..0f, session key 40..7f, ttl 900,
# server time 1767225600.
VECTOR = (bytes(range(16)), bytes(range(0x40, 0x80)), 900, 1767225600,
          "bc720709e17e2f175aa6d3ddedc15d9a8b105d64f96a226863626bfcfa9f8895")
# Shared with the same files: RP ID hash 80..9f, client data hash a0..bf,
# session key 40..7f, server time 1767225600, and per vector the nonce
# length (nonce 00..), ttl as sent, SHA-256 of the message, and the RFC 6979
# signature (r || s) under the invented scalar 0x11 * 32.
BIND_VECTORS = [
    (16, 0, "4b2cf7895aed942f39f5b4b3bc19e87b0493c1758b66218d4f97c1989e942aca",
     "e3b19dbce9693a1f259d26cdc5e8ebe2b8110a9bbea53c7945a046d9ca7fe0ad"
     "ee4ff0de7facb8244773f93da9d587ad86c26d60bcf746336ff73e37dd3fbb70"),
    (64, 100000, "41d20fd213d0d200cd73f3594d91254feab0fedf42998755d6f91e1b54c51c1e",
     "fcd7743c367781cfd516ca0f04cd1711085ff754cddfc5606b4813e3e780a433"
     "713af9703263722de218eaa0da00a008f6c81f178a9ab9715db3456204c916d1"),
]

failures = 0


def check(name, ok, detail=""):
    global failures
    print(("  ok   " if ok else "  FAIL ") + name + ("" if ok else f"  ({detail})"), flush=True)
    if not ok:
        failures += 1


def refused(fn):
    """Whether fn raises (a refusal: the FIDO2 library raises KeyError or
    TypeError for a malformed assertion) rather than returning. Every caller
    also checks that nothing was left behind."""
    try:
        fn()
    except Exception:
        return True
    return False


def b64u(b):
    return base64.urlsafe_b64encode(bytes(b)).rstrip(b"=").decode()


def expected_binding_message(rp_id_hash, client_data_hash, nonce, pub, ttl, server_time):
    """The binding message written out here, independently of the server:
    the tag zero-padded to 37 bytes, the RP ID hash, the client data hash,
    the nonce with its length, ttl and the server's time (big-endian), and
    SHA-256 of the session key last."""
    return (b"hidhop-session-bind-v3" + b"\0" * 15 + rp_id_hash + client_data_hash
            + bytes([len(nonce)]) + nonce + ttl.to_bytes(4, "big")
            + server_time.to_bytes(8, "big") + hashlib.sha256(pub).digest())


def session_key():
    k = ec.generate_private_key(ec.SECP256R1())
    n = k.public_key().public_numbers()
    return k, n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


class Credential:
    """A software passkey with an ES256 key, as the stick holds one: it signs
    assertions, and at ACTIVATE the binding of its own session key."""

    def __init__(self, rp_id="localhost"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id = os.urandom(16)
        self.rp_id, self.count = rp_id, 0
        self.data = AttestedCredentialData.create(b"\0" * 16, self.id,
                                                  ES256.from_cryptography_key(self.key.public_key()))

    def sign(self, msg):
        return self.key.sign(msg, ec.ECDSA(hashes.SHA256()))

    def assert_(self, challenge, auth_data=None):
        """The credential's JSON, as the page sends it, for an assertion with
        user presence over `challenge`."""
        self.count += 1
        cd = CollectedClientData.create(type="webauthn.get", challenge=challenge, origin=api.ORIGIN)
        self.client_data_hash = cd.hash
        ad = auth_data if auth_data is not None else bytes(AuthenticatorData.create(
            hashlib.sha256(self.rp_id.encode()).digest(), AuthenticatorData.FLAG.UP, self.count))
        sig = self.sign(ad + cd.hash)
        self.last = (bytes(cd), ad, sig)
        return {"id": b64u(self.id), "rawId": b64u(self.id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "authenticatorData": b64u(ad),
                             "signature": b64u(sig)}}

    def bind(self, nonce, pub, ttl, server_time, client_data_hash=None, rp_id=None):
        """What the stick returns at ACTIVATE after this credential's last
        assertion: r || s over the binding message, as hex."""
        msg = expected_binding_message(hashlib.sha256((rp_id or self.rp_id).encode()).digest(),
                                       client_data_hash or self.client_data_hash, nonce, pub, ttl,
                                       server_time)
        r, s = decode_dss_signature(self.sign(msg))
        return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


class EdCredential(Credential):
    """A software passkey with an Ed25519 key: it can sign in, but the stick
    can't bind a session with it."""

    def __init__(self, rp_id="localhost"):
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.id = os.urandom(16)
        self.rp_id, self.count = rp_id, 0
        self.data = AttestedCredentialData.create(b"\0" * 16, self.id,
                                                  EdDSA.from_cryptography_key(self.key.public_key()))

    def sign(self, msg):
        return self.key.sign(msg)

    def bind(self, nonce, pub, ttl, server_time, client_data_hash=None, rp_id=None):
        """An Ed25519 signature is already 64 raw bytes."""
        msg = expected_binding_message(hashlib.sha256((rp_id or self.rp_id).encode()).digest(),
                                       client_data_hash or self.client_data_hash, nonce, pub, ttl,
                                       server_time)
        return self.sign(msg).hex()


def challenge_of(nonce, pub, st, ttl=900):
    return api.session_challenge(nonce, pub, ttl, st)


def vectors():
    nonce, pub, ttl, st, want = VECTOR
    check("the console computes the shared v3 challenge vector",
          api.session_challenge(nonce, pub, ttl, st).hex() == want)
    check("the console's challenge is not the helper's v2 challenge",
          helper.challenge(nonce, pub, ttl, st).hex() != want)
    scalar = ec.derive_private_key(int("11" * 32, 16), ec.SECP256R1())
    rp_hash, cdh = bytes(range(0x80, 0xa0)), bytes(range(0xa0, 0xc0))
    for nlen, ttl, digest, sig in BIND_VECTORS:
        n = bytes(range(nlen))
        msg = api.binding_message(rp_hash, cdh, n, pub, ttl, st)
        good = (msg == expected_binding_message(rp_hash, cdh, n, pub, ttl, st)
                and hashlib.sha256(msg).hexdigest() == digest and msg[22:37] == bytes(15))
        try:
            raw = bytes.fromhex(sig)
            scalar.public_key().verify(encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                                            int.from_bytes(raw[32:], "big")),
                                       msg, ec.ECDSA(hashes.SHA256()))
        except Exception:
            good = False
        check(f"binding vector with a {nlen}-byte nonce and ttl {ttl}: message, hash and the stick's"
              " signature agree", good)
    check("a nonce over 64 bytes builds no binding message",
          refused(lambda: api.binding_message(rp_hash, cdh, bytes(65), pub, 1, st)))


def service():
    """activate_session directly: each refusal leaves nothing behind."""
    cred, other = Credential(), Credential()      # the same person's two passkeys
    api.creds.extend([cred.data, other.data])

    def attempt(why, pub=None, sticks_pub=None, signer=None, binding=..., nonce_for=None,
                rp_id=None, assertion=None, ttl=900):
        _, stick = session_key()
        pub = pub or stick
        sid, n, st, _ = api.start_session(pub, ttl, now=M0, wall=WALL)
        a = assertion(n, pub, st) if assertion else cred.assert_(challenge_of(n, pub, st, ttl))
        if binding is ...:
            binding = (signer or cred).bind(nonce_for or n, sticks_pub or pub, ttl, st,
                                            client_data_hash=cred.client_data_hash, rp_id=rp_id)
        no = refused(lambda: api.activate_session(sid, a, binding, now=M0 + 5))
        check(f"refused: {why}; nothing left behind",
              no and sid not in api.pending and sid not in api.sessions)

    attempt("no binding", binding=None)
    attempt("a short binding", binding="00" * 63)
    attempt("a long binding", binding="00" * 65)
    attempt("a binding that isn't hex", binding="zz" * 64)
    attempt("a binding of zeros", binding="00" * 64)
    _, scripts_pub = session_key()
    _, sticks_pub = session_key()
    attempt("a key a script substituted (the stick binds only its own)", pub=scripts_pub,
            sticks_pub=sticks_pub)
    attempt("a binding by the person's other passkey", signer=other)
    attempt("a binding for another nonce", nonce_for=os.urandom(32))
    attempt("a binding for another RP", rp_id="other.example")
    attempt("a sign-in over the v2 challenge (the v2 tag)",
            assertion=lambda n, pub, st: cred.assert_(helper.challenge(n, pub, 900, st)))
    attempt("a malformed assertion", assertion=lambda n, pub, st: {"id": "x"})
    attempt("no assertion", assertion=lambda n, pub, st: None)

    # A binding replayed into another session.
    _, pub = session_key()
    sid, n, st, _ = api.start_session(pub, 900, now=M0, wall=WALL)
    first = cred.assert_(challenge_of(n, pub, st))
    good = cred.bind(n, pub, 900, st)
    api.activate_session(sid, first, good, now=M0 + 5)
    _, pub2 = session_key()
    sid2, n2, st2, _ = api.start_session(pub2, 900, now=M0, wall=WALL)
    second = cred.assert_(challenge_of(n2, pub2, st2))
    check("refused: a binding replayed into another session; nothing left behind",
          refused(lambda: api.activate_session(sid2, second, good, now=M0 + 5))
          and sid2 not in api.pending and sid2 not in api.sessions)
    del api.sessions[sid]

    # The assertion's signature offered as the binding, and the binding
    # offered as the assertion's signature.
    _, pub = session_key()
    sid, n, st, _ = api.start_session(pub, 900, now=M0, wall=WALL)
    a = cred.assert_(challenge_of(n, pub, st))
    r, s = decode_dss_signature(cred.last[2])
    check("refused: the assertion's signature offered as the binding",
          refused(lambda: api.activate_session(sid, a, (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex(),
                                               now=M0 + 5))
          and sid not in api.pending and sid not in api.sessions)
    sid, n, st, _ = api.start_session(pub, 900, now=M0, wall=WALL)
    a = cred.assert_(challenge_of(n, pub, st))
    binding = cred.bind(n, pub, 900, st)
    raw = bytes.fromhex(binding)
    a["response"]["signature"] = b64u(encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                                           int.from_bytes(raw[32:], "big")))
    check("refused: the binding offered as the assertion's signature",
          refused(lambda: api.activate_session(sid, a, binding, now=M0 + 5))
          and sid not in api.pending and sid not in api.sessions)

    # A binding dressed as an assertion, as a script that ground the client
    # data could make one verify: authenticatorData is the binding message
    # without its last 32 bytes, signed by the credential with the client
    # data hash after it. Only the RP ID hash check stands in the way.
    sid, n, st, _ = api.start_session(pub, 900, now=M0, wall=WALL)
    m = api.binding_message(hashlib.sha256(b"localhost").digest(), bytes(32), n, pub, 900, st)
    a = cred.assert_(challenge_of(n, pub, st), auth_data=m[:-32])
    check("refused: a binding message presented as an assertion's authenticatorData",
          refused(lambda: api.activate_session(sid, a, cred.bind(n, pub, 900, st), now=M0 + 5))
          and sid not in api.pending and sid not in api.sessions)

    # Only ES256 on P-256.
    ed = EdCredential()
    api.creds.append(ed.data)
    _, pub = session_key()
    sid, n, st, _ = api.start_session(pub, 900, now=M0, wall=WALL)
    a = ed.assert_(challenge_of(n, pub, st))
    check("refused: a valid Ed25519 passkey (it can sign in, not bind); nothing left behind",
          refused(lambda: api.activate_session(sid, a, ed.bind(n, pub, 900, st), now=M0 + 5))
          and sid not in api.pending and sid not in api.sessions)

    # A good binding opens a session, under the credential that signed in.
    for who, c in (("the first passkey", cred), ("the second passkey", other)):
        _, pub = session_key()
        sid, n, st, _ = api.start_session(pub, 900, now=M0, wall=WALL)
        a = c.assert_(challenge_of(n, pub, st))
        ttl, token = api.activate_session(sid, a, c.bind(n, pub, 900, st), now=M0 + 5)
        check(f"a sign-in and binding by {who} open a session", sid in api.sessions and ttl == 900
              and token and sid not in api.pending)
        check(f"{who}: the same sign-in can't finish twice",
              refused(lambda: api.activate_session(sid, a, c.bind(n, pub, 900, st), now=M0 + 6)))
        del api.sessions[sid]
    return cred


def handler(cred):
    """The same through HTTP: the started sign-in is spent before the
    assertion or the binding is read, so a malformed request leaves nothing
    to finish later."""
    for srv in api.bind_loopback(t.API_PORT, api.Handler):
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    def start(pub):
        code, r = t.to_api("/api/session/start", {"session_pub": pub.hex(), "ttl": 900})
        assert code == 200, r
        return r, base64.urlsafe_b64decode(r["options"]["publicKey"]["challenge"] + "==")

    cases = [
        ("no binding", lambda a, b: {"assertion": a}),
        ("a binding of 63 bytes", lambda a, b: {"assertion": a, "binding": "00" * 63}),
        ("a binding of 128 characters that aren't hex", lambda a, b: {"assertion": a, "binding": "zz" * 64}),
        ("a binding that isn't a string", lambda a, b: {"assertion": a, "binding": 7}),
        ("a malformed assertion", lambda a, b: {"assertion": {"id": 1}, "binding": b}),
        ("no assertion", lambda a, b: {"binding": b}),
    ]
    for why, body in cases:
        _, pub = session_key()
        r, ch = start(pub)
        n, st = bytes.fromhex(r["server_nonce"]), r["server_time"]
        a = cred.assert_(ch)
        b = cred.bind(n, pub, 900, st)
        code, res = t.to_api("/api/session/finish", {"session_pub": pub.hex(), **body(a, b)})
        gone = r["sid"] not in api.pending
        code2, _ = t.to_api("/api/session/finish", {"session_pub": pub.hex(), "assertion": a, "binding": b})
        check(f"HTTP: {why} is refused (400), the sign-in is spent, and the right request can't finish it after",
              code == 400 and gone and code2 == 400 and r["sid"] not in api.sessions, (code, res, code2))
    _, pub = session_key()
    r, ch = start(pub)
    a = cred.assert_(ch)
    code, res = t.to_api("/api/session/finish", {"session_pub": pub.hex(), "assertion": a,
                                                 "binding": cred.bind(bytes.fromhex(r["server_nonce"]), pub, 900,
                                                                      r["server_time"])})
    check("HTTP: a sign-in with its binding opens a session and gets a clock token",
          code == 200 and res.get("ok") and res.get("clock_token") and r["sid"] in api.sessions, res)
    api.sessions.pop(r["sid"], None)
    code, _ = t.to_api("/api/session/finish-v2", {"session_pub": pub.hex()})
    source = (t.ROOT / "tools/signing-console/server.py").read_text()
    check("no v2 route, and nothing of the v2 tag left in the server",
          code == 404 and "hidhop-session-v2" not in source and api.TAG == b"hidhop-session-v3")
    # The v2 stand-in lives in tests/ only (test_flow.py, fake_stack.py).
    code, _ = t.to_api("/fake/v2/finish", {"session_pub": pub.hex()})
    check("the server has no /fake/ route, and nothing of the tests' v2 stand-in",
          code == 404 and "/fake/" not in source and "v2_start" not in source and "v2_finish" not in source)


def helper_session():
    """The extension's helper, with the software card: its session key is in
    software and the card signs only assertions, so it has no binding to
    give. Its session is refused, as intended."""
    reader = t.FakeReader()
    session = helper.Session()
    session.card_present = reader.present.is_set
    card = t.FakeCard(reader)
    for srv in helper.bind_loopback(t.HELPER_PORT, helper.make_handler(card, session, reader, {t.ORIGIN})):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    opts = t.to_api("/api/register/begin")[1]
    code, made = t.to_helper("/webauthn/create", {"publicKey": opts["publicKey"]})
    assert code == 200 and t.to_api("/api/register/complete", made)[1].get("ok"), made
    st, r = t.sess(helper.OP_PREPARE)
    assert st == 0, st
    pub = r[8:72]
    code, start = t.to_api("/api/session/start", {"session_pub": pub.hex(), "ttl": 900})
    assert code == 200, start
    code, a = t.to_helper("/webauthn/get", {"publicKey": start["options"]["publicKey"]})
    assert code == 200, a
    nonce = bytes.fromhex(start["server_nonce"])
    cdj = base64.urlsafe_b64decode(a["response"]["clientDataJSON"] + "==")
    st, _ = t.sess(helper.OP_ACTIVATE, t.activate_body(nonce, 900, start["server_time"], os.urandom(16), cdj))
    check("helper: ACTIVATE refuses the v3 console's challenge (the helper speaks v2)", st != 0, st)
    code, res = t.to_api("/api/session/finish", {"session_pub": pub.hex(), "assertion": a})
    check("helper: the console refuses the helper's sign-in without a binding; nothing left behind",
          code == 400 and start["sid"] not in api.pending and start["sid"] not in api.sessions, res)
    # Even if the page made up a binding of the right length: refused.
    code, start = t.to_api("/api/session/start", {"session_pub": pub.hex(), "ttl": 900})
    code, a = t.to_helper("/webauthn/get", {"publicKey": start["options"]["publicKey"]})
    code, res = t.to_api("/api/session/finish", {"session_pub": pub.hex(), "assertion": a, "binding": "01" * 64})
    check("helper: with a made-up binding, still refused; nothing left behind",
          code == 400 and start["sid"] not in api.pending and start["sid"] not in api.sessions, res)


def main():
    print("protocol v3 in the signing console's service")
    vectors()
    cred = service()
    handler(cred)
    helper_session()
    print(f"failures: {failures}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
