# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Signature parameters are read the way the signer read them.

A quoted tag such as "x;created=1999999999;nonce=4000000000" is one string to
the stick and the helpers. A verifier that split the parameters on ";" would
read the caller's nonce and time from it while the signature still verified.
This checks the shared parser, the signing console's server (its reference
verifier) and the Python helper's signing rules, with an invented session
key. Desktop only: no card, dongle or browser.

    .venv/bin/python tests/signature_params_test.py
"""
import base64
import http.client
import importlib.util
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "reference"))
sys.path.insert(0, str(ROOT / "helper"))
from signature_input import SignatureInputError, parse_signature_input, session_fields  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


console = load("console_server", ROOT / "tools/signing-console/server.py")
helper = load("cryptnox_helper", ROOT / "helper/cryptnox_helper.py")

failures = 0


def check(name, ok, detail=""):
    global failures
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"  ({detail})"))
    failures += 0 if ok else 1


def refused(text, components=console.COMPONENTS):
    try:
        session_fields(text, components)
    except SignatureInputError as e:
        return str(e)
    return None


P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def sign(key, base, high_s=False):
    """base64 of r || s, with S in the low form the signers send, or the high one."""
    r, s = decode_dss_signature(key.sign(base.encode(), ec.ECDSA(hashes.SHA256())))
    s = min(s, P256_N - s)
    if high_s:
        s = P256_N - s
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


NOW = int(time.time())
NONCE = 7
KEYID = "00112233aabbccdd"
INNER = "(" + " ".join(f'"{c}"' for c in console.COMPONENTS) + ")"
ISSUED = f';created={NOW};nonce="{NONCE}";keyid="{KEYID}";alg="ecdsa-p256-sha256"'
HIDDEN = ISSUED + ';tag="x;created=1999999999;nonce=4000000000"'   # a tag that hides parameters

# ------------------------------------------------------------ the parser
label, text, covered, p = parse_signature_input("sig1=" + INNER + HIDDEN)
check("the hidden-parameter line reads the issued nonce and time",
      p["nonce"] == str(NONCE) and p["created"] == NOW and p["tag"] == "x;created=1999999999;nonce=4000000000", p)
check("the parameter text is kept exactly as received", text == INNER + HIDDEN)
check("escaped quotes stay inside the string",
      parse_signature_input("sig1=" + INNER + ISSUED + r';tag="a\";nonce=\"9"')[3]["nonce"] == str(NONCE))
for name, bad in [
    ("a parameter given twice", INNER + ISSUED + f";created={NOW + 99}"),
    ("nonce given twice", INNER + ';nonce="999"' + ISSUED),
    ("an unknown parameter", INNER + ISSUED + ';foo="x"'),
    ("created as a string", INNER + f';created="{NOW}";nonce="{NONCE}";keyid="{KEYID}";alg="ecdsa-p256-sha256"'),
    ("nonce as an integer", INNER + f';created={NOW};nonce={NONCE};keyid="{KEYID}";alg="ecdsa-p256-sha256"'),
    ("a nonce that isn't a decimal number", INNER + f';created={NOW};nonce="+7";keyid="{KEYID}";alg="ecdsa-p256-sha256"'),
    ("a nonce with leading zeros", INNER + f';created={NOW};nonce="007";keyid="{KEYID}";alg="ecdsa-p256-sha256"'),
    ("a second signature", INNER + ISSUED + ", sig2=" + INNER + ISSUED),
    ("text after the parameters", INNER + ISSUED + " x"),
    ("an unclosed string", INNER + ISSUED + ';tag="x'),
    ("a backslash that escapes nothing", INNER + ISSUED + r';tag="a\b"'),
    ("a component listed twice", '("@method" "@method")' + ISSUED),
    ("other components than the server requires", '("@method")' + ISSUED),
    ("a component with parameters", '("@method";req "@target-uri" "content-digest" "content-type")' + ISSUED),
    ("a missing alg", INNER + f';created={NOW};nonce="{NONCE}";keyid="{KEYID}"'),
    ("another alg", INNER + f';created={NOW};nonce="{NONCE}";keyid="{KEYID}";alg="rsa-v1_5-sha256"'),
    ("an expires parameter", INNER + ISSUED + f";expires={NOW + 10**6}"),
]:
    why = refused("sig1=" + bad)
    check(f"refused: {name}", why is not None, "accepted")

# ------------------------------------------------------------ the signing console's server
key = ec.generate_private_key(ec.SECP256R1())


class FakeRequest:
    command = "POST"
    path = "/api/transfer"

    def __init__(self, headers):
        self.headers = http.client.HTTPMessage()
        for k, v in headers:
            self.headers[k] = v


def console_session(public_key):
    """A session past its clock check, with created on this computer's clock
    (the offset maps wall-clock seconds onto the server's monotonic clock)."""
    now = time.monotonic()
    return {"sid": KEYID, "key": public_key, "expires": now + 600, "offset": now - time.time(),
            "clock_token": None, "clock_at": now, "last_used": now, "last_nonce": 0, "signed": 0}


def console_try(params, extra=(), sig_label="sig1", input_label="sig1", high_s=False):
    body = b'{"to":"savings","amount":5}'
    digest = console.content_digest(body)
    comp = {"@method": "POST", "@target-uri": console.ORIGIN + FakeRequest.path,
            "content-digest": digest, "content-type": "application/json"}
    base = "\n".join(f'"{c}": {comp[c]}' for c in console.COMPONENTS) + f'\n"@signature-params": {params}'
    console.sessions[KEYID] = console_session(key.public_key())
    headers = [("Signature-Input", f"{input_label}={params}"), ("Signature", f"{sig_label}=:{sign(key, base, high_s)}:"),
               ("Content-Digest", digest), ("Content-Type", "application/json"), *extra]
    ok, checks, _ = console.verify(FakeRequest(headers), body)
    return ok, checks, console.sessions[KEYID]["last_nonce"]


ok, checks, last = console_try(INNER + HIDDEN)
check("console: the hidden-parameter request verifies and acts on the issued nonce", ok and last == NONCE,
      f"ok {ok}, last nonce {last}, {[c for c in checks if not c['ok']]}")
ok, checks, _ = console_try(INNER + ISSUED + f";created={NOW + 99}")
check("console: a signed request with created twice is refused", not ok, checks)
ok, checks, _ = console_try(INNER + ISSUED, extra=[("Signature-Input", "sig2=" + INNER + ISSUED)])
check("console: a second Signature-Input header is refused", not ok, checks)
ok, checks, _ = console_try(INNER + ISSUED, sig_label="sig2")
check("console: a Signature under another label is refused", not ok, checks)
ok, checks, last = console_try(INNER + ISSUED)
check("console: an ordinary signed request still verifies", ok and last == NONCE, checks)
ok, checks, _ = console_try(INNER + ISSUED, high_s=True)
check("console: the high-S form of a valid signature is refused", not ok
      and any(c["check"].startswith("signature verifies") and not c["ok"] for c in checks), checks)
for bad_created in ("0", "-5"):
    ok, checks, _ = console_try(INNER + f';created={bad_created};nonce="{NONCE}";keyid="{KEYID}";alg="ecdsa-p256-sha256"')
    check(f"console: created={bad_created} is refused", not ok, checks)


# Two copies of one request checked at the same moment. The key below takes
# 50 ms per verification, so both copies pass the first nonce check before
# either records its nonce; only the second check, made together with the
# update, can stop one of them.
class SlowKey:
    def __init__(self, real):
        self.real = real

    def verify(self, *args):
        time.sleep(0.05)
        return self.real.verify(*args)


body = b'{"to":"savings","amount":5}'
digest = console.content_digest(body)
comp = {"@method": "POST", "@target-uri": console.ORIGIN + FakeRequest.path,
        "content-digest": digest, "content-type": "application/json"}
params = INNER + ISSUED
base = "\n".join(f'"{c}": {comp[c]}' for c in console.COMPONENTS) + f'\n"@signature-params": {params}'
headers = [("Signature-Input", f"sig1={params}"), ("Signature", f"sig1=:{sign(key, base)}:"),
           ("Content-Digest", digest), ("Content-Type", "application/json")]
console.sessions[KEYID] = console_session(SlowKey(key.public_key()))
gate, results = threading.Barrier(4), []


def race():
    gate.wait()
    results.append(console.verify(FakeRequest(headers), body)[0])


racers = [threading.Thread(target=race) for _ in range(4)]
for t in racers:
    t.start()
for t in racers:
    t.join()
check("console: of 4 copies verified at once, exactly one is accepted", results.count(True) == 1, results)
check("console: the recorded nonce is the request's", console.sessions[KEYID]["last_nonce"] == NONCE)

# ------------------------------------------------------------ the Python helper's signing rules
sess = helper.Session()
sess.key = ec.generate_private_key(ec.SECP256R1())
_n = sess.key.public_key().public_numbers()
sess.pub = _n.x.to_bytes(32, "big") + _n.y.to_bytes(32, "big")
sess.sid = bytes.fromhex(KEYID)
sess.origin = "http://localhost:8768"


HELPER_LINES = ['"@method": POST', f'"@target-uri": {sess.origin}/api/transfer',
                '"content-digest": sha-256=:AAAA:', '"content-type": application/json']


def helper_try(params, lines=HELPER_LINES):
    sess.issued = (NONCE, NOW, time.monotonic())
    return sess._sign("\n".join([*lines, f'"@signature-params": {params}']).encode())[0]


check("helper: signs an ordinary request", helper_try(INNER + ISSUED) == helper.OK)
check("helper: signs with a plain tag", helper_try(INNER + ISSUED + ';tag="batch-1"') == helper.OK)
check("helper: refuses a tag that looks like parameters", helper_try(INNER + HIDDEN) == helper.INVALID)
check("helper: refuses nonce twice", helper_try(INNER + ';nonce="999"' + ISSUED) == helper.INVALID)
check("helper: refuses created twice", helper_try(INNER + ISSUED + f";created={NOW}") == helper.INVALID)
check("helper: refuses an unknown parameter", helper_try(INNER + ISSUED + ';foo="x"') == helper.INVALID)
L = HELPER_LINES
check("helper: refuses a base with a line the list doesn't cover",
      helper_try(INNER + ISSUED, [*L, '"x-extra": 1']) == helper.INVALID)
check("helper: refuses a base missing a covered line", helper_try(INNER + ISSUED, L[:3]) == helper.INVALID)
check("helper: refuses a base out of the listed order",
      helper_try(INNER + ISSUED, [L[1], L[0], L[2], L[3]]) == helper.INVALID)
check("helper: refuses a second @target-uri line",
      helper_try(INNER + ISSUED, [L[0], '"@target-uri": http://localhost:8768/a', L[1], L[3]]) == helper.INVALID)
check("helper: refuses a component listed twice",
      helper_try('("@method" "@method" "content-digest" "content-type")' + ISSUED,
                 [L[0], L[0], L[2], L[3]]) == helper.INVALID)
check("helper: refuses created as a string",
      helper_try(INNER + f';created="{NOW}";nonce="{NONCE}";keyid="{KEYID}";alg="ecdsa-p256-sha256"') == helper.INVALID)

# The stick's rules (session.rs check_base), and the helper's three stricter ones.
check("helper: refuses \"@signature-params\" as a covered component",
      helper_try('("@method" "@target-uri" "@signature-params")' + ISSUED,
                 [L[0], L[1], '"@signature-params": ("@method");created=1']) == helper.INVALID)
for what, char in (("a CR", "\r"), ("a TAB", "\t"), ("a NUL", "\x00"), ("a right-to-left override", "\u202e"),
                   ("a non-ASCII letter", "\u00e9")):
    check(f"helper: refuses {what} in a component value",
          helper_try(INNER + ISSUED, [L[0], L[1], L[2], '"content-type": application/json' + char]) == helper.INVALID)
check("helper: refuses a # in the target",
      helper_try(INNER + ISSUED, [L[0], L[1] + "#x", L[2], L[3]]) == helper.NOT_AUTHORIZED)
check("helper: refuses a target with no path before its query (stricter than the stick)",
      helper_try(INNER + ISSUED, [L[0], f'"@target-uri": {sess.origin}?x', L[2], L[3]]) == helper.NOT_AUTHORIZED)
check("helper: refuses a target on a longer port (prefix of the origin)",
      helper_try(INNER + ISSUED, [L[0], f'"@target-uri": {sess.origin}0/api', L[2], L[3]]) == helper.NOT_AUTHORIZED)
check("helper: refuses a target with user info",
      helper_try(INNER + ISSUED, [L[0], f'"@target-uri": {sess.origin}@evil.example/', L[2], L[3]]) == helper.NOT_AUTHORIZED)
names16 = ["@method", "@target-uri"] + [f"x-h{k}" for k in range(14)]
lines16 = [L[0], L[1]] + [f'"x-h{k}": {k}' for k in range(14)]
check("helper: signs a base with 16 covered components (the stick's limit)",
      helper_try("(" + " ".join(f'"{n}"' for n in names16) + ")" + ISSUED, lines16) == helper.OK)
check("helper: refuses 17 covered components",
      helper_try("(" + " ".join(f'"{n}"' for n in names16 + ["x-h99"]) + ")" + ISSUED,
                 lines16 + ['"x-h99": 99']) == helper.INVALID)
check("helper: refuses a component name with @ in the middle",
      helper_try('("@method" "@target-uri" "a@b")' + ISSUED, [L[0], L[1], '"a@b": 1']) == helper.INVALID)
check("helper: refuses an upper-case component name",
      helper_try('("@method" "@target-uri" "Content-Type")' + ISSUED, [L[0], L[1], '"Content-Type": x']) == helper.INVALID)
pad = 1536 - len("\n".join([L[0], L[1], L[2], '"content-type": ', f'"@signature-params": {INNER + ISSUED}']).encode())
check("helper: signs a base of 1536 bytes (the stick's limit)",
      helper_try(INNER + ISSUED, [L[0], L[1], L[2], '"content-type": ' + "x" * pad]) == helper.OK)
check("helper: refuses a base of 1537 bytes (0x06)",
      helper_try(INNER + ISSUED, [L[0], L[1], L[2], '"content-type": ' + "x" * (pad + 1)]) == helper.TOO_LONG)
check("helper: refuses an expires parameter (stricter than the stick: freshness comes from created)",
      helper_try(INNER + ISSUED + f";expires={NOW + 60}") == helper.INVALID)
check("helper: refuses a tag with : or / (stricter than the stick)",
      helper_try(INNER + ISSUED + ';tag="a:b/c"') == helper.INVALID)
check("helper: refuses a tag over 64 characters", helper_try(INNER + ISSUED + ';tag="' + "t" * 65 + '"') == helper.INVALID)
check("helper: refuses an escaped quote in a tag", helper_try(INNER + ISSUED + r';tag="a\"b"') == helper.INVALID)
check("helper: refuses created with 16 digits",
      helper_try(INNER + f';created=1{NOW:015d};nonce="{NONCE}";keyid="{KEYID}";alg="ecdsa-p256-sha256"') == helper.INVALID)
check("helper: refuses a parameter on a covered component",
      helper_try('("@method";req "@target-uri" "content-digest" "content-type")' + ISSUED) == helper.INVALID)
check("helper: refuses a nonce with leading zeros (0x05)",
      helper_try(INNER + f';created={NOW};nonce="00{NONCE}";keyid="{KEYID}";alg="ecdsa-p256-sha256"') == helper.MISMATCH)

print(f"failures: {failures}")
sys.exit(1 if failures else 0)
