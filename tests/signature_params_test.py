# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Signature parameters are read the way the signer read them.

A quoted tag such as "x;created=1999999999;nonce=4000000000" is one string to
the stick and the helpers. A verifier that split the parameters on ";" would
read the caller's nonce and time from it while the signature still verified.
This checks the shared parser, both reference verifiers (the signing console's
server and the dongle demo) and the Python helper's signing rules, with an
invented session key. Desktop only: no card, dongle or browser.

    .venv/bin/python tests/signature_params_test.py
"""
import base64
import http.client
import importlib.util
import sys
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
demo = load("demo", ROOT / "reference/dongle_continuous_signing_demo.py")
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


def sign(key, base):
    r, s = decode_dss_signature(key.sign(base.encode(), ec.ECDSA(hashes.SHA256())))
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
    ("nonce given twice", INNER + f';nonce="999"' + ISSUED),
    ("an unknown parameter", INNER + ISSUED + ';foo="x"'),
    ("created as a string", INNER + f';created="{NOW}";nonce="{NONCE}";keyid="{KEYID}";alg="ecdsa-p256-sha256"'),
    ("nonce as an integer", INNER + f';created={NOW};nonce={NONCE};keyid="{KEYID}";alg="ecdsa-p256-sha256"'),
    ("a nonce that isn't a decimal number", INNER + f';created={NOW};nonce="+7";keyid="{KEYID}";alg="ecdsa-p256-sha256"'),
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


def console_try(params, extra=(), sig_label="sig1", input_label="sig1"):
    body = b'{"to":"savings","amount":5}'
    digest = console.content_digest(body)
    comp = {"@method": "POST", "@target-uri": console.ORIGIN + FakeRequest.path,
            "content-digest": digest, "content-type": "application/json"}
    base = "\n".join(f'"{c}": {comp[c]}' for c in console.COMPONENTS) + f'\n"@signature-params": {params}'
    console.sessions[KEYID] = {"key": key.public_key(), "expires": time.time() + 600, "last_nonce": 0,
                               "origin": console.ORIGIN, "signed": 0}
    headers = [("Signature-Input", f"{input_label}={params}"), ("Signature", f"{sig_label}=:{sign(key, base)}:"),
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

# ------------------------------------------------------------ the dongle demo's verifier
server = demo.Server()


def demo_try(params):
    req = demo.make_request(5)
    base = demo.signature_base(req, params)
    server.sessions[KEYID] = {"key": key.public_key(), "expires": time.time() + 600, "last_nonce": 0}
    req["headers"]["signature-input"] = f"sig1={params}"
    req["headers"]["signature"] = f"sig1=:{sign(key, base)}:"
    accepted, why = server.handle(req)
    return accepted, why, server.sessions[KEYID]["last_nonce"]


accepted, why, last = demo_try(INNER + HIDDEN)
check("demo: the hidden-parameter request verifies and acts on the issued nonce", accepted and last == NONCE,
      f"{why}, last nonce {last}")
accepted, why, _ = demo_try(INNER + f';nonce="999"' + ISSUED)
check("demo: a signed request with nonce twice is refused", not accepted, why)
accepted, why, last = demo_try(INNER + ISSUED)
check("demo: an ordinary signed request still verifies", accepted and last == NONCE, why)

# ------------------------------------------------------------ the Python helper's signing rules
sess = helper.Session()
sess.key = ec.generate_private_key(ec.SECP256R1())
sess.sid = bytes.fromhex(KEYID)
sess.origin = "http://localhost:8768"


def helper_try(params):
    sess.issued = (NONCE, NOW)
    lines = ['"@method": POST', f'"@target-uri": {sess.origin}/api/transfer',
             f'"@signature-params": {params}']
    return sess._sign("\n".join(lines).encode())[0]


check("helper: signs an ordinary request", helper_try(INNER + ISSUED) == helper.OK)
check("helper: signs with a plain tag", helper_try(INNER + ISSUED + ';tag="batch-1"') == helper.OK)
check("helper: refuses a tag that looks like parameters", helper_try(INNER + HIDDEN) == helper.INVALID)
check("helper: refuses nonce twice", helper_try(INNER + ';nonce="999"' + ISSUED) == helper.INVALID)
check("helper: refuses created twice", helper_try(INNER + ISSUED + f";created={NOW}") == helper.INVALID)
check("helper: refuses an unknown parameter", helper_try(INNER + ISSUED + ';foo="x"') == helper.INVALID)
check("helper: refuses created as a string",
      helper_try(INNER + f';created="{NOW}";nonce="{NONCE}";keyid="{KEYID}";alg="ecdsa-p256-sha256"') == helper.INVALID)

print(f"failures: {failures}")
sys.exit(1 if failures else 0)
