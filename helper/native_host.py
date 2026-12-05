#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Chrome/Edge Native Messaging host: WebAuthn on any site with a FIDO2 card
in a PC/SC (CCID/NFC) reader.

Chrome starts this process for the extension (extension/). Messages both ways
are a 4-byte native-endian length followed by JSON. A one-off message
(sendNativeMessage) gets one reply and Chrome closes the pipe; a port
(connectNative) stays open and is answered message by message. Requests:

  {"op": "dongle.send", "lines": [...]}
      -> {"op": "dongle.sent", "ok": bool, "error": optional}
      Relays sealed lines to the HID-HOP dongle (helper/dongle_link.py).
  {"op": "dongle.status"}
      -> {"dongle": device path | null}

  {"op": "version"}
      -> {"version": "python-dev" | "0.6.0-dev"}
  {"op": "status"}
      -> {"reader": name | null, "card": bool}
  {"op": "create" | "get", "origin": ..., "publicKey": {WebAuthn JSON options},
   "pin": optional}
      -> WebAuthn JSON response (+ "extra" for create: SPKI public key,
         algorithm, authenticator data), or {"fallback": true} to let the
         browser handle it, or {"error", "name"} (a DOMException name),
         or {"need": "pin"}.

The origin comes from the extension, which takes it from Chrome's
`sender.origin` for the calling frame, never from the page. Only the
extension ID in the host manifest can start this host
(scripts/install_native_host.sh copies it to
~/Library/Application Support/Cryptnox/native-host).

CRYPTNOX_HOST_FAKE=1 swaps the card for the software authenticator in
tests/test_flow.py (browser tests without hardware).
"""
import base64
import json
import os
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
CARD_WAIT_S = 30


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def read_message():
    raw = sys.stdin.buffer.read(4)
    if len(raw) < 4:
        sys.exit(0)
    return json.loads(sys.stdin.buffer.read(struct.unpack("=I", raw)[0]))


def write_message(obj):
    data = json.dumps(obj).encode()
    sys.stdout.buffer.write(struct.pack("=I", len(data)) + data)
    sys.stdout.buffer.flush()


def registration_extras(cred):
    """getPublicKey() / getPublicKeyAlgorithm() / getAuthenticatorData() values,
    which the page can't derive from the JSON alone without CBOR parsing."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from fido2.webauthn import AttestationObject
    att = AttestationObject(unb64u(cred["response"]["attestationObject"]))
    cose = att.auth_data.credential_data.public_key
    spki = None
    if cose.get(1) == 2 and cose.get(-1) == 1:   # EC2 on P-256
        pub = ec.EllipticCurvePublicNumbers(int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big"),
                                            ec.SECP256R1()).public_key()
        spki = b64u(pub.public_bytes(serialization.Encoding.DER,
                                     serialization.PublicFormat.SubjectPublicKeyInfo))
    return {"publicKey": spki, "publicKeyAlgorithm": cose.get(3), "authenticatorData": b64u(bytes(att.auth_data))}


# ------------------------------------------------------------------ card
def find_card():
    """(reader name, CtapPcscDevice) for the first reader whose card answers
    the FIDO SELECT, else (first reader name or None, None)."""
    from fido2.pcsc import CtapPcscDevice
    from smartcard.System import readers
    try:
        rs = readers()
    except Exception:
        return None, None
    for r in rs:
        try:
            return r.name.strip(), CtapPcscDevice(r.createConnection(), r.name)
        except Exception:
            continue
    return (rs[0].name.strip() if rs else None), None


def wait_for_card():
    deadline = time.time() + CARD_WAIT_S
    while True:
        name, dev = find_card()
        if dev or time.time() > deadline:
            return name, dev
        time.sleep(0.3)


def run(op, origin, options, pin):
    from cryptnox_helper import NeedPin, make_client
    from fido2.client import ClientError
    name, dev = wait_for_card()
    if dev is None:
        return {"error": "no FIDO card on the reader", "name": "NotAllowedError"}
    try:
        client = make_client(dev, origin, pin)
        if op == "create":
            out = dict(client.make_credential(options))
            out["extra"] = registration_extras(out)
            return out
        return dict(client.get_assertion(options).get_response(0))
    except NeedPin:
        return {"need": "pin"}
    except ClientError as e:
        if e.code == ClientError.ERR.DEVICE_INELIGIBLE:
            if op == "get":
                return {"fallback": True, "why": "no credential for this site on the card"}
            return {"error": "this card is already registered for this account", "name": "InvalidStateError"}
        if e.code == ClientError.ERR.CONFIGURATION_UNSUPPORTED and "verification" in str(e.cause).lower():
            return {"error": "This site requires a card PIN, and this card has none set. "
                             "Set one with scripts/card_pin.py, then try again.",
                    "name": "NotAllowedError", "hint": "set_pin"}
        if e.code == ClientError.ERR.BAD_REQUEST:
            return {"error": f"bad request: {e.cause}", "name": "SecurityError"}
        return {"error": f"{e.code.name}: {e.cause}", "name": "NotAllowedError"}
    finally:
        try:
            dev.close()
        except Exception:
            pass


def run_fake(op, origin, options, pin):
    # Tests only: the software card is never installed, and its state lives
    # where the test says (a folder of its own), never in a shared one.
    sys.path[:0] = [str(HERE), str(HERE.parent / "tests")]
    import pickle
    from fake_card import FakeCard, FakeReader
    if not os.environ.get("CRYPTNOX_HOST_FAKE_STATE"):
        return {"error": "test mode needs CRYPTNOX_HOST_FAKE_STATE", "name": "NotAllowedError"}
    state = Path(os.environ["CRYPTNOX_HOST_FAKE_STATE"])
    reader = FakeReader()
    card = FakeCard(reader)
    from cryptography.hazmat.primitives import serialization
    if state.exists():   # one software card across host launches
        pem, card.cred_id, card.counter = pickle.loads(state.read_bytes())
        card.key = serialization.load_pem_private_key(pem, None)
    if op == "create":
        out = card.register(options, origin)
        out["extra"] = registration_extras(out)
    else:
        allowed = [c["id"] for c in options.get("allowCredentials") or []]
        if allowed and b64u(card.cred_id) not in allowed:
            out = {"fallback": True, "why": "no credential for this site on the card"}
        else:
            out = card.sign_in(options, origin)[0]
    pem = card.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    state.write_bytes(pickle.dumps((pem, card.cred_id, card.counter)))
    return out


def outcome(out):
    """How a card operation ended, in a fixed word: never the site, the key,
    the PIN or any text a page wrote."""
    if "need" in out:
        return "pin-wrong" if out.get("wrong") else "pin-needed"
    if out.get("fallback"):
        return "handed-to-browser"
    if "name" in out:
        return "failed " + "".join(c for c in str(out["name"]) if c.isascii() and c.isalpha())
    return "ok" if "id" in out else "no-answer"


def log(req, out):
    """One line per card operation in ~/Library/Logs/HID-HOP/python-helper.log,
    for diagnosing why a site got the browser's own flow: the time, the
    operation and how it ended, so the log is not a history of where the
    card was used. Private to the user (700/600), kept under 256 KB with one
    older file. The old log, which named sites, is removed."""
    if req.get("op") not in ("create", "get"):
        return
    try:
        old = Path.home() / "Library/Logs/Cryptnox/native-host.log"
        if old.exists():
            old.unlink()
        d = Path.home() / "Library/Logs/HID-HOP"
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        f = d / "python-helper.log"
        if f.exists() and f.stat().st_size > 256 * 1024:
            f.replace(d / "python-helper.log.1")
        fd = os.open(f, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "a") as w:
            w.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} python {req['op']} {outcome(out)}\n")
    except Exception:
        pass


_dongle = None


def dongle():
    global _dongle
    if _dongle is None:
        from dongle_link import DongleLink
        _dongle = DongleLink()
    return _dongle


def main():
    # One request per loop until Chrome closes the pipe (read_message exits).
    while True:
        handle(read_message())


def handle(req):
    def respond(obj):
        log(req, obj)
        write_message(obj)
    fake = os.environ.get("CRYPTNOX_HOST_FAKE") == "1"
    try:
        if req.get("op") == "dongle.send":
            # Not logged: one per focus change, and there is nothing to read in it.
            return write_message({"op": "dongle.sent", **dongle().send(req.get("lines"))})
        if req.get("op") == "dongle.status":
            return write_message(dongle().status())
        if req.get("op") == "version":
            # A development helper either way. Its card path is the one from
            # before helper 0.6.0 (a status check selects the card, and the
            # card's attestation passes through), so with a real card it gives
            # a version the extension doesn't offer the card through. The
            # software card for tests touches no card for a status check and
            # attests "none", which is what the extension's window says.
            return respond({"version": "0.6.0-dev" if fake else "python-dev"})
        if req.get("op") == "status":
            if fake:
                return respond({"reader": "Fake NFC", "card": True})
            name, dev = find_card()
            if dev:
                dev.close()
            return respond({"reader": name, "card": dev is not None})
        if req.get("op") in ("create", "get"):
            fn = run_fake if fake else run
            return respond(fn(req["op"], req["origin"], req["publicKey"], req.get("pin")))
        respond({"error": "unknown op", "name": "NotSupportedError"})
    except Exception as e:  # always answer, or the page hangs until timeout
        respond({"error": f"{type(e).__name__}: {e}", "name": "NotAllowedError"})


if __name__ == "__main__":
    main()
