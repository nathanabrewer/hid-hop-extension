# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Serves the exercises page: try the card path yourself, with live timings.

The page (index.html, beside this file) runs a few exercises through the
HID-HOP extension, the helper, a card reader and a card, and shows how long
each took at your desk. This server only answers questions the page can't
answer from inside the browser:

  - Is a FIDO security key plugged into this Mac? While one is, the page
    keeps its sign-in buttons off: a request the browser handles itself (when
    the extension hands one back) would reach that key.
  - Which helper is installed, and which extension folder the browser loads.
  - Which readers there are and whether a card is on one (read from PC/SC
    without connecting to the card).
  - On request, a read-only look at a card (SELECT of the FIDO applet and
    CTAP2 GetInfo), and a card-only timing that registers and signs in for an
    invented site with a credential the card does not keep.

It listens on 127.0.0.1 only. Every API call must carry the token this run
put into the page, and come from the page's own origin, so another web page
can't use it.

    .venv/bin/python tools/exercises/server.py [--extension DIR] [--port 18788]
    then open http://localhost:18788/

--extension names the folder the browser loads unpacked (default: this
repository's extension/), so the page can show its version.

Nothing here sets a PIN, resets a card, writes an applet or allows a site.
"""
import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
HELPER = "/Library/Application Support/HID-HOP/hidhop-host"
FIDO_AID = "A0000006472F0001"
FIDO_USAGE_PAGE = 0xF1D0
TEST = os.environ.get("HIDHOP_TEST") == "1"   # desk tests only: see fido_devices() and --no-pcsc

card_lock = threading.Lock()   # one card operation at a time


def fido_devices():
    """Names of the HID devices on this Mac that present the FIDO usage page.
    Under HIDHOP_TEST=1 the names come from the file HIDHOP_TEST_HID_FILE
    instead, so a desk test can show both states. Returns None when the list
    can't be read, which the page treats as "not safe"."""
    if TEST and os.environ.get("HIDHOP_TEST_HID_FILE"):
        text = Path(os.environ["HIDHOP_TEST_HID_FILE"]).read_text().strip()
        return [line for line in text.splitlines() if line.strip()]
    try:
        out = subprocess.run(["ioreg", "-r", "-c", "IOHIDDevice", "-l", "-w0"], capture_output=True,
                             text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    names = []
    for block in out.split("+-o ")[1:]:
        if re.search(r'"(?:Primary|Device)UsagePage" = %d\b' % FIDO_USAGE_PAGE, block):
            m = re.search(r'"Product" = "([^"]*)"', block)
            names.append(m.group(1) if m else "a security key")
    return sorted(set(names))


def helper_version():
    try:
        out = subprocess.run([HELPER, "--version"], capture_output=True, text=True, timeout=10)
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def extension_version(folder):
    try:
        return json.loads((Path(folder) / "manifest.json").read_text())["version"]
    except (OSError, ValueError, KeyError):
        return None


def readers_state(pcsc):
    """Readers and whether a card is on each, with its ATR, from PC/SC's
    status without connecting to any card."""
    if not pcsc:
        return {"off": True, "readers": []}
    try:
        from smartcard.scard import (SCARD_SCOPE_USER, SCARD_STATE_PRESENT, SCARD_STATE_UNAWARE,
                                     SCardEstablishContext, SCardGetStatusChange, SCardListReaders,
                                     SCardReleaseContext)
    except ImportError:
        return {"error": "pyscard is not installed for this Python", "readers": []}
    hr, ctx = SCardEstablishContext(SCARD_SCOPE_USER)
    if hr:
        return {"error": "PC/SC is not available", "readers": []}
    try:
        hr, names = SCardListReaders(ctx, [])
        if hr or not names:
            return {"readers": []}
        hr, states = SCardGetStatusChange(ctx, 0, [(n, SCARD_STATE_UNAWARE) for n in names])
        found = []
        for name, event, atr in states:
            present = bool(event & SCARD_STATE_PRESENT)
            atr = bytes(atr) if present else b""
            hist = atr[4:-1]
            found.append({"name": name.strip(), "card": present, "atr": atr.hex(" ").upper() or None,
                          "says": hist.decode() if hist and all(32 <= b < 127 for b in hist) else None})
        return {"readers": found}
    finally:
        SCardReleaseContext(ctx)


def reader_named(name):
    from smartcard.System import readers
    for r in readers():
        if str(r).strip() == name:
            return r
    raise LookupError("that reader is gone")


def probe(name):
    """Read-only: SELECT the FIDO applet and ask CTAP2 GetInfo."""
    from fido2.ctap2 import Ctap2
    from fido2.pcsc import CtapPcscDevice
    reader = reader_named(name)
    conn = reader.createConnection()
    conn.connect()
    aid = list(bytes.fromhex(FIDO_AID))
    t0 = time.perf_counter()
    data, sw1, sw2 = conn.transmit([0x00, 0xA4, 0x04, 0x00, len(aid)] + aid + [0x00])
    while sw1 == 0x61:
        more, sw1, sw2 = conn.transmit([0x00, 0xC0, 0x00, 0x00, sw2])
        data += more
    select_ms = (time.perf_counter() - t0) * 1000
    conn.disconnect()
    if (sw1, sw2) != (0x90, 0x00):
        return {"fido": False, "sw": f"{sw1:02X}{sw2:02X}"}
    dev = CtapPcscDevice(reader.createConnection(), reader.name)
    try:
        t0 = time.perf_counter()
        info = Ctap2(dev).get_info()
        info_ms = (time.perf_counter() - t0) * 1000
    finally:
        dev.close()
    return {"fido": True, "select": bytes(data).decode(errors="replace"), "select_ms": round(select_ms),
            "info_ms": round(info_ms), "versions": list(info.versions), "aaguid": str(info.aaguid),
            "algorithms": [a.get("alg") for a in info.algorithms or []], "extensions": list(info.extensions),
            "pin": ("set" if info.options.get("clientPin") else "not set") if "clientPin" in info.options else "no PIN support",
            "free_passkeys": info.remaining_disc_creds}


def card_time(name):
    """Card only, no browser: register for an invented site with a credential
    the card does not keep, then sign in with it. No PIN is used: a card that
    asks for one for every operation is reported and skipped."""
    sys.path.insert(0, str(ROOT / "helper"))
    from cryptnox_helper import NeedPin, make_client
    from fido2.pcsc import CtapPcscDevice
    from fido2.webauthn import AuthenticatorData, CollectedClientData
    origin, rp_id = "https://exercises.example", "exercises.example"
    dev = CtapPcscDevice(reader_named(name).createConnection(), name)
    try:
        client = make_client(dev, origin)
        t0 = time.perf_counter()
        try:
            reg = client.make_credential({
                "rp": {"id": rp_id, "name": "HID-HOP exercises"},
                "user": {"id": os.urandom(16), "name": "exercise-user", "displayName": "Exercise user"},
                "challenge": os.urandom(32), "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                "authenticatorSelection": {"residentKey": "discouraged", "userVerification": "discouraged"}})
        except NeedPin:
            return {"skipped": "the card asks for its PIN for every operation"}
        register_ms = (time.perf_counter() - t0) * 1000
        cred = reg.response.attestation_object.auth_data.credential_data
        t0 = time.perf_counter()
        got = client.get_assertion({"rpId": rp_id, "challenge": os.urandom(32), "userVerification": "discouraged",
                                    "allowCredentials": [{"type": "public-key", "id": cred.credential_id}]}).get_response(0)
        signin_ms = (time.perf_counter() - t0) * 1000
        auth_data = AuthenticatorData(got.response.authenticator_data)
        cred.public_key.verify(bytes(auth_data) + CollectedClientData(got.response.client_data).hash,
                               got.response.signature)   # raises if the signature is bad
        return {"register_ms": round(register_ms), "signin_ms": round(signin_ms), "verified": True}
    finally:
        dev.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "hidhop-exercises"

    def log_message(self, *a):
        pass

    def send(self, code, body, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                         "style-src 'unsafe-inline'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def host_ok(self):
        port = self.server.server_address[1]
        return self.headers.get("Host") in (f"localhost:{port}", f"127.0.0.1:{port}")

    def api_ok(self):
        port = self.server.server_address[1]
        return (self.host_ok() and secrets.compare_digest(self.headers.get("X-Exercise-Token", ""), self.server.token)
                and self.headers.get("Origin", f"http://localhost:{port}") == f"http://localhost:{port}"
                and self.headers.get("Sec-Fetch-Site", "same-origin") == "same-origin")

    def do_GET(self):
        if not self.host_ok():
            return self.send(403, {"error": "wrong host"})
        if self.path in ("/", "/index.html"):
            page = (HERE / "index.html").read_text().replace("{{TOKEN}}", self.server.token)
            page = page.replace("{{MODE}}", "desk" if TEST else "")
            return self.send(200, page.encode(), "text/html; charset=utf-8")
        if self.path == "/api/state":
            if not self.api_ok():
                return self.send(403, {"error": "not this page"})
            return self.send(200, {"fido": fido_devices(), "helper": helper_version(),
                                   "extension": extension_version(self.server.extension),
                                   "pcsc": readers_state(self.server.pcsc)})
        return self.send(404, {"error": "not found"})

    def do_POST(self):
        if not self.api_ok():
            return self.send(403, {"error": "not this page"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 <= length <= 4096:   # a negative length would read until the client closes
                return self.send(400, {"error": "bad request"})
            ask = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self.send(400, {"error": "bad request"})
        run = {"/api/probe": probe, "/api/cardtime": card_time}.get(self.path)
        if not run:
            return self.send(404, {"error": "not found"})
        if not self.server.pcsc:
            return self.send(200, {"error": "card reading is off in this run"})
        if not card_lock.acquire(timeout=1):
            return self.send(200, {"error": "another card operation is running"})
        try:
            return self.send(200, run(str(ask.get("reader", ""))))
        except Exception as e:   # the page shows what went wrong; nothing is retried
            return self.send(200, {"error": f"{type(e).__name__}: {e}"})
        finally:
            card_lock.release()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--port", type=int, default=18788)
    ap.add_argument("--extension", default=str(ROOT / "extension"), help="the folder the browser loads unpacked")
    ap.add_argument("--no-pcsc", action="store_true", help="desk tests: don't read card readers at all")
    args = ap.parse_args()
    if args.no_pcsc and not TEST:
        sys.exit("--no-pcsc is for desk tests (HIDHOP_TEST=1)")
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    srv.token, srv.extension, srv.pcsc = secrets.token_urlsafe(24), args.extension, not args.no_pcsc
    print(f"exercises: open http://localhost:{args.port}/" + ("  (DESK TEST MODE)" if TEST else ""), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
