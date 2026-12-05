# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Checks the web test page (tools/card-on-phone) in Chromium with a virtual NFC
security key that has no PIN: register, sign in, and the page's own
verification of the signature. A real card on a real phone is the same page
with the browser's own NFC prompt in between. Every page is guarded
(tests/webauthn_guard.py): no request reaches a real key.

    /tmp/hidhop-pw/bin/python tests/card_on_phone_test.py "$PWD"
"""
import functools, http.server, socketserver, sys, threading
from pathlib import Path
from playwright.sync_api import sync_playwright
from webauthn_guard import guard, self_check   # no test request may reach a real security key

ROOT = Path(sys.argv[1]); PORT = 18797
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(ROOT / "tools/card-on-phone"))
handler.log_message = lambda *a: None
socketserver.ThreadingTCPServer.allow_reuse_address = True
srv = socketserver.ThreadingTCPServer(("127.0.0.1", PORT), handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
fails = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (f"   [{detail}]" if detail and not ok else ""))
    if not ok:
        fails.append(name)


with sync_playwright() as p:
    b = p.chromium.launch(channel="chromium", headless=True)
    ctx = b.new_context(viewport={"width": 390, "height": 760})
    self_check(ctx, None, f"http://localhost:{PORT}/")
    pg = guard(ctx, ctx.new_page(), transport="nfc", hasResidentKey=False, hasUserVerification=False, isUserVerified=False)
    pg.goto(f"http://localhost:{PORT}/")
    check("sign-in is not offered before a card is registered", pg.is_disabled("#signin"))
    pg.click("#register"); pg.wait_for_function("document.getElementById('verdict').textContent !== ''", timeout=10000)
    check("the card registers", "Registered" in pg.inner_text("#verdict"), pg.inner_text("#verdict") + " | " + pg.inner_text("#log"))
    check("the browser reports it reached the key by NFC", "nfc" in pg.inner_text("#log"), pg.inner_text("#log"))
    pg.click("#signin"); pg.wait_for_function("document.getElementById('verdict').textContent !== ''", timeout=10000)
    check("the card signs in and the page verifies the signature", "The card works on a web page" in pg.inner_text("#verdict"),
          pg.inner_text("#verdict") + " | " + pg.inner_text("#log"))
    check("no PIN was involved", "PIN or fingerprint used: no" in pg.inner_text("#log"))
    pg.screenshot(path="/tmp/hopctx/card-on-phone.png")
    # A signature from some other key must not pass: swap the stored public key for a different one.
    pg.evaluate("""async () => { const k = await crypto.subtle.generateKey({name:'ECDSA', namedCurve:'P-256'}, true, ['sign','verify']);
        const spki = await crypto.subtle.exportKey('spki', k.publicKey); const s = JSON.parse(localStorage.getItem('hidhop-card-test'));
        s.spki = btoa(String.fromCharCode(...new Uint8Array(spki))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,''); localStorage.setItem('hidhop-card-test', JSON.stringify(s)); }""")
    pg.click("#signin"); pg.wait_for_function("document.getElementById('verdict').textContent !== ''", timeout=10000)
    check("a signature that does not match the registered key is refused", "Not signed in" in pg.inner_text("#verdict"), pg.inner_text("#verdict"))
    b.close()
srv.shutdown()
print("failures:", len(fails), fails if fails else "")
sys.exit(1 if fails else 0)
