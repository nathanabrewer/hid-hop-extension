# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Browser test of "Let this site use my security key" (extension/inject.js relax()).

A page on http://localhost:18783 asks for a passkey the way some banks do:
built-in authenticator only, discoverable credential, user verification
required. The only authenticator present is Chrome's virtual authenticator set
up as a USB security key (standing in for the HID-HOP dongle). No native host is
installed in the test profile, so the extension hands every request to the
browser. Checks:
  1. switch off: setup fails (the site's limit hides the key);
  2. switch on:  setup succeeds with the USB key;
  3. sign-in with the credential marked transport "internal" and hint
     "client-device": fails with the switch off, succeeds with it on.

Every page is guarded (tests/webauthn_guard.py): no request reaches a real key.

    /tmp/hidhop-pw/bin/python tests/allowkeys_browser_test.py "$PWD"
"""
import http.server, socketserver, sys, tempfile, threading
from pathlib import Path
from playwright.sync_api import sync_playwright
from webauthn_guard import guard, new_page, self_check   # no test request may reach a real security key

ROOT = Path(sys.argv[1]); EXT = ROOT / "extension"
PAGE = b"""<!doctype html><title>bank-like passkey test</title><body><script>
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
window.setup = async () => {
  try {
    const c = await navigator.credentials.create({ publicKey: {
      rp: { name: 'Bank-like test', id: 'localhost' }, user: { id: rnd(16), name: 'test-user', displayName: 'Test User' },
      challenge: rnd(32), pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 4000, hints: ['client-device'],
      authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' } } });
    window.credId = c.rawId; return 'created ' + c.authenticatorAttachment;
  } catch (e) { return 'failed ' + e.name; }
};
window.signin = async () => {
  try {
    const a = await navigator.credentials.get({ publicKey: { challenge: rnd(32), rpId: 'localhost', timeout: 4000,
      userVerification: 'required', hints: ['client-device'],
      allowCredentials: [{ type: 'public-key', id: window.credId, transports: ['internal'] }] } });
    return 'signed in, uv=' + ((new Uint8Array(a.response.authenticatorData)[32] & 4) ? 1 : 0);
  } catch (e) { return 'failed ' + e.name; }
};
</script></body>"""

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(PAGE)
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
srv = socketserver.TCPServer(("127.0.0.1", 18783), H); threading.Thread(target=srv.serve_forever, daemon=True).start()

fails = 0
def check(label, got, want):
    global fails
    ok = got.startswith(want); fails += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {label:42} {got}")

with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(tempfile.mkdtemp(prefix="ak-"), channel="chromium", headless=True,
        args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
    sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
    for page in ctx.pages: guard(ctx, page)
    self_check(ctx, sw, "http://localhost:18783/")
    pg = new_page(ctx); logs = []; pg.on("console", lambda m: logs.append(m.text))
    pg.goto("http://localhost:18783/")
    setsites = lambda sites: sw.evaluate(f"() => chrome.storage.local.set({{ keySites: {sites!r} }})")

    setsites([]);            check("setup, switch off", pg.evaluate("setup()"), "failed")
    setsites(["localhost"]); check("setup, switch on", pg.evaluate("setup()"), "created cross-platform")
    setsites([]);            check("sign-in (internal-only), switch off", pg.evaluate("signin()"), "failed")
    setsites(["localhost"]); check("sign-in (internal-only), switch on", pg.evaluate("signin()"), "signed in, uv=1")
    asked = sw.evaluate("async () => (await chrome.storage.session.get('asked:localhost'))['asked:localhost']")
    print("     popup would show, last request:", asked)
    print("     page console:", [l for l in logs if "HID-HOP" in l])
    ctx.close()
print("failures:", fails); sys.exit(1 if fails else 0)
