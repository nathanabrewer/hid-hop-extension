# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Browser test of the field guard (extension/fieldguard.js).

Serves a page of realistic fields on 127.0.0.1:18781 with a login frame from a
second origin (localhost:18782), loads the extension in Chromium, focuses each
field and checks the toolbar badge. Screenshots of the on-page label go to
/tmp/fieldguard/.

    /tmp/pw/bin/python tests/fieldguard_browser_test.py "$PWD"
"""
import http.server, socketserver, sys, tempfile, threading
from pathlib import Path
from playwright.sync_api import sync_playwright
from webauthn_guard import guard, new_page, self_check   # no test request may reach a real security key

ROOT = Path(sys.argv[1]); EXT = ROOT / "extension"; OUT = Path("/tmp/fieldguard"); OUT.mkdir(exist_ok=True)

FRAME = """<!doctype html><body style="font:14px sans-serif;margin:8px">
<form><input id="fu" name="email" type="email" placeholder="Email"><br><br>
<input id="fp" type="password" placeholder="Password"></form></body>"""
PAGE = """<!doctype html><title>Field guard test</title><body style="font:14px sans-serif;margin:40px;line-height:2.6">
<form id="login"><label>Username <input id="user" name="username"></label>
 <label>Password <input id="pw" type="password"></label></form>
<form id="signup"><input id="su-email" type="email" placeholder="Email">
 <input id="su-pw1" type="password" placeholder="New password"> <input id="su-pw2" type="password" placeholder="Repeat"></form>
<div><input id="otp" autocomplete="one-time-code" inputmode="numeric" placeholder="6-digit code"></div>
<div><input id="vcode" name="verificationCode" inputmode="numeric" maxlength="6" placeholder="Code"></div>
<div id="split"><span><input maxlength="1" size="1"><input id="split3" maxlength="1" size="1"><input maxlength="1" size="1"><input maxlength="1" size="1"><input maxlength="1" size="1"><input maxlength="1" size="1"></span></div>
<div><input id="search" type="search" placeholder="Search"></div>
<div><textarea id="chat" placeholder="Message #general"></textarea></div>
<div><input id="ghost" type="password" style="opacity:0.01" placeholder="invisible"></div>
<div style="position:relative;display:inline-block"><input id="covered" type="password" placeholder="covered">
 <div style="position:absolute;inset:0;background:#fee"></div></div>
<div><input id="check" type="checkbox"> remember me</div>
<iframe id="fr" src="http://localhost:18782/frame" style="width:420px;height:110px;border:1px solid #ccc"></iframe>
</body>"""

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (FRAME if self.path.startswith("/frame") else PAGE).encode()
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
for port in (18781, 18782):
    socketserver.TCPServer.allow_reuse_address = True
    s = socketserver.TCPServer(("127.0.0.1", port), H); threading.Thread(target=s.serve_forever, daemon=True).start()

CASES = [  # (selector, frame?, expected badge)
    ("#user", False, "USER"), ("#pw", False, "PW"), ("#su-email", False, "USER"), ("#su-pw1", False, "NEW"),
    ("#otp", False, "OTP"), ("#vcode", False, "OTP"), ("#split3", False, "OTP"),
    ("#search", False, ""), ("#chat", False, ""), ("#ghost", False, "!"), ("#covered", False, "!"),
    ("#check", False, ""), ("#fu", True, "USER"), ("#fp", True, "PW"),
]
fails = 0
with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(tempfile.mkdtemp(prefix="fg-"), channel="chromium", headless=True,
        viewport={"width": 900, "height": 900}, args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
    sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
    pg = new_page(ctx); pg.goto("http://127.0.0.1:18781/"); pg.wait_for_timeout(800)
    tab = sw.evaluate("async () => (await chrome.tabs.query({active: true, currentWindow: true}))[0].id")
    for sel, in_frame, want in CASES:
        target = pg.frame_locator("#fr").locator(sel) if in_frame else pg.locator(sel)
        target.focus(); pg.wait_for_timeout(350)
        got = sw.evaluate(f"async () => await chrome.action.getBadgeText({{tabId: {tab}}})")
        ok = got == want; fails += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {sel:10} badge={got!r:7} want={want!r}")
        if sel in ("#pw", "#su-pw1", "#otp", "#chat", "#covered", "#fp"):
            pg.screenshot(path=str(OUT / f"{sel.strip('#')}.png"))
    ctx.close()
print("failures:", fails); sys.exit(1 if fails else 0)
