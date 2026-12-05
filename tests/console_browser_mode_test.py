# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Console in browser mode ("tap to get a session"): a CDP virtual NFC
authenticator plays the card, and every page is guarded (tests/webauthn_guard.py):
no request reaches a real key. Start the console first:
    CONSOLE_PORT=18766 .venv/bin/python tools/signing-console/server.py
    /tmp/hidhop-pw/bin/python tests/console_browser_mode_test.py
"""
import time
from playwright.sync_api import sync_playwright
from webauthn_guard import guard, self_check   # no test request may reach a real security key
with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1280, "height": 1300})
    self_check(ctx, None, "http://localhost:18766/")
    pg = guard(ctx, ctx.new_page(), transport="nfc", hasUserVerification=False, isUserVerified=False)
    errs = []; pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto("http://localhost:18766/?mode=browser")
    time.sleep(0.5)
    print("mode:", pg.input_value("#mode"), "| helper box hidden:", pg.is_hidden("#helperKv"), "| tap note visible:", pg.is_visible("#browserNote"))
    def click(sel, wait=0.8): pg.click(sel); time.sleep(wait)
    click("#bRegister"); click("#bOpen", 1.2)
    for r in ("balance", "transfer", "echo"): click(f"[data-req={r}]")
    for a in ("tamper", "tamper2", "replay", "unsigned", "nonce"): click(f"[data-atk={a}]")
    pg.fill("#benchN", "5"); click("#bBench", 0.3)
    pg.wait_for_function("document.getElementById('benchState').textContent.startsWith('done')", timeout=60000)
    print("bench:", pg.inner_text("#benchState"))
    print("\n".join(pg.eval_on_selector_all(".exch", "els => els.map(e => e.querySelector('b').textContent + ' => ' + e.querySelector('.pill').textContent + ' ' + (e.querySelector('.muted')?.textContent || '').slice(0, 110))")))
    print(pg.inner_text("#benchTable"))
    pg.screenshot(path="/tmp/console-browser-mode.png")
    click("[data-atk=afterclose]")
    print("after close:", pg.inner_text(".exch b"), "=>", pg.inner_text(".exch .pill"))
    print("server sessions after that close:", pg.evaluate("fetch('/api/status').then(r => r.json())")["sessions"])
    click("#bOpen", 1.2)
    print("server sessions after opening one:", pg.evaluate("fetch('/api/status').then(r => r.json())")["sessions"])
    click("#bClose")
    print("close button:", pg.inner_text(".exch b"), "=>", pg.inner_text(".exch .pill"), "|", pg.inner_text(".exch .muted")[:120])
    print("server sessions after Close:", pg.evaluate("fetch('/api/status').then(r => r.json())")["sessions"])
    print("errors:", errs)
    b.close()
