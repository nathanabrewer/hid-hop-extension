"""Console in browser mode ("tap to get a session"): a CDP virtual NFC
authenticator plays the card. Start the console first:
    CONSOLE_PORT=18766 .venv/bin/python tools/signing-console/server.py
    /tmp/pw/bin/python tests/console_browser_mode_test.py
"""
import time
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": 1280, "height": 1300})
    errs = []; pg.on("pageerror", lambda e: errs.append(str(e)))
    cdp = pg.context.new_cdp_session(pg)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {"protocol": "ctap2", "transport": "nfc",
        "hasResidentKey": True, "hasUserVerification": False, "automaticPresenceSimulation": True}})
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
    print("errors:", errs)
    b.close()
