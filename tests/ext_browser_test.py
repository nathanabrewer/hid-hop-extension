"""Browser test of the extension: Playwright Chromium loads extension/, the
installed native host runs in fake-card mode, and a plain WebAuthn site
(tests/ext_site.py on :18770, start it first) registers and signs in.

Needs: scripts/install_native_host.sh, and Playwright in any venv:
    python -m venv /tmp/pw && /tmp/pw/bin/pip install playwright && /tmp/pw/bin/playwright install chromium
    /tmp/pw/bin/python tests/ext_browser_test.py "$PWD"
"""
import json, os, sys, tempfile, time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(sys.argv[1])
EXT = ROOT / "extension"
ext_id = (EXT / "EXTENSION_ID").read_text().strip()
udd = Path(tempfile.mkdtemp(prefix="cryptnox-ext-"))
(udd / "NativeMessagingHosts").mkdir()
(udd / "NativeMessagingHosts/com.hidhop.cryptnox.json").write_text(json.dumps({
    "name": "com.hidhop.cryptnox", "description": "test", "path": str(Path.home() / "Library/Application Support/Cryptnox/native-host/native_host.sh"),
    "type": "stdio", "allowed_origins": [f"chrome-extension://{ext_id}/"]}))
state = Path("/tmp/cryptnox-fake-card.pickle")
state.unlink(missing_ok=True)
env = dict(os.environ, CRYPTNOX_HOST_FAKE="1")

with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(str(udd), channel="chromium", headless=True, env=env,
        args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
    sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
    print("extension id:", sw.url.split("/")[2], "expected", ext_id)
    pg = ctx.new_page()
    pg.goto("http://localhost:18770/")
    def step(btn, choose):
        with ctx.expect_page(timeout=10000) as popup:
            pg.click(btn)
        w = popup.value
        w.wait_for_load_state()
        print("  window:", w.inner_text("#title"), "|", w.inner_text("#site"))
        if btn == "#reg":
            w.screenshot(path="/tmp/cryptnox-pw/confirm.png")
        w.click(choose)
        pg.wait_for_function("document.getElementById('out').textContent !== 'ready' && !document.getElementById('out').dataset.seen", timeout=15000)
        txt = pg.inner_text("#out")
        pg.evaluate("document.getElementById('out').dataset.seen = 1")
        print(txt)
        pg.evaluate("delete document.getElementById('out').dataset.seen; document.getElementById('out').textContent = 'ready'")
        return txt
    r1 = step("#reg", "#use")
    r2 = step("#login", "#use")
    pg.click("#login"); time.sleep(3)
    sw.evaluate("chrome.windows.getAll().then(ws => Promise.all(ws.filter(w => w.type === 'popup').map(w => chrome.windows.remove(w.id))))")
    pg.wait_for_function("document.getElementById('out').textContent !== 'ready'", timeout=10000)
    r3 = pg.inner_text("#out"); print("cancel by closing the window:", r3)
    # A password manager that wraps navigator.credentials after us (?pm=1):
    # the card must still be offered first, and the manager must not see it.
    pg.goto("http://localhost:18770/?pm=1")
    r4 = step("#login", "#use")
    pm_saw = pg.evaluate("window.pmSaw")
    print("with a password manager wrapping after us: pmSaw =", pm_saw)
    # "Use another method" must reach the manager once and not loop back to us.
    pg.click("#reg"); time.sleep(2.5)
    popups = lambda: sw.evaluate("chrome.windows.getAll().then(ws => ws.filter(w => w.type === 'popup').map(w => w.id))")
    for c in ctx.pages:
        if "confirm.html" in c.url:
            c.click("#other")
    if not any("confirm.html" in c.url for c in ctx.pages):
        # headless Playwright doesn't always attach to the popup; close it as "other" from the extension
        sw.evaluate("Promise.all([...waiting.keys()].map(id => { const w = waiting.get(id); waiting.delete(id); "
                    "w.resolve({ fallback: true }); return chrome.windows.remove(w.windowId); }))")
    time.sleep(2.5)
    pm_after_other = pg.evaluate("window.pmSaw")
    print("after 'Use another method': pmSaw =", pm_after_other, "| Cryptnox windows open:", len(popups()))
    # 1Password style, after us (?pm=2) and before us (init script that runs
    # ahead of the extension's content scripts).
    pg.goto("http://localhost:18770/?pm=2")
    r5 = step("#login", "#use")
    print("1Password-style accessors after us: pmSaw =", pg.evaluate("window.pmSaw"))
    pg2 = ctx.new_page()
    pg2.add_init_script("""(() => { const c = navigator.credentials, P = CredentialsContainer.prototype; window.pmSaw = 0;
      for (const r of ['create', 'get']) { const n = async function (o) { window.pmSaw++; return P[r].call(this, o); };
        Object.defineProperty(c, r, { configurable: false, get() { return n; } }); } })()""")
    pg2.goto("http://localhost:18770/")
    print("1Password-style accessors before us: locked =",
          pg2.evaluate("!Object.getOwnPropertyDescriptor(navigator.credentials.__proto__ === CredentialsContainer.prototype ? navigator.credentials : navigator.credentials, 'create')?.configurable"),
          "| ours outermost =", pg2.evaluate("!!navigator.credentials.__cryptnox"))
    pg, pg_main = pg2, pg
    r6 = step("#login", "#use")
    pm_before = pg2.evaluate("window.pmSaw")
    print("1Password-style before us: pmSaw =", pm_before)
    pg = pg_main
    pg.screenshot(path="/tmp/cryptnox-pw/ext-site.png")
    ok = (r1.startswith("REGISTERED") and '"ok": true' in r1 and r2.startswith("SIGNED IN") and "NotAllowedError" in r3
          and r4.startswith("SIGNED IN") and pm_saw == 0 and r5.startswith("SIGNED IN")
          and r6.startswith("SIGNED IN") and pm_before == 0)
    print("RESULT:", "PASS" if ok else "FAIL")
    ctx.close()
