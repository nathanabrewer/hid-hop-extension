# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Browser test of the extension: Playwright Chromium loads extension/, the
Python helper runs in fake-card mode, and a plain WebAuthn site
(tests/ext_site.py on :18770, start it first) registers and signs in.

The helper is a private copy registered only in this test's own browser
profile, under both host names, so no other browser on the machine sees it.
HELPER_PYTHON names the Python the helper runs with (default: the one running
this test). It needs fido2 and cryptography, and must not live in ~/Documents,
~/Desktop or ~/Downloads, which programs a browser starts can't read.

    python -m venv /tmp/pw && /tmp/pw/bin/pip install playwright fido2==2.0.0 cryptography && /tmp/pw/bin/playwright install chromium
    /tmp/pw/bin/python tests/ext_site.py & /tmp/pw/bin/python tests/ext_browser_test.py "$PWD"
"""
import json, os, shutil, sys, tempfile, time
from pathlib import Path
from playwright.sync_api import sync_playwright
from webauthn_guard import guard, new_page, self_check   # no test request may reach a real security key

ROOT = Path(sys.argv[1])
EXT = ROOT / "extension"
ext_id = (EXT / "EXTENSION_ID").read_text().split()[0]
udd = Path(tempfile.mkdtemp(prefix="hidhop-ext-"))
host_dir = udd / "host"; host_dir.mkdir()
for f in ("native_host.py", "cryptnox_helper.py", "dongle_link.py"):
    shutil.copy(ROOT / "helper" / f, host_dir / f)
shutil.copy(ROOT / "tests" / "fake_card.py", host_dir / "fake_card.py")
wrapper = host_dir / "native_host.sh"
wrapper.write_text(f'#!/bin/sh\nexec "{os.environ.get("HELPER_PYTHON", sys.executable)}" -I "{host_dir}/native_host.py" "$@"\n')
wrapper.chmod(0o755)
(udd / "NativeMessagingHosts").mkdir()
for name in ("com.hidhop.host", "com.hidhop.cryptnox"):
    (udd / f"NativeMessagingHosts/{name}.json").write_text(json.dumps({
        "name": name, "description": "test", "path": str(wrapper), "type": "stdio",
        "allowed_origins": [f"chrome-extension://{ext_id}/"]}))
env = dict(os.environ, CRYPTNOX_HOST_FAKE="1", CRYPTNOX_HOST_FAKE_STATE=str(udd / "fake-card.pickle"))

with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(str(udd), channel="chromium", headless=True, env=env,
        args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
    sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
    print("extension id:", sw.url.split("/")[2], "expected", ext_id)
    for page in ctx.pages: guard(ctx, page)
    self_check(ctx, sw, "http://localhost:18770/")
    pg = new_page(ctx)
    pg.goto("http://localhost:18770/")
    pg.bring_to_front()   # the card is offered only to the page in front, as a click implies
    def step(btn, choose):
        with ctx.expect_page(timeout=10000) as popup:
            pg.click(btn)
        w = popup.value
        w.wait_for_load_state()
        print("  window:", w.inner_text("#title"), "|", w.inner_text("#site"))
        if btn == "#reg":
            w.screenshot(path=str(udd / "confirm.png"))
        w.hover("#cancel"); w.click(choose)   # a person's pointer travels to the button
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
    pg2 = new_page(ctx)
    pg2.add_init_script("""(() => { const c = navigator.credentials, P = CredentialsContainer.prototype; window.pmSaw = 0;
      for (const r of ['create', 'get']) { const n = async function (o) { window.pmSaw++; return P[r].call(this, o); };
        Object.defineProperty(c, r, { configurable: false, get() { return n; } }); } })()""")
    pg2.goto("http://localhost:18770/")
    pg2.bring_to_front()
    print("1Password-style accessors before us: locked =",
          pg2.evaluate("!Object.getOwnPropertyDescriptor(navigator.credentials.__proto__ === CredentialsContainer.prototype ? navigator.credentials : navigator.credentials, 'create')?.configurable"),
          "| ours outermost =", pg2.evaluate("!!navigator.credentials.__cryptnox"))
    pg, pg_main = pg2, pg
    r6 = step("#login", "#use")
    pm_before = pg2.evaluate("window.pmSaw")
    print("1Password-style before us: pmSaw =", pm_before)
    pg = pg_main
    pg.screenshot(path=str(udd / "ext-site.png")); print("screenshots in", udd)
    ok = (r1.startswith("REGISTERED") and '"ok": true' in r1 and r2.startswith("SIGNED IN") and "NotAllowedError" in r3
          and r4.startswith("SIGNED IN") and pm_saw == 0 and r5.startswith("SIGNED IN")
          and r6.startswith("SIGNED IN") and pm_before == 0)
    print("RESULT:", "PASS" if ok else "FAIL")
    ctx.close()
