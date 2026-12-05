# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Desk test of the exercises page (tools/exercises): the page and its server
with the extension, the Python helper in fake-card mode, and no card reader
(the server runs with --no-pcsc under HIDHOP_TEST=1, and the security-key
list comes from a test file). Every page is guarded (tests/webauthn_guard.py).

Checks: the sign-in buttons stay off while a security key is listed and come
on when none is; register and sign in through the extension's window, with
the signature checked in the page; and the server answers only its own page.

    /tmp/hidhop-pw/bin/python tests/exercises_browser_test.py "$PWD"
"""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request, urllib.error
from pathlib import Path
from playwright.sync_api import sync_playwright
from webauthn_guard import guard, new_page, self_check   # no test request may reach a real security key

ROOT = Path(sys.argv[1]); EXT = ROOT / "extension"; PORT = 18789
URL = f"http://localhost:{PORT}/"
ext_id = (EXT / "EXTENSION_ID").read_text().split()[0]
udd = Path(tempfile.mkdtemp(prefix="hidhop-exercises-"))
fails = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (f"   [{detail}]" if detail and not ok else ""))
    if not ok:
        fails.append(name)


# The helper: a private copy registered only in this profile, in fake-card mode.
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

# The server, in desk-test mode.
hid_file = udd / "hid.txt"; hid_file.write_text("HID-HOP Pro (dev)\n")
refused = subprocess.run([sys.executable, str(ROOT / "tools/exercises/server.py"), "--no-pcsc", "--port", str(PORT)],
                         capture_output=True, text=True, env={k: v for k, v in os.environ.items() if k != "HIDHOP_TEST"})
check("the server refuses --no-pcsc outside a desk test", refused.returncode != 0 and "desk tests" in refused.stderr, refused.stderr)
srv = subprocess.Popen([sys.executable, str(ROOT / "tools/exercises/server.py"), "--no-pcsc", "--port", str(PORT),
                        "--extension", str(EXT)], env=dict(os.environ, HIDHOP_TEST="1", HIDHOP_TEST_HID_FILE=str(hid_file)),
                       stdout=subprocess.PIPE, text=True)
srv.stdout.readline()


def wait_js(page, expr, timeout=10):
    """Polls an expression from outside the page. (wait_for_function evaluates
    inside the page, which the page's own Content-Security-Policy forbids.)"""
    end = time.time() + timeout
    while time.time() < end:
        if page.evaluate(expr):
            return True
        time.sleep(0.2)
    raise TimeoutError(expr)


def raw(path, headers=None, method="GET", body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


try:
    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(str(udd), channel="chromium", headless=True, env=env,
            args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
        sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
        for page in ctx.pages: guard(ctx, page)
        self_check(ctx, sw, URL)
        pg = new_page(ctx); pg.goto(URL); pg.bring_to_front()
        token = pg.evaluate("document.querySelector('meta[name=\"exercise-token\"]').content")

        check("the desk-test banner shows", pg.is_visible("#desk"))
        wait_js(pg, "document.getElementById('guardText').textContent.includes('Unplug first')", 10)
        check("a listed security key is named", "HID-HOP Pro (dev)" in pg.inner_text("#guardText"), pg.inner_text("#guardText"))
        check("with a security key listed, Register is off", pg.is_disabled("#reg"))
        shots = os.environ.get("SHOTS_DIR")   # optional: screenshots of the page, for the record
        if shots: pg.screenshot(path=f"{shots}/exercises-key-plugged-in.png", full_page=True)
        hid_file.write_text("")
        wait_js(pg, "!document.getElementById('reg').disabled", 10)
        check("with none listed, Register comes on", pg.is_enabled("#reg"), pg.inner_text("#guardText"))
        check("Sign in stays off until something is registered", pg.is_disabled("#signin"))
        check("the extension is found", pg.inner_text("#ext").startswith("yes"), pg.inner_text("#ext"))
        manifest = json.loads((EXT / "manifest.json").read_text())["version"]
        check("the extension folder's version shows", pg.inner_text("#extVersion") == manifest, pg.inner_text("#extVersion"))
        check("the helper line shows a version or says it isn't installed", pg.inner_text("#helper") != "", pg.inner_text("#helper"))
        check("card reading is off in a desk test", "off in this run" in pg.inner_text("#readers"), pg.inner_text("#readers"))

        def through_window(button, expect):
            with ctx.expect_page(timeout=10000) as popup:
                pg.click(button)
            w = popup.value
            w.wait_for_load_state()
            w.hover("#cancel"); time.sleep(1.2); w.click("#use")   # a person's pointer travels to the button
            wait_js(pg, f"document.getElementById('webauthnOut').textContent.startsWith({json.dumps(expect)})"
                                 " || document.getElementById('webauthnOut').textContent.startsWith('Not')", 20)
            return pg.inner_text("#webauthnOut")

        out = through_window("#reg", "Registered in")
        check("register through the extension's window", out.startswith("Registered in"), out)
        print("     " + out)
        out = through_window("#signin", "Signed in in")
        check("sign in, with the signature checked in the page", "signature verified" in out, out)
        print("     " + out)
        check("both runs are in the table", pg.locator("#runs tr").count() == 2, str(pg.locator("#runs tr").count()))
        if shots: pg.screenshot(path=f"{shots}/exercises-after-sign-in.png", full_page=True)

        hid_file.write_text("Some Security Key\n")
        wait_js(pg, "document.getElementById('reg').disabled", 10)
        check("a key plugged in later turns the buttons off again", pg.is_disabled("#reg") and pg.is_disabled("#signin"))

        good = {"X-Exercise-Token": token, "Host": f"localhost:{PORT}"}
        check("the API answers its own page", raw("/api/state", good)[0] == 200)
        check("no token: refused", raw("/api/state", {"Host": f"localhost:{PORT}"})[0] == 403)
        check("another origin: refused", raw("/api/state", dict(good, Origin="http://evil.example"))[0] == 403)
        check("another host name: refused", raw("/", {"Host": f"evil.example:{PORT}"})[0] == 403)
        check("a cross-site fetch: refused", raw("/api/state", dict(good, **{"Sec-Fetch-Site": "cross-site"}))[0] == 403)
        code, body = raw("/api/probe", dict(good, **{"Content-Type": "application/json"}), "POST", b'{"reader": "x"}')
        check("card calls do nothing with card reading off", code == 200 and "off in this run" in body, body)
        import socket
        with socket.create_connection(("127.0.0.1", PORT), timeout=5) as sock:   # must answer, not wait for more body
            sock.sendall((f"POST /api/probe HTTP/1.1\r\nHost: localhost:{PORT}\r\nX-Exercise-Token: {token}\r\n"
                          "Content-Length: -1\r\n\r\n").encode())
            first = sock.recv(64).decode(errors="replace")
        check("a negative Content-Length is refused at once", first.startswith("HTTP/1.0 400") or first.startswith("HTTP/1.1 400"), first)
        ctx.close()
finally:
    srv.terminate()
print("failures:", len(fails), fails if fails else "")
sys.exit(1 if fails else 0)
