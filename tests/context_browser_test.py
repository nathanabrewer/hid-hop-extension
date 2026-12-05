# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Browser test of the path that tells the phone which login field has focus.

Chromium loads the extension. The real native helper (helper/native_host.py)
runs with its serial port pointed at a pseudo-terminal that stands in for the
dongle, so every byte the dongle would relay to the phone is captured here,
reassembled and checked with an independent implementation of the message
format: the key check, the site fingerprints, the flags, the counter.

    python -m venv /tmp/hidhop-pw && /tmp/hidhop-pw/bin/pip install playwright pyserial && /tmp/hidhop-pw/bin/playwright install chromium
    /tmp/hidhop-pw/bin/python tests/context_browser_test.py "$PWD"

Screenshots go to /tmp/hopctx/.
"""
import base64, hashlib, hmac, http.server, json, os, pty, re, shutil, socketserver, struct, sys, tempfile, threading, time, tty
from pathlib import Path
from playwright.sync_api import sync_playwright
from webauthn_guard import guard, new_page, self_check   # no test request may reach a real security key

ROOT = Path(sys.argv[1]); EXT = ROOT / "extension"
OUT = Path("/tmp/hopctx"); OUT.mkdir(exist_ok=True)
PORT = 18791
HOST = "login.example.co.uk"
ext_id = (EXT / "EXTENSION_ID").read_text().strip()

# ---------------------------------------------------------------- the message format, written again here
K = bytes(range(100, 132))
PAIR_TEXT = (K + hashlib.sha256(K).digest()[:4]).hex()


def hkdf(key, info):
    prk = hmac.new(b"\0" * 32, key, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


KS, KF, KM = (hkdf(K, b"hidhop/ctx/v1/" + leaf) for leaf in (b"site", b"fp", b"mac"))


def fingerprint(site, ts, n):
    d = hmac.new(KS, site.encode(), hashlib.sha256).digest()[:16]
    return hmac.new(KF, struct.pack(">II", ts, n) + d, hashlib.sha256).digest()[:8]


def decode(raw):
    if len(raw) < 25 or not hmac.compare_digest(hmac.new(KM, raw[:-8], hashlib.sha256).digest()[:8], raw[-8:]):
        return None
    v, ts, n, kind, flags, state, element, tab, count = struct.unpack(">BIIBBBHHB", raw[:17])
    assert v == 2 and len(raw) == 17 + 8 * count + 8 and count in (0, 4), (v, len(raw), count)
    return {"ts": ts, "n": n, "k": chr(kind), "f": flags, "s": state, "e": element, "tab": tab,
            "fp": [raw[17 + 8 * i:25 + 8 * i] for i in range(count)], "len": len(raw), "at": time.time()}


# ---------------------------------------------------------------- a pseudo-terminal in place of the dongle
master, slave = pty.openpty()
tty.setraw(slave)
RELAY = re.compile(rb'^\{"to":"phone","c":"([A-Za-z0-9_-]{3,41})"\}$')
msgs, bad_lines, parts = [], [], {}


def reader():
    buf = b""
    while True:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            return
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            m = RELAY.match(line)
            if not m or len(line) > 62:
                bad_lines.append(line); continue
            c = m.group(1).decode()
            tag, idx, total = c[0], int(c[1]), int(c[2])
            got = parts.setdefault(tag, {})
            got[idx] = c[3:]
            if len(got) == total:
                del parts[tag]
                text = "".join(got[i] for i in range(total))
                d = decode(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
                (msgs if d else bad_lines).append(d or line)


threading.Thread(target=reader, daemon=True).start()

# ---------------------------------------------------------------- the helper, as Chrome would start it
udd = Path(tempfile.mkdtemp(prefix="hopctx-"))
host_dir = udd / "host"; host_dir.mkdir()
for f in ("native_host.py", "dongle_link.py"):
    shutil.copy(ROOT / "helper" / f, host_dir / f)
wrapper = host_dir / "native_host.sh"
wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{host_dir}/native_host.py" "$@"\n'); wrapper.chmod(0o755)
(udd / "NativeMessagingHosts").mkdir()
(udd / "NativeMessagingHosts/com.hidhop.cryptnox.json").write_text(json.dumps({
    "name": "com.hidhop.cryptnox", "description": "test", "path": str(wrapper), "type": "stdio",
    "allowed_origins": [f"chrome-extension://{ext_id}/"]}))
env = dict(os.environ, HIDHOP_DONGLE_PORT=os.ttyname(slave))

# ---------------------------------------------------------------- pages
PAGE = """<!doctype html><title>Sign in</title><body style="font:15px sans-serif;margin:40px;line-height:3">
<form id="login"><label>Username <input id="user" name="username" autocomplete="username"></label><br>
 <label>Password <input id="pw" type="password" autocomplete="current-password"></label> <button id="go" type="submit" onclick="return false">Sign in</button></form>
<form id="signup"><input id="np1" type="password" placeholder="New password"> <input id="np2" type="password" placeholder="Repeat"></form>
<form id="confirm"><input id="cpw" type="password" autocomplete="current-password" placeholder="Confirm password"> <button type="submit" onclick="return false">Delete my account</button></form>
<form id="hiddenfirst"><input id="hpw" type="password" autocomplete="current-password" placeholder="pw"> <button type="submit" style="display:none">Other</button> <button type="submit" onclick="return false">Sign in</button></form>
<form id="comment"><input id="cu" name="username" autocomplete="username" placeholder="name"> <textarea placeholder="Comment"></textarea> <button type="submit" onclick="return false">Sign in</button></form>
<div><input id="search" type="search" placeholder="Search" style="margin-top:20px"></div>
<div><input id="ghost" type="password" style="opacity:0.01" placeholder="invisible"></div>
<div><input id="fake" type="text" autocomplete="current-password" placeholder="text field calling itself a password"></div>
<div id="blank" style="height:60px"></div>
<iframe id="fr" src="http://frame.other.test:%d/frame" style="width:420px;height:90px;border:1px solid #ccc"></iframe>
</body>""" % PORT
FRAME = """<!doctype html><body style="font:14px sans-serif;margin:8px"><form>
<input id="fu" name="email" type="email" placeholder="Email"> <input id="fp" type="password" placeholder="Password"></form></body>"""


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (FRAME if self.path.startswith("/frame") else PAGE).encode()
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


# Threaded: the browser opens spare connections, and one idle socket must not hold up the rest.
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.daemon_threads = True
srv = socketserver.ThreadingTCPServer(("127.0.0.1", PORT), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()

# ---------------------------------------------------------------- checks
fails = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (f"   [{detail}]" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def wait_for(pred, since, timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        for m in msgs[since:]:
            if pred(m):
                return m
        time.sleep(0.05)
    return None


def wait_text(page, selector, pred, timeout=8.0):
    """Polls an element's text. (Extension pages forbid eval, which rules out wait_for_function.)"""
    end = time.time() + timeout
    while time.time() < end:
        text = page.inner_text(selector)
        if pred(text):
            return text
        page.wait_for_timeout(100)
    return page.inner_text(selector)


def expected(origin_host, scheme="http", port=PORT):
    labels = origin_host.split(".")
    names = [f"{origin_host}:{port}"] + [".".join(labels[-k:]) for k in (4, 3, 2) if k < len(labels) or k == len(labels)]
    return [f"{scheme}://{n}" for n in names[:4]]


def sites_match(m, origin_host):
    want = expected(origin_host)
    return all(m["fp"][i] == fingerprint(s, m["ts"], m["n"]) for i, s in enumerate(want))


with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(str(udd), channel="chromium", headless=True, env=env,
        viewport={"width": 900, "height": 800},
        args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}",
              "--no-proxy-server", "--host-resolver-rules=MAP *.example.co.uk 127.0.0.1, MAP *.other.test 127.0.0.1"])
    sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
    check("extension loaded with its pinned id", sw.url.split("/")[2] == ext_id)

    # ---- not paired: nothing is sent at all
    pg = new_page(ctx); pg.goto(f"http://{HOST}:{PORT}/"); pg.wait_for_timeout(600)
    pg.click("#user"); pg.wait_for_timeout(900)
    check("unpaired browser sends nothing", not msgs and not bad_lines, f"{len(msgs)} {bad_lines[:1]}")
    check("unpaired: the toolbar icon's title says so", "not paired" in sw.evaluate("chrome.action.getTitle({})"))

    # ---- pairing: keys are taken only after Start, by key position, and answered with a hello
    pair = new_page(ctx); pair.goto(f"chrome-extension://{ext_id}/pair.html"); pair.wait_for_timeout(400)
    pair.keyboard.type(PAIR_TEXT)                       # not armed: ignored
    pair.wait_for_timeout(300)
    check("keys typed before Start pairing are ignored", pair.evaluate("chrome.runtime.sendMessage({type:'hopctx-status'}).then(s => s.paired)") is False)
    pair.screenshot(path=str(OUT / "pair-start.png"))
    pair.click("#start")
    pair.keyboard.type(PAIR_TEXT[:40], delay=2); pair.wait_for_timeout(100)
    pair.screenshot(path=str(OUT / "pair-receiving.png"))
    pair.keyboard.type(PAIR_TEXT[40:], delay=2)
    said = wait_text(pair, "#state", lambda t: t.startswith("Key received"))
    check("pairing page reports the key received and waits for the phone", "Waiting for the phone to confirm" in said, said)
    hello = wait_for(lambda m: m["k"] == "h", 0)
    check("browser answers the phone with a hello under the new key", hello is not None and hello["len"] == 25)
    status = lambda: pair.evaluate("chrome.runtime.sendMessage({type:'hopctx-status'})")
    check("until the phone answers, the pairing is shown as not confirmed", status()["paired"] and not status()["confirmedAt"])
    pair.screenshot(path=str(OUT / "pair-waiting.png"))
    # The phone, having verified the hello, types its confirmation through the dongle.
    pair.keyboard.type(hmac.new(KM, b"\x00paired", hashlib.sha256).digest()[:4].hex(), delay=2)
    said = wait_text(pair, "#state", lambda t: t.startswith("Paired."), 5.0)
    pair.wait_for_timeout(400)
    check("the phone's typed confirmation is verified and shown", said.startswith("Paired.") and status()["confirmedAt"] > 0
          and "The phone confirmed it" in pair.inner_text("#status"), said)
    check("the toolbar icon's title says paired and plugged in", "paired, dongle plugged in" in sw.evaluate("chrome.action.getTitle({})"),
          sw.evaluate("chrome.action.getTitle({})"))
    pair.screenshot(path=str(OUT / "pair-done.png"))
    popup = new_page(ctx); popup.set_viewport_size({"width": 300, "height": 520}); popup.goto(f"chrome-extension://{ext_id}/popup.html"); popup.wait_for_timeout(700)
    popup.screenshot(path=str(OUT / "popup.png")); popup.close()
    stored = sw.evaluate("""async () => {
        const all = await chrome.storage.local.get(null);
        const k = await new Promise((res, rej) => { const o = indexedDB.open('hidhop', 1); o.onsuccess = () => {
            const r = o.result.transaction('ctx').objectStore('ctx').get('keys'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }; });
        return { storageKeys: Object.keys(all), extractable: [k.site.extractable, k.fp.extractable, k.mac.extractable], type: k.mac.type };
    }""")
    check("the key is not in extension storage, and cannot be read back out", "ctxKey" not in stored["storageKeys"] and stored["extractable"] == [False, False, False],
          json.dumps(stored))
    pair.close()

    # ---- a login page
    pg.bring_to_front(); pg.goto(f"http://{HOST}:{PORT}/"); pg.wait_for_timeout(700)
    mark = len(msgs)
    pg.click("#user")
    m = wait_for(lambda m: m["k"] == "u", mark)
    check("clicking the username field is reported", m is not None)
    if m:
        check("  site fingerprints are for the page's own host, port and parent names", sites_match(m, HOST))
        check("  the form's shape: username and password fields", m["f"] & 3 == 3 and not m["f"] & (32 | 64 | 128), bin(m["f"]))
        check("  an empty sign-in form is not yet one to press Enter in", m["f"] & 8 == 0, bin(m["f"]))
        check("  marked as put there by the user, and not a password input", m["s"] & 1 == 1 and m["s"] & 2 == 0, bin(m["s"]))
        check("  message is one fixed size", m["len"] == 57)
        check("  timestamp is now", abs(m["ts"] - time.time()) < 3)
    seen_visible = wait_for(lambda x: x["k"] == "u" and x["s"] & 8, mark, 2.0)
    check("  the browser's own visibility check is reported shortly after", seen_visible is not None)
    user_el, tab_token = (m or {}).get("e"), (m or {}).get("tab")

    mark = len(msgs)
    pg.keyboard.press("Tab")
    m = wait_for(lambda m: m["k"] == "p", mark)
    check("Tab to the password field is reported", m is not None)
    if m:
        check("  a different element, same tab", m["e"] != user_el and m["tab"] == tab_token)
        check("  a real password input, reached by the user's Tab", m["s"] & 3 == 3, bin(m["s"]))
    pw_el = (m or {}).get("e")
    pg.screenshot(path=str(OUT / "login-password-focus.png"))

    mark = len(msgs)
    pg.keyboard.type("abcd", delay=10)
    m = wait_for(lambda m: m["k"] == "p" and m["s"] & 4, mark)
    check("typing into the field is reported as content changed, field now filled", m is not None and m["f"] & 128 and m["e"] == pw_el)
    check("  the username is still empty, so Enter would not sign in yet", m is not None and m["f"] & 8 == 0)
    pg.evaluate("document.getElementById('user').value = 'someone'")
    m = wait_for(lambda m: m["k"] == "p" and m["f"] & 8, len(msgs), 2.5)
    check("  with every field filled and a sign-in button in view, Enter would sign in", m is not None)

    mark = len(msgs); t0 = time.time()
    pg.wait_for_timeout(3300)
    beats = [x for x in msgs[mark:] if x["k"] == "p" and x["e"] == pw_el]
    check("the same state is repeated about once a second", 2 <= len(beats) <= 5, f"{len(beats)} in 3.3 s")

    mark = len(msgs)
    pg.click("#blank")
    check("leaving the field is reported", wait_for(lambda m: m["k"] == "x", mark) is not None)
    mark = len(msgs); pg.wait_for_timeout(1500)
    check("and then nothing more is sent", len(msgs) == mark, f"{len(msgs) - mark}")

    # ---- focus the page takes for itself
    mark = len(msgs)
    pg.evaluate("document.getElementById('user').value = ''; document.getElementById('user').focus()")
    m = wait_for(lambda m: m["k"] == "u", mark)
    check("focus set by script is reported without the user-directed mark", m is not None and m["s"] & 1 == 0, bin(m["s"]) if m else "")
    mark = len(msgs)
    pg.evaluate("document.getElementById('pw').dispatchEvent(new FocusEvent('focusin', {bubbles: true}))")
    pg.wait_for_timeout(1300)
    check("a focus event the page made up changes nothing", all(x["k"] == "u" for x in msgs[mark:]) and len(msgs) > mark)

    mark = len(msgs)
    pg.evaluate("document.getElementById('ghost').focus()")
    m = wait_for(lambda m: m["k"] in "pn" and m["f"] & 64, mark)
    check("an invisible password field is reported as hidden", m is not None)
    check("  and never as confirmed in view", m is not None and not any(x["s"] & 8 for x in msgs[mark:]))

    mark = len(msgs)
    pg.click("#fake")
    m = wait_for(lambda m: m["k"] == "p", mark)
    check("a text field that calls itself a password is not marked as a real one", m is not None and m["s"] & 2 == 0, bin(m["s"]) if m else "")

    mark = len(msgs)
    pg.click("#np1")
    m = wait_for(lambda m: m["k"] == "n", mark)
    check("a sign-up form's password field is reported as a new-password field", m is not None)
    check("  a form with no submit button is not marked as submittable", m is not None and m["f"] & 8 == 0)

    # ---- forms where Enter must not be pressed
    for sel, why in (("#cpw", "a form whose button says it deletes something"), ("#hpw", "a form whose first submit button is hidden"),
                     ("#cu", "a form with a comment box in it")):
        mark = len(msgs)
        pg.click(sel); pg.keyboard.type("abc", delay=10); pg.wait_for_timeout(700)
        got = [x for x in msgs[mark:] if x["k"] in "up" and x["f"] & 128]
        check(f"{why} is never marked for Enter", bool(got) and not any(x["f"] & 8 for x in got), str([bin(x["f"]) for x in got][:3]))

    mark = len(msgs)
    pg.click("#search")
    check("a search box is not a login field", wait_for(lambda m: m["k"] == "x", mark) is not None and not any(x["k"] in "upno" for x in msgs[mark:]))

    # ---- a login field in a frame from another origin
    mark = len(msgs)
    pg.frame_locator("#fr").locator("#fp").click()
    m = wait_for(lambda m: m["k"] == "p", mark)
    check("a field in a frame from elsewhere is reported", m is not None)
    if m:
        check("  flagged as framed by another origin", m["f"] & 32 == 32, bin(m["f"]))
        check("  another origin in the same tab has its own tab token", m["tab"] != tab_token and m["tab"] != 0)
        check("  fingerprinted as the frame's own host, not the page's", sites_match(m, "frame.other.test") and not sites_match(m, HOST))
    # Focus is in the frame now: the page above it must not go on claiming its old field.
    mark = len(msgs); pg.wait_for_timeout(1500)
    check("  the page around the frame claims no field while the frame has focus", all(sites_match(x, "frame.other.test") for x in msgs[mark:] if x["k"] != "x"))
    frame_token = (m or {}).get("tab")
    mark = len(msgs)
    pg.click("#user")
    back = wait_for(lambda m: m["k"] == "u", mark)
    check("  coming back to the first origin gives a third token, not the first again",
          back is not None and back["tab"] not in (tab_token, frame_token), f"{tab_token} {frame_token} {back and back['tab']}")

    # ---- a tab the user is not looking at
    pg.click("#blank"); pg.wait_for_timeout(400)
    other = new_page(ctx); other.goto("about:blank"); other.bring_to_front(); other.wait_for_timeout(500)
    mark = len(msgs)
    pg.evaluate("document.getElementById('user').focus()")
    pg.wait_for_timeout(1600)
    check("a background tab focusing a field by script tells the phone nothing", not any(x["k"] in "upno" for x in msgs[mark:]), str([x["k"] for x in msgs[mark:]]))
    other.close(); pg.bring_to_front(); pg.wait_for_timeout(500)

    # ---- a page that moves focus in a loop
    pg.click("#blank"); pg.wait_for_timeout(400)
    mark = len(msgs); t0 = time.time()
    pg.evaluate("""(async () => { for (let i = 0; i < 100; i++) { document.getElementById(i % 2 ? 'user' : 'pw').focus();
        await new Promise(r => setTimeout(r, 10)); } })()""")
    pg.wait_for_timeout(600)
    flood = len(msgs) - mark
    check("100 focus changes in a second become a handful of messages", 1 <= flood <= 8, f"{flood} messages")

    # ---- everything that went to the dongle
    pg.wait_for_timeout(500)
    ns = [m["n"] for m in msgs]
    check("counters only ever go up", all(b > a for a, b in zip(ns, ns[1:])), str(ns[:12]))
    check("every line was a relay line the phone could verify", not bad_lines, str(bad_lines[:2]))
    check("every focus message is the same size", all(m["len"] == 57 for m in msgs if m["k"] in "upno") and all(m["len"] == 25 for m in msgs if m["k"] in "xh"))
    print(f"\n{len(msgs)} messages reached the stand-in dongle")
    ctx.close()

srv.shutdown()
print("failures:", len(fails), fails if fails else "")
sys.exit(1 if fails else 0)
