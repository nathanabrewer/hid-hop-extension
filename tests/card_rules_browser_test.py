# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Browser test of the rules the extension applies before the card is used.

Playwright Chromium loads extension/. A stand-in helper, registered only in
this test's own browser profile as com.hidhop.host, records every message it
gets and says a reader with a card is attached; it touches no reader. Pages are
served on http://*.localhost:18790. Checks:

  1. a request from the page in front opens one window; its address holds only
     the request id; Cancel has the focus and "Use card" starts disabled;
  2. Enter straight after "Use card" gets the focus does not use the card; a
     click after a second does, and so does Enter after a pause;
     the page then gets the browser's generic message, not the helper's text;
  3. a second request while one is open gets the browser's flow, no window;
  4. a request from a tab that is not in front gets the browser's flow;
  5. a request from a cross-origin frame, and from a sandboxed frame, gets the
     browser's flow, and the sandboxed one gets it at once;
  6. a "platform only" request gets the browser's flow; with security keys
     allowed on the site, it gets the window with a note saying so;
  7. a relying party other than the page's host is named in the window;
  8. closing the tab that asked closes its window;
  9. when the card asks for its PIN, the window says how many tries are left,
     and a card whose PIN is blocked gets no PIN field;
 10. a site that asks for the card's attestation is named as asking;
 11. a click that comes with no pointer movement in the window does nothing;
 12. on a hand-back the page learns only that, not the helper's reason;
 13. a request left open ends at its time limit (10 s at least), and the
     toolbar popup says a request is waiting meanwhile;
 14. a helper older than 0.6.0, or one that gives no version, is asked only
     its version: the page gets the browser's flow and the popup says the
     helper needs updating; a development helper is named as one;
 15. once the PIN field is up, a fragment change or history.pushState does
     not end the request; a real navigation ends it, and the window stays
     open with its PIN field emptied and disabled, until the person closes it;
 16. the time limit reached while the PIN field is up ends the request the
     same way: the window stays, the page gets the browser's error;
 17. a card operation started before the time limit finishes, and its
     result reaches the page;
 18. a helper that never answers holds the card path for a minute past the
     time limit at most: the request ends, the window stays, ended.

    python -m venv /tmp/pw && /tmp/pw/bin/pip install playwright && /tmp/pw/bin/playwright install chromium
    /tmp/pw/bin/python tests/card_rules_browser_test.py "$PWD"
"""
import json, os, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import sync_playwright
from webauthn_guard import guard, new_page, self_check   # no test request may reach a real security key

ROOT = Path(sys.argv[1]); EXT = ROOT / "extension"
ext_id = (EXT / "EXTENSION_ID").read_text().split()[0]
PORT = 18790
udd = Path(tempfile.mkdtemp(prefix="hidhop-rules-"))
log = udd / "helper.jsonl"

# ---------------------------------------------------------------- the stand-in helper
stand_in = udd / "stand_in.py"
stand_in.write_text(f'''import json, struct, sys
log = open({str(log)!r}, "a")
log.write(json.dumps({{"argv": sys.argv[1:]}}) + "\\n"); log.flush()
while True:
    head = sys.stdin.buffer.read(4)
    if len(head) < 4: break
    msg = json.loads(sys.stdin.buffer.read(struct.unpack("=I", head)[0]))
    log.write(json.dumps(msg) + "\\n"); log.flush()
    op = msg.get("op")
    rp = ((msg.get("publicKey") or {{}}).get("rp") or {{}}).get("name")
    if op == "version":
        try: v = open({str(udd / "version")!r}).read().strip()
        except OSError: v = "0.6.0"
        reply = {{"version": v}} if v != "none" else {{"error": "unknown op", "name": "NotSupportedError"}}
    elif op == "status": reply = {{"reader": "Test reader", "card": True}}
    elif rp == "pin-2": reply = {{"need": "pin", "wrong": False, "retries": 2}}
    elif rp == "hang":
        import time; time.sleep(600)
        reply = {{"error": "stand-in helper: never", "name": "InvalidStateError"}}
    elif rp == "slow":
        import time; time.sleep(5)
        reply = {{"error": "stand-in helper: slow card", "name": "InvalidStateError"}}
    elif rp == "pin-0": reply = {{"need": "pin", "wrong": False, "retries": 0}}
    elif rp == "nokey": reply = {{"fallback": True, "why": "no credential for this site on the card"}}
    else: reply = {{"error": "stand-in helper: card state text", "name": "NotAllowedError"}}
    body = json.dumps(reply).encode()
    sys.stdout.buffer.write(struct.pack("=I", len(body)) + body); sys.stdout.buffer.flush()
''')
wrapper = udd / "stand_in.sh"
wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{stand_in}" "$@"\n'); wrapper.chmod(0o755)
(udd / "NativeMessagingHosts").mkdir()
(udd / "NativeMessagingHosts/com.hidhop.host.json").write_text(json.dumps({
    "name": "com.hidhop.host", "description": "test", "path": str(wrapper), "type": "stdio",
    "allowed_origins": [f"chrome-extension://{ext_id}/"]}))

def ops():
    if not log.exists(): return []
    return [m.get("op") for m in map(json.loads, log.read_text().splitlines()) if m.get("op")]

def card_ops():
    if not log.exists(): return []
    return [m.get("op") for m in map(json.loads, log.read_text().splitlines()) if m.get("op") in ("create", "get")]

# ---------------------------------------------------------------- pages
PAGE = """<!doctype html><title>rules</title><body><p id="out">ready</p><script>
window.replies = [];
addEventListener('message', e => { if (e.data && e.data.__cryptnox === 'res') replies.push(e.data.result); });
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
window.mk = (o = {}) => navigator.credentials.create({ publicKey: Object.assign({
    rp: Object.assign({ name: o.rpName || 'Test' }, o.rpId ? { id: o.rpId } : {}),
    user: { id: rnd(16), name: 'test-user', displayName: 'Test User' }, challenge: rnd(32),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 2000 }, o.extra || {}) })
  .then(() => 'created', e => 'failed ' + e.name + ': ' + e.message);
window.started = (o) => { window.result = null; mk(o).then(r => { window.result = r; }); return 0; };
</script>FRAMES</body>"""

class Pages(BaseHTTPRequestHandler):
    def do_GET(self):
        frames = ""
        if self.path.startswith("/framed"):
            frames = (f'<iframe id="x" src="http://other.localhost:{PORT}/"></iframe>'
                      f'<iframe id="s" sandbox="allow-scripts" src="http://{self.headers["Host"]}/"></iframe>')
        body = PAGE.replace("FRAMES", frames).encode()
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass

server = ThreadingHTTPServer(("127.0.0.1", PORT), Pages)
threading.Thread(target=server.serve_forever, daemon=True).start()

results = []
def check(name, ok, detail=""):
    results.append(ok); print(("ok  " if ok else "FAIL"), name, detail)

with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(str(udd), channel="chromium", headless=True,
        args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
    sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
    # Playwright's sync API notices new windows only while it is called, so
    # waits go through a page's own timer, never time.sleep.
    idle = guard(ctx, ctx.pages[0])
    self_check(ctx, sw, f"http://app.localhost:{PORT}/")
    pause = lambda seconds: idle.wait_for_timeout(int(seconds * 1000))
    confirm = lambda: [c for c in ctx.pages if "confirm.html" in c.url]
    def wait_confirm(timeout=12.0):
        end = time.time() + timeout
        while time.time() < end:
            if confirm(): return confirm()[0]
            pause(0.1)
        return None
    def settle(pg, timeout=6.0):
        end = time.time() + timeout
        while time.time() < end:
            r = pg.evaluate("window.result")
            if r: return r
            pause(0.1)
        return None

    # 1. One window for the page in front; only the id in its address.
    pg = new_page(ctx); pg.goto(f"http://app.localhost:{PORT}/"); pg.bring_to_front()
    pg.evaluate("started()")
    w = wait_confirm()
    check("1 window opens for the page in front", w is not None)
    if w:
        w.wait_for_load_state()
        q = w.url.split("?", 1)[1] if "?" in w.url else ""
        check("1 the window's address holds only the id", q.startswith("id=") and "&" not in q, q)
        pause(0.2)
        check("1 Cancel has the focus", w.evaluate("document.activeElement.id") == "cancel")
        check("1 'Use card' starts disabled", w.evaluate("document.getElementById('use').disabled"))
        # 2. Tab then Enter at once: nothing reaches the card.
        for _ in range(30):   # extension pages forbid eval, so poll
            if not w.evaluate("document.getElementById('use').disabled"): break
            pause(0.1)
        w.evaluate("document.getElementById('use').focus()"); w.keyboard.press("Enter")
        pause(0.5)
        check("2 a key press straight after focusing does not use the card", card_ops() == [], str(card_ops()))
        # 3. A second request while this one is open.
        pg2 = new_page(ctx); pg2.goto(f"http://second.localhost:{PORT}/"); pg2.bring_to_front()
        pg2.evaluate("started()"); pause(1.5)
        r2 = pg2.evaluate("window.replies")
        check("3 a second request gets the browser's flow, no second window", len(confirm()) == 1 and r2 and r2[0].get("fallback") is True, str(r2))
        pg2.close(); w.bring_to_front()
        w.hover("#cancel"); w.click("#use")   # a person's pointer travels to the button
        w.wait_for_selector("#cancel:has-text('Close')", timeout=5000)
        check("2 a click on 'Use card' reaches the helper", card_ops() == ["create"], str(card_ops()))
        check("2 the window shows what went wrong", "stand-in helper" in w.inner_text("#status"))
        w.click("#cancel")
        r = settle(pg)
        check("2 the page gets the browser's generic message", r and "stand-in" not in r and "NotAllowedError" in r, str(r))

    # 4. A tab that is not in front.
    bg = pg
    sw.evaluate("chrome.tabs.create({ url: 'about:blank', active: true })"); pause(0.5)
    bg.evaluate("window.replies = []; started()"); pause(1.5)
    check("4 a background tab gets the browser's flow, no window", not confirm() and bg.evaluate("window.replies")[:1] == [{"fallback": True}],
          str(bg.evaluate("window.replies")))
    for c in ctx.pages:
        if c.url == "about:blank" and c is not idle: c.close()

    # 5. Frames.
    fr = new_page(ctx); fr.goto(f"http://app.localhost:{PORT}/framed"); fr.bring_to_front(); pause(0.5)
    xf = [f for f in fr.frames if "other.localhost" in f.url][0]
    xf.evaluate("started()"); pause(1.5)
    check("5 a cross-origin frame gets the browser's flow, no window", not confirm() and xf.evaluate("window.replies")[:1] == [{"fallback": True}],
          str(xf.evaluate("window.replies")))
    sf = [f for f in fr.frames if f is not fr.main_frame and f is not xf][0]
    t0 = time.time(); sf.evaluate("started()")
    r = None
    end = time.time() + 6
    while time.time() < end and not r:
        r = sf.evaluate("window.result"); pause(0.05)
    check("5 a sandboxed frame is answered, without a window", r is not None and not confirm(), f"{r} after {time.time() - t0:.1f}s")
    fr.close()

    # 6. "Platform only".
    pp = new_page(ctx); pp.goto(f"http://app.localhost:{PORT}/"); pp.bring_to_front()
    pp.evaluate("window.replies = []; started({ extra: { authenticatorSelection: { authenticatorAttachment: 'platform' } } })"); pause(1.5)
    check("6 a platform-only request gets the browser's flow", not confirm() and pp.evaluate("window.replies")[:1] == [{"fallback": True}],
          str(pp.evaluate("window.replies")))
    settle(pp)
    sw.evaluate("chrome.storage.local.set({ keySites: ['app.localhost'] })")
    pp.evaluate("window.replies = []; started({ extra: { hints: ['client-device'] } })")
    w = wait_confirm()
    check("6 with security keys allowed here, the window opens", w is not None)
    if w:
        w.wait_for_load_state(); pause(0.3)
        check("6 the window says the site asked for a built-in passkey", "built into this device" in w.inner_text("#note"))
        # From the keyboard, "Use card" works once it has held the focus a moment.
        for _ in range(30):
            if not w.evaluate("document.getElementById('use').disabled"): break
            pause(0.1)
        w.evaluate("document.getElementById('use').focus()"); pause(0.9); w.keyboard.press("Enter"); pause(0.8)
        check("6 Enter on 'Use card' after a pause reaches the helper", card_ops() == ["create", "create"], str(card_ops()))
        w.click("#cancel")
    settle(pp)
    sw.evaluate("chrome.storage.local.set({ keySites: [] })")

    # 7. The relying party is named when it differs from the host.
    pp.goto(f"http://a.b.localhost:{PORT}/"); pp.bring_to_front()
    pp.evaluate("started({ rpId: 'b.localhost' })")
    w = wait_confirm()
    if w:
        w.wait_for_load_state(); pause(0.3)
        check("7 the window names the relying party", "b.localhost" in w.inner_text("#rp"), w.inner_text("#rp"))
        # 8. Closing the tab that asked closes the window.
        pp.close(); pause(1.0)
        check("8 closing the tab closes its window", not confirm())
    else:
        check("7 the window opens for a page under its relying party", False)

    # 9. The PIN's tries left.
    def use_after_arming(w):
        w.wait_for_load_state()
        for _ in range(30):
            if not w.evaluate("document.getElementById('use').disabled"): break
            pause(0.1)
        w.hover("#cancel"); w.click("#use"); pause(0.8)
    for name, want_field, want_text in (("pin-2", True, "2 tries left before the card blocks its PIN"),
                                        ("pin-0", False, "blocked its PIN")):
        pq = new_page(ctx); pq.goto(f"http://app.localhost:{PORT}/"); pq.bring_to_front()
        pq.evaluate(f"started({{ rpName: '{name}' }})")
        w = wait_confirm()
        if not w:
            check(f"9 {name}: the window opens", False); pq.close(); continue
        use_after_arming(w)
        text = w.inner_text("#status")
        shown = w.evaluate("!document.getElementById('pinRow').hidden")
        check(f"9 {name}: the window says it", want_text in text, text)
        check(f"9 {name}: PIN field {'shown' if want_field else 'not shown'}", shown == want_field)
        w.click("#cancel"); settle(pq); pq.close()

    # 10. Attestation asked for.
    pa = new_page(ctx); pa.goto(f"http://app.localhost:{PORT}/"); pa.bring_to_front()
    pa.evaluate("started({ extra: { attestation: 'direct' } })")
    w = wait_confirm()
    if w:
        w.wait_for_load_state(); pause(0.3)
        check("10 the window says the site asks which card model", "which model of card" in w.inner_text("#note"), w.inner_text("#note"))
        w.click("#cancel"); settle(pa)
    else:
        check("10 the window opens", False)
    pa.goto(f"http://app.localhost:{PORT}/"); pa.bring_to_front()
    pa.evaluate("started()")
    w = wait_confirm()
    if w:
        w.wait_for_load_state(); pause(0.3)
        check("10 no note when the site does not ask", w.evaluate("document.getElementById('note').hidden"))
        w.click("#cancel"); settle(pa)
    pa.close()

    # 11. A click with no pointer movement.
    pm = new_page(ctx); pm.goto(f"http://app.localhost:{PORT}/"); pm.bring_to_front()
    pm.evaluate("started()")
    w = wait_confirm()
    if w:
        w.wait_for_load_state()
        for _ in range(30):
            if not w.evaluate("document.getElementById('use').disabled"): break
            pause(0.1)
        box = w.locator("#use").bounding_box()
        x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
        before = card_ops()
        cdp = ctx.new_cdp_session(w)
        for kind in ("mousePressed", "mouseReleased"):
            cdp.send("Input.dispatchMouseEvent", {"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1})
        pause(0.5)
        check("11 a click with no pointer movement does nothing", card_ops() == before, str(card_ops()))
        w.mouse.move(x - 20, y); w.mouse.move(x, y); w.mouse.down(); w.mouse.up(); pause(0.8)   # Playwright's mouse starts at (0, 0)
        check("11 after the pointer moves, a click works", len(card_ops()) == len(before) + 1, str(card_ops()))
        w.click("#cancel"); settle(pm)
    else:
        check("11 the window opens", False)
    pm.close()

    # 12. A hand-back tells the page nothing more.
    pn = new_page(ctx); pn.goto(f"http://app.localhost:{PORT}/"); pn.bring_to_front()
    pn.evaluate("window.replies = []; started({ rpName: 'nokey' })")
    w = wait_confirm()
    if w:
        w.wait_for_load_state()
        for _ in range(30):
            if not w.evaluate("document.getElementById('use').disabled"): break
            pause(0.1)
        w.hover("#cancel"); w.click("#use"); pause(1.5)
        r = pn.evaluate("window.replies")
        check("12 the page gets only {fallback: true}", r[:1] == [{"fallback": True}], str(r))
    else:
        check("12 the window opens", False)
    settle(pn); pn.close()

    # 13. Time limit, and the popup meanwhile.
    pt = new_page(ctx); pt.goto(f"http://app.localhost:{PORT}/"); pt.bring_to_front()
    t0 = time.time()
    pt.evaluate("started({ extra: { timeout: 1000 } })")
    w = wait_confirm()
    check("13 the window opens", w is not None)
    popup = new_page(ctx); popup.goto(f"chrome-extension://{ext_id}/popup.html"); pause(1.5)
    state = popup.inner_text("#state")
    check("13 the popup says a request is waiting", "is waiting in its own window" in state and "app.localhost" in state, state)
    popup.close()
    r = settle(pt, timeout=20)
    took = time.time() - t0
    check("13 the request ends at its limit, raised to 10 s", r is not None and "NotAllowedError" in r and 9 <= took <= 16 and not confirm(),
          f"{r} after {took:.1f}s")
    pt.close()

    # 14. Which helper answers.
    for version, shown in (("0.5.0", "is version 0.5.0"), ("none", "is an older version"), ("0.6.0-dev-x", "is version 0.6.0-dev-x")):
        (udd / "version").write_text(version)
        before = len(ops())
        po = new_page(ctx); po.goto(f"http://app.localhost:{PORT}/"); po.bring_to_front()
        po.evaluate("window.replies = []; started()"); pause(1.5)
        r = po.evaluate("window.replies")
        check(f"14 helper '{version}': the page gets the browser's flow, no window", not confirm() and r[:1] == [{"fallback": True}], str(r))
        check(f"14 helper '{version}': it is asked only its version", ops()[before:] == ["version"], str(ops()[before:]))
        po.close()
        popup = new_page(ctx); popup.goto(f"chrome-extension://{ext_id}/popup.html"); pause(1.0)
        state = popup.inner_text("#state")
        check(f"14 helper '{version}': the popup says it needs updating", shown in state and "needs 0.6.0 or later" in state, state)
        popup.close()
    (udd / "version").write_text("0.6.0-dev")
    pd = new_page(ctx); pd.goto(f"http://app.localhost:{PORT}/"); pd.bring_to_front()
    pd.evaluate("started()")
    w = wait_confirm()
    check("14 a development helper gets the window", w is not None)
    if w:
        w.wait_for_load_state(); pause(0.3)
        check("14 the window names a development helper", "development helper (0.6.0-dev)" in w.inner_text("#dev"), w.inner_text("#dev"))
        w.click("#cancel")
    settle(pd); pd.close()
    (udd / "version").write_text("0.7.1")
    pn = new_page(ctx); pn.goto(f"http://app.localhost:{PORT}/"); pn.bring_to_front()
    pn.evaluate("started()")
    w = wait_confirm()
    check("14 a later release gets the window, with no development note", w is not None and not w.is_visible("#dev"))
    if w: w.click("#cancel")
    settle(pn); pn.close()
    (udd / "version").write_text("0.6.0")

    def dead(w):
        return w.evaluate("""(() => { const p = document.getElementById('pin'), u = document.getElementById('use');
            return p.disabled && p.value === '' && u.hidden && /request has ended/.test(document.getElementById('status').textContent); })()""")

    # 15. The page can't end an engaged request without leaving; leaving leaves the window.
    pe = new_page(ctx); pe.goto(f"http://app.localhost:{PORT}/"); pe.bring_to_front()
    pe.evaluate("started({ rpName: 'pin-2', extra: { timeout: 60000 } })")
    w = wait_confirm()
    if w:
        use_after_arming(w)
        check("15 the PIN field is up", w.evaluate("!document.getElementById('pinRow').hidden"))
        w.fill("#pin", "12")
        pe.evaluate("location.hash = 'moved'; history.pushState({}, '', '/elsewhere')"); pause(1.5)
        check("15 a fragment change and pushState leave the window and the request",
              w in ctx.pages and not w.is_closed() and w.evaluate("!document.getElementById('pin').disabled") and pe.evaluate("window.result") is None,
              str(pe.evaluate("window.result")))
        pe.goto(f"http://app.localhost:{PORT}/next"); pause(1.5)
        check("15 a real navigation ends the request, and the window stays open", not w.is_closed())
        check("15 the window's PIN field is emptied and disabled, 'Use card' is gone", not w.is_closed() and dead(w),
              w.inner_text("#status") if not w.is_closed() else "closed")
        if not w.is_closed():
            w.keyboard.type("34"); pause(0.2)
            check("15 keys typed into the ended window go nowhere", w.evaluate("document.getElementById('pin').value") == "")
            w.keyboard.press("Enter"); w.keyboard.press("Escape"); pause(0.5)
            check("15 Enter and Escape don't close the ended window", not w.is_closed())
            w.click("#cancel"); pause(0.5)
            check("15 the person closes it", w.is_closed())
    else:
        check("15 the window opens", False)
    pe.close()

    # 16. The time limit while the PIN field is up.
    pl = new_page(ctx); pl.goto(f"http://app.localhost:{PORT}/"); pl.bring_to_front()
    t0 = time.time()
    pl.evaluate("started({ rpName: 'pin-2', extra: { timeout: 1 } })")
    w = wait_confirm()
    if w:
        use_after_arming(w)
        w.fill("#pin", "12")
        r = settle(pl, timeout=20)
        pause(0.5)
        check("16 the page gets the browser's error at the limit", r is not None and "NotAllowedError" in r and time.time() - t0 < 16, str(r))
        check("16 the window stays open, its PIN field emptied and disabled", not w.is_closed() and dead(w),
              w.inner_text("#status") if not w.is_closed() else "closed")
        if not w.is_closed(): w.click("#cancel")
    else:
        check("16 the window opens", False)
    pl.close()

    # 17. A card operation that runs past the limit still answers the page.
    ps = new_page(ctx); ps.goto(f"http://app.localhost:{PORT}/"); ps.bring_to_front()
    t0 = time.time()
    ps.evaluate("started({ rpName: 'slow', extra: { timeout: 1 } })")
    w = wait_confirm()
    if w:
        w.wait_for_load_state()
        while time.time() - t0 < 7: pause(0.2)
        w.hover("#cancel"); w.click("#use")
        r = settle(ps, timeout=20)
        took = time.time() - t0
        check("17 the card's answer reaches the page after the limit", r is not None and "InvalidStateError" in r and took > 10.5, f"{r} after {took:.1f}s")
        if not w.is_closed(): w.click("#cancel")
    else:
        check("17 the window opens", False)
    ps.close()

    # 18. A helper that never answers.
    ph = new_page(ctx); ph.goto(f"http://app.localhost:{PORT}/"); ph.bring_to_front()
    t0 = time.time()
    ph.evaluate("started({ rpName: 'hang', extra: { timeout: 1 } })")
    w = wait_confirm()
    if w:
        use_after_arming(w)
        r = settle(ph, timeout=90)
        took = time.time() - t0
        pause(0.5)
        check("18 the request ends a minute after the limit", r is not None and "NotAllowedError" in r and 68 <= took <= 80, f"{r} after {took:.1f}s")
        check("18 the window stays open, ended", not w.is_closed() and dead(w), w.inner_text("#status") if not w.is_closed() else "closed")
        if not w.is_closed(): w.click("#cancel")
    else:
        check("18 the window opens", False)
    ph.close()

    ctx.close()
server.shutdown()
print("helper was started as:", json.loads(log.read_text().splitlines()[0]).get("argv") if log.exists() else None)
print("RESULT:", "PASS" if results and all(results) else "FAIL", f"({sum(results)}/{len(results)})")
sys.exit(0 if results and all(results) else 1)
