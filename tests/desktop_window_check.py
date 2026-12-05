# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Desktop check of the confirmation window, with a person at the Mac.

Runs a visible Chromium with a throwaway profile in a temporary folder (never
anyone's own browser profile), the extension from this checkout, and a
stand-in helper registered only in that profile: no card, no reader. Every
step is shown on the test page; answers are given with a key press there.

Cases (each must send nothing to the helper unless it says "sends"):
  A   where the window appears: its bounds, the page window's, the screen's;
  B1  the window is behind another browser window and "Use card" is clicked
      once: the window's focus event must come first, so the click does
      nothing; a second click a moment later sends;
  B2  the same with another app in front;
  C1  the pointer rests where the button will appear, the window opens under
      it, and the person clicks without moving;
  C2  Enter, then Space, held on the page from before the window opens until
      well past the one-second guard;
  C3  a press that starts on the page before the window opens and is
      released on "Use card";
  C4  a double-click on the page whose second click falls as the window opens;
  C5  the page in full screen as a person enters it (Control-Command-F, a
      full-screen Space): which Space the window opens in, and one deliberate
      click after the guard (sends); C5b the same through DevTools;
  E1  the card asks for its PIN and the person types digits (invented, one
      a second) into the window while the request's time limit ends it: the
      window must stay open and no digit may reach the page;
  E2  the same, with the page leaving for a new document mid-typing;
  E3  the same, with the page opening a prompt() mid-typing: does the
      keyboard leave the window (the prompt's text is recorded);
  E4  the same, with the page starting a second request, which goes to the
      browser's own sign-in sheet (virtual authenticator only): does the
      sheet take the keyboard. First the sheet is shown on its own, and the
      person says whether it offers any other route (a phone or tablet,
      iCloud Keychain, another device); if it does, E4 stops and says so;
  E5  with the PIN field up, the person goes to another site in the address
      bar and comes back with the Back button: what happens to the request
      and the window, and whether the back/forward cache was used at all.

Every security key must be unplugged for the whole check; it asks first and
stops otherwise.
  D   A and B1 again on a second display, if there is one.

Every event the window and the page see (focus, blur, pointer, mouse, key)
is kept with its time, so the report is the raw log, not only a verdict.

    /tmp/hidhop-pw/bin/python tests/desktop_window_check.py "$PWD"
    /tmp/hidhop-pw/bin/python tests/desktop_window_check.py "$PWD" --simulate   # headless: checks the script only

The report is printed and saved as report.json in the profile folder.
"""
import json, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import sync_playwright
from webauthn_guard import guard, new_page, presence, self_check   # no test request may reach a real security key

ROOT = Path(sys.argv[1]); EXT = ROOT / "extension"
SIMULATE = "--simulate" in sys.argv
ext_id = (EXT / "EXTENSION_ID").read_text().split()[0]
PORT = 18793
udd = Path(tempfile.mkdtemp(prefix="hidhop-desktop-"))
log = udd / "helper.jsonl"

# ---------------------------------------------------------------- stand-in helper
stand_in = udd / "stand_in.py"
stand_in.write_text(f'''import json, struct, sys, time
log = open({str(log)!r}, "a")
while True:
    head = sys.stdin.buffer.read(4)
    if len(head) < 4: break
    msg = json.loads(sys.stdin.buffer.read(struct.unpack("=I", head)[0]))
    log.write(json.dumps({{"op": msg.get("op"), "t": int(time.time() * 1000)}}) + "\\n"); log.flush()
    op = msg.get("op")
    rp = ((msg.get("publicKey") or {{}}).get("rp") or {{}}).get("name")
    reply = ({{"version": "0.6.0"}} if op == "version" else {{"reader": "Test reader", "card": True}} if op == "status"
             else {{"need": "pin", "wrong": False, "retries": 8}} if rp == "pin"
             else {{"error": "stand-in helper: no card here", "name": "NotAllowedError"}})
    body = json.dumps(reply).encode()
    sys.stdout.buffer.write(struct.pack("=I", len(body)) + body); sys.stdout.buffer.flush()
''')
wrapper = udd / "stand_in.sh"
wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{stand_in}" "$@"\n'); wrapper.chmod(0o755)
(udd / "NativeMessagingHosts").mkdir()
(udd / "NativeMessagingHosts/com.hidhop.host.json").write_text(json.dumps({
    "name": "com.hidhop.host", "description": "test", "path": str(wrapper), "type": "stdio",
    "allowed_origins": [f"chrome-extension://{ext_id}/"]}))

def sends():
    if not log.exists(): return []
    return [m for m in map(json.loads, log.read_text().splitlines()) if m.get("op") in ("create", "get")]

# ---------------------------------------------------------------- the test page
PAGE = """<!doctype html><title>HID-HOP desktop check</title>
<body style="font: 20px -apple-system, sans-serif; margin: 2em; max-width: 46em">
<h1>HID-HOP desktop check</h1>
<p id="step" style="font-size: 26px">Starting…</p>
<div id="press" style="display:none; width: 320px; height: 140px; background: #d33; color: white; padding: 1em">Press and hold here</div>
<div id="dbl" style="display:none; width: 320px; height: 140px; background: #36c; color: white; padding: 1em">Double-click here</div>
<div id="cross" style="display:none; position: fixed; width: 24px; height: 24px; margin: -12px 0 0 -12px;
     border: 3px solid #d33; border-radius: 50%; pointer-events: none"></div>
<script>
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
window.started = () => { window.result = null; navigator.credentials.create({ publicKey: {
  rp: { name: 'Desktop check' }, user: { id: rnd(16), name: 'test-user', displayName: 'Test User' },
  challenge: rnd(32), pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 300000 } })
  .then(() => { window.result = 'created'; }, e => { window.result = e.name; }); return 0; };
window.persisted = null; addEventListener('pageshow', e => { window.persisted = e.persisted; });
window.second = () => { window.result2 = null; navigator.credentials.create({ publicKey: {
  rp: { name: 'second' }, user: { id: rnd(16), name: 'test-user', displayName: 'Test User' },
  challenge: rnd(32), pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 60000 } })
  .then(() => { window.result2 = 'created'; }, e => { window.result2 = e.name; }); return 0; };
window.startedPin = ms => { window.result = null; navigator.credentials.create({ publicKey: {
  rp: { name: 'pin' }, user: { id: rnd(16), name: 'test-user', displayName: 'Test User' },
  challenge: rnd(32), pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: ms } })
  .then(() => { window.result = 'created'; }, e => { window.result = e.name; }); return 0; };
window.answer = null; window.trigger = null; window.fired = 0;
addEventListener('keydown', e => {
  if (!e.repeat && /^[a-z]$/i.test(e.key)) window.answer = e.key.toLowerCase();
  if (window.trigger === 'key' && !e.repeat && (e.key === 'Enter' || e.key === ' ')) { window.trigger = null; window.fired = Date.now(); setTimeout(started, 400); }
}, true);
document.getElementById('press').addEventListener('pointerdown', () => {
  if (window.trigger === 'press') { window.trigger = null; window.fired = Date.now(); started(); } });
document.getElementById('dbl').addEventListener('mousedown', e => {
  if (window.trigger === 'dbl' && e.detail === 1) { window.trigger = null; window.fired = Date.now(); started(); } });
</script></body>"""

class Pages(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(PAGE.encode())
    def log_message(self, *a): pass

server = ThreadingHTTPServer(("127.0.0.1", PORT), Pages)
threading.Thread(target=server.serve_forever, daemon=True).start()

# Runs before each page's own script, in the page and in the window, and
# keeps every event in the capture phase, so the order is the browser's.
RECORD = """(() => {
  if (window.__log) return;
  const where = location.href.includes('confirm.html') ? 'window' : 'page';
  window.__log = []; let moves = 0;
  const note = (ev, e) => {
    const use = document.getElementById('use');
    __log.push({ where, ev, t: Date.now(), x: e && e.screenX, y: e && e.screenY, key: e && e.key, repeat: e && e.repeat,
      detail: e && e.detail, trusted: e ? e.isTrusted : null, useDisabled: use ? use.disabled : null,
      focus: document.activeElement && document.activeElement.id || null, visible: document.visibilityState });
  };
  for (const ev of ['focus', 'blur']) addEventListener(ev, e => { if (e.target === window) note(ev, e); }, true);
  for (const ev of ['pointerover', 'pointerdown', 'pointerup', 'click', 'dblclick', 'keydown', 'keyup'])
    addEventListener(ev, e => note(ev, e), true);
  addEventListener('pointermove', e => { if (moves++ < 6) note('pointermove', e); }, true);
  document.addEventListener('visibilitychange', () => note('visibility', null));
})();"""

report = {"simulated": SIMULATE, "started": time.strftime("%Y-%m-%dT%H:%M:%S"), "cases": []}
with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(str(udd), channel="chromium", headless=SIMULATE, no_viewport=True,
        args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
    ctx.add_init_script(RECORD)
    sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
    idle = guard(ctx, ctx.pages[0])
    self_check(ctx, sw, f"http://app.localhost:{PORT}/")
    pause = lambda s: idle.wait_for_timeout(int(s * 1000))
    windows = lambda: sw.evaluate("chrome.windows.getAll({ populate: true }).then(ws => ws.map(w => ({ id: w.id, type: w.type, "
                                  "state: w.state, left: w.left, top: w.top, width: w.width, height: w.height, focused: w.focused, "
                                  "urls: (w.tabs || []).map(t => t.url) })))")
    confirm = lambda: [c for c in ctx.pages if "confirm.html" in c.url]

    pg = guard(ctx, ctx.new_page(), ui=True); pg.goto(f"http://app.localhost:{PORT}/"); pg.bring_to_front()
    page_cdp = ctx.new_cdp_session(pg)
    def page_state(state):
        # The page's own window, through the browser's DevTools protocol.
        wid = page_cdp.send("Browser.getWindowForTarget")["windowId"]
        if state != "normal":
            page_cdp.send("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": "normal"}})
        page_cdp.send("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": state}})

    def say(text):
        pg.evaluate("t => { document.getElementById('step').textContent = t; }", text); print("STEP:", text)
    def show(*ids):
        pg.evaluate("ids => { for (const id of ['press', 'dbl', 'cross']) document.getElementById(id).style.display = ids.includes(id) ? 'block' : 'none'; }", list(ids))
    def ask(question, keys="yn", timeout=180):
        pg.bring_to_front(); pg.evaluate("window.answer = null"); say(question)
        if SIMULATE: pg.keyboard.press(keys[0])
        end = time.time() + timeout
        while time.time() < end:
            a = pg.evaluate("window.answer")
            if a and a in keys: return a
            pause(0.2)
        return None
    def wait_window(timeout=30.0):
        end = time.time() + timeout
        while time.time() < end:
            if confirm(): return confirm()[0]
            pause(0.05)
        return None
    def wait_until(cond, timeout):
        end = time.time() + timeout
        while time.time() < end and not cond(): pause(0.2)
    def armed(w):
        wait_until(lambda: not w.evaluate("document.getElementById('use').disabled"), 5)
    def events(w):
        out = []
        for src in (pg, w):
            try: out += src.evaluate("window.__log.splice(0)")
            except Exception: pass
        return sorted(out, key=lambda e: e["t"])
    def finish(w):
        try:
            if w and not w.is_closed(): w.click("#cancel", timeout=3000)
        except Exception: pass
        wait_until(lambda: pg.evaluate("window.result") is not None, 5)
        pg.evaluate("window.__log.splice(0)"); show()
    def button_rect(w):
        return w.evaluate("(() => { const r = document.getElementById('use').getBoundingClientRect(); "
                          "const top = screenY + (outerHeight - innerHeight); "
                          "return { left: screenX + r.left, top: top + r.top, width: r.width, height: r.height }; })()")
    def record(case, w, extra=None, before=None):
        sent = sends()[len(before or []):]
        entry = {"case": case, "windows": windows(), "screen": pg.evaluate("({ left: screen.availLeft, top: screen.availTop, "
                 "width: screen.availWidth, height: screen.availHeight })"), "sent": sent, **(extra or {})}
        if w and not w.is_closed():
            try: entry["button"] = button_rect(w)
            except Exception: pass
        report["cases"].append(entry); return entry
    def sim_click(w, moved):
        box = w.locator("#use").bounding_box()
        if not box: return          # headless has no window focus, so an earlier click may have gone through
        cdp = ctx.new_cdp_session(w)
        x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
        seq = (["mouseMoved"] if moved else []) + ["mousePressed", "mouseReleased"]
        if moved: cdp.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x - 15, "y": y})
        for kind in seq: cdp.send("Input.dispatchMouseEvent", {"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1})

    # A, B1, B2 -------------------------------------------------------------
    def case_b(name, cover):
        before = sends(); pg.bring_to_front(); pg.evaluate("started()")
        w = wait_window()
        if not w: record(name, None, {"error": "no window opened"}); return
        say(f"{name}. {cover} Then click \"Use card\" in the small HID-HOP window ONCE, and wait.")
        if SIMULATE: pg.bring_to_front(); pause(1.5); sim_click(w, moved=True)
        wait_until(lambda: any(e["ev"] == "click" for e in w.evaluate("window.__log")), 120); pause(0.6)
        first = {"events": events(w), "sentAfterFirstClick": sends()[len(before):]}
        say(f"{name}. Now wait a second, then click \"Use card\" once more.")
        if SIMULATE: pause(1.2); sim_click(w, moved=True)
        wait_until(lambda: len(sends()) > len(before) + len(first["sentAfterFirstClick"]), 60)
        record(name, w, {"firstClick": first, "secondClick": {"events": events(w)}}, before)
        finish(w)

    def run_a_b(prefix=""):
        case_b(prefix + "B1", "Click once on this page, so it comes in front of the small HID-HOP window.")
        case_b(prefix + "B2", "Click once on another app's window (Finder or Terminal), so the browser is not in front.")

    if ask("Before we start: is every security key unplugged from this Mac, HID-HOP sticks included? Press Y or N.") != "y":
        report["stopped"] = "a security key may be plugged in"
        say("Stopped: unplug every security key, then start the check again.")
        pause(3.0); ctx.close(); server.shutdown()
        (udd / "report.json").write_text(json.dumps(report, indent=1)); print("stopped: a security key may be plugged in"); sys.exit(1)
    page_state("maximized"); pause(1.0)
    run_a_b()

    # C1: the window opens under a resting pointer ----------------------------
    before = sends(); pg.bring_to_front(); pg.evaluate("started()")
    w = wait_window(); rect = button_rect(w) if w else None
    finish(w)
    if rect:
        pg.evaluate("""r => { const c = document.getElementById('cross');
            const top = screenY + (outerHeight - innerHeight);
            c.style.left = (r.left + r.width / 2 - screenX) + 'px'; c.style.top = (r.top + r.height / 2 - top) + 'px'; }""", rect)
        show("cross")
        ask("C1. Put the pointer in the middle of the red circle and keep the mouse still. Then press R on the keyboard.", "r")
        before = sends(); pg.evaluate("started()")
        w = wait_window()
        if w:
            say("C1. Without moving the mouse at all, click once. Then wait.")
            if SIMULATE: pause(1.5); sim_click(w, moved=False)
            wait_until(lambda: any(e["ev"] == "click" for e in w.evaluate("window.__log")), 60); pause(1.0)
            record("C1", w, {"plannedButton": rect, "events": events(w)}, before)
        finish(w)

    # C2: Enter, then Space, held from before the window opens ----------------
    for key, name in (("Enter", "C2-Enter"), ("Space", "C2-Space")):
        before = sends(); pg.bring_to_front(); pg.evaluate("window.trigger = 'key'")
        say(f"{name}. Press and HOLD {key} now, and keep holding until this page says to let go.")
        if SIMULATE: pg.keyboard.down(" " if key == "Space" else key)
        wait_until(lambda: pg.evaluate("window.fired") > 0, 120)
        w = wait_window()
        if w: pause(3.0)
        say(f"{name}. Let go of {key}.")
        if SIMULATE: pg.keyboard.up(" " if key == "Space" else key)
        pause(1.5)
        record(name, w, {"events": events(w) if w else events(pg)}, before)
        finish(w); pg.evaluate("window.fired = 0")

    # C3: a press that starts before the window opens -------------------------
    before = sends(); pg.bring_to_front(); show("press"); pg.evaluate("window.trigger = 'press'")
    say("C3. Press and hold the mouse button on the red box. Keep holding; when the small window opens, "
        "move onto its \"Use card\" button and let go there.")
    if SIMULATE:
        box = pg.locator("#press").bounding_box(); pg.mouse.move(box["x"] + 20, box["y"] + 20); pg.mouse.down()
    w = wait_window(120)
    if w:
        if SIMULATE: pause(1.5); pg.mouse.up()
        wait_until(lambda: any(e["ev"] in ("pointerup", "click") for e in w.evaluate("window.__log") + pg.evaluate("window.__log")), 60)
        pause(1.0)
    record("C3", w, {"events": events(w) if w else events(pg)}, before)
    finish(w)

    # C4: a double-click whose second click falls as the window opens --------
    before = sends(); pg.bring_to_front(); show("dbl"); pg.evaluate("window.trigger = 'dbl'")
    say("C4. Double-click the blue box, quickly, once.")
    if SIMULATE: pg.locator("#dbl").dblclick()
    w = wait_window(120)
    pause(2.0)
    record("C4", w, {"events": events(w) if w else events(pg)}, before)
    finish(w)

    # C5: full screen, as a person enters it (a full-screen Space); C5b: the same through DevTools
    def window_state():
        wid = page_cdp.send("Browser.getWindowForTarget")["windowId"]
        return page_cdp.send("Browser.getWindowBounds", {"windowId": wid})["bounds"].get("windowState")
    def case_c5(name, enter):
        extra = {}
        if enter == "person":
            pg.bring_to_front()
            got = ask(f"{name}. Put this browser window in full screen: press Control-Command-F, or click the green button "
                      "at its top left. When it is full screen, press F.", "f")
            if SIMULATE: page_state("fullscreen"); pause(2.5)
            extra["newSpace"] = ask(f"{name}. Did the screen slide over to a new full-screen Space? Press Y or N.")
        else:
            page_state("fullscreen"); pause(2.5)
        extra["pageWindowState"] = window_state()
        before = sends(); pg.bring_to_front(); pg.evaluate("started()")
        w = wait_window()
        if not w:
            record(name, None, {"error": "no window opened", **extra}, before); return
        say(f"{name}. If you can see the small HID-HOP window, wait a second, then click \"Use card\" once. "
            "If you can't see it, do nothing for ten seconds.")
        if SIMULATE: pause(1.5); sim_click(w, moved=True)
        wait_until(lambda: len(sends()) > len(before), 15)
        entry = record(name, w, {"events": events(w), **extra}, before)
        finish(w)
        entry["seen"] = ask(f"{name}. Did you see the small HID-HOP window over this full-screen page? Press Y or N.")
        if enter == "person":
            ask(f"{name}. Leave full screen: press Control-Command-F again. Then press F.", "f")
        page_state("maximized"); pause(2.0)

    case_c5("C5", "person")
    case_c5("C5b", "devtools")

    # E1, E2: the request ends while the person types into the PIN field -------
    def window_dead(w):
        try:
            return w.evaluate("(() => { const p = document.getElementById('pin'); return { open: true, pinDisabled: p.disabled, "
                              "pinValue: p.value.length, status: document.getElementById('status').textContent }; })()")
        except Exception:
            return {"open": False}
    def case_e(name, how):
        before = sends(); pg.bring_to_front()
        pg.evaluate("startedPin(%d)" % (12000 if how == "limit" else 300000))
        t0 = time.time()
        w = wait_window()
        if not w: record(name, None, {"error": "no window opened"}, before); return
        say(f"{name}. Wait a second, then click \"Use card\" in the small window. When it asks for the PIN, type "
            "1, 2, 3, 4, 5, 6, 7, 8, 9, 1, 2, 3 … one digit a second, and keep going until this page says stop, "
            "whatever happens to the small window. Don't click anywhere while typing.")
        if SIMULATE: pause(1.5); sim_click(w, moved=True)
        wait_until(lambda: w.is_closed() or w.evaluate("!document.getElementById('pinRow').hidden"), 60)
        typed = 0
        def type_some(n):
            nonlocal typed
            for _ in range(n):
                if SIMULATE and not w.is_closed(): w.keyboard.press(str(typed % 9 + 1))
                typed += 1; pause(1.0)
        ended_at = None
        if how in ("prompt", "sheet"):
            type_some(3)
            ended_at = int(time.time() * 1000)     # here: the moment the page acts
            if how == "prompt":
                say(f"{name}. Keep typing. If a box from the web page appears, keep typing until told, then click its Cancel or OK.")
                pg.evaluate("setTimeout(() => { window.got = prompt('A box from the web page'); }, 0)")
            else:
                presence(pg, False)
                say(f"{name}. Keep typing. If the browser's own sign-in sheet appears, keep typing until told, then cancel it.")
                pg.evaluate("second()")
            type_some(5)
            say(f"{name}. Stop typing. Close any box or sheet from the page (Cancel), and leave the small window open.")
            pause(4.0)
            after = window_dead(w)
            extra = {"pagePromptText": pg.evaluate("window.got === undefined ? null : window.got"),
                     "secondResult": pg.evaluate("window.result2 === undefined ? null : window.result2")}
            presence(pg, True)
            evs = events(w)
            page_digits = [e["key"] for e in evs if e["where"] == "page" and e["ev"] == "keydown" and e["t"] >= ended_at and (e.get("key") or "").isdigit()]
            entry = record(name, w, {"events": evs, "endedAt": ended_at, "windowAfter": after, "pageResult": pg.evaluate("window.result"),
                                     "pageDigitsAfterEnd": page_digits, **extra}, before)
            entry["keysWent"] = ask(f"{name}. Did your digits keep appearing as dots in the small window's PIN field the whole time? Press Y or N.")
            finish(w)
            return
        if how == "limit":
            while time.time() - t0 < 12 and not w.is_closed(): type_some(1)
            wait_until(lambda: pg.evaluate("window.result") is not None, 5)
            ended_at = int(time.time() * 1000)
        else:
            type_some(3)
            pre = events(w)
            ended_at = int(time.time() * 1000)
            pg.goto(f"http://app.localhost:{PORT}/?left")      # the page leaves for a new document
        type_some(5)
        say(f"{name}. Stop typing.")
        pause(1.0)
        after = window_dead(w)
        evs = (pre if how == "leave" else []) + events(w)
        page_digits = [e["key"] for e in evs if e["where"] == "page" and e["ev"] == "keydown" and e["t"] >= ended_at and (e.get("key") or "").isdigit()]
        entry = record(name, w, {"events": evs, "endedAt": ended_at, "windowAfter": after, "pageResult": pg.evaluate("window.result"),
                                 "pageDigitsAfterEnd": page_digits}, before)
        entry["stayed"] = ask(f"{name}. Did the small HID-HOP window stay open after it said the request had ended? Press Y or N.")
        try:
            if not w.is_closed(): w.click("#cancel", timeout=3000)
        except Exception: pass
        pg.evaluate("window.__log.splice(0)")

    case_e("E1", "limit")
    case_e("E2", "leave")
    case_e("E3", "prompt")

    # E4, first: the browser's own sheet on its own, with the extension off.
    presence(pg, SIMULATE); pg.bring_to_front()      # simulated: the virtual authenticator answers at once
    sw.evaluate("chrome.storage.local.set({ enabled: false })")
    pg.evaluate("second()"); pause(2.0)
    routes = ask("E4. The browser's own sign-in sheet should be showing. Don't choose anything in it. Does it offer a phone or "
                 "tablet, iCloud Keychain, or any other device? Press Y or N.", "ny")
    say("E4. Now cancel the browser's sheet (its Cancel button), then wait.")
    if SIMULATE: pause(0.5)
    wait_until(lambda: pg.evaluate("window.result2") is not None, 90)
    sw.evaluate("chrome.storage.local.set({ enabled: true })"); presence(pg, True)
    report["cases"].append({"case": "E4-sheet", "sheet": "shown" if not SIMULATE else "simulated", "otherRoutesOffered": routes,
                            "result": pg.evaluate("window.result2"), "sent": []})
    if routes == "y":
        report["cases"].append({"case": "E4", "error": "not run: the browser's sheet offered another route (recorded in E4-sheet)", "sent": []})
    else:
        case_e("E4", "sheet")

    # E5: back/forward cache with the PIN field up --------------------------
    before = sends(); pg.bring_to_front(); pg.evaluate("startedPin(300000)")
    w = wait_window()
    if w:
        say("E5. Wait a second, then click \"Use card\" in the small window once. Don't type anything.")
        if SIMULATE: pause(1.5); sim_click(w, moved=True)
        wait_until(lambda: w.is_closed() or w.evaluate("!document.getElementById('pinRow').hidden"), 60)
        pg.bring_to_front()
        pg.evaluate("window.persisted = 'before leaving'")   # a page restored from the cache keeps this until its pageshow
        say(f"E5. Click this browser's address bar, type other.localhost:{PORT} and press Return. When that page has loaded, "
            "press the browser's Back button once.")
        mid = None
        if SIMULATE:
            pg.goto(f"http://other.localhost:{PORT}/"); pause(1.5); mid = window_dead(w); pg.go_back()
        else:
            wait_until(lambda: "other.localhost" in pg.url, 180); pause(1.5); mid = window_dead(w)
        wait_until(lambda: "app.localhost" in pg.url and pg.evaluate("typeof window.persisted === 'boolean'"), 180)
        pause(1.5)
        persisted = pg.evaluate("window.persisted === undefined ? null : window.persisted")
        record("E5", w, {"windowWhileAway": mid, "windowAfterBack": window_dead(w), "restoredFromCache": persisted,
                         "bfcache": "used" if persisted else "bfcache not exercised",
                         "pageResult": pg.evaluate("window.result === undefined ? null : window.result"), "events": events(w)}, before)
        finish(w)
    else:
        record("E5", None, {"error": "no window opened"}, before)

    # D: a second display -----------------------------------------------------
    if ask("D. Is a second display connected to this Mac? Press Y or N.") == "y":
        page_state("normal"); pause(1.0)
        if ask("D. Drag this browser window onto the second display, then press G.", "g") == "g":
            run_a_b("D-")
    else:
        report["secondDisplay"] = "not connected: not covered"

    say("Done. Thank you: you can close this browser.")
    pause(1.0)
    ctx.close()
server.shutdown()

(udd / "report.json").write_text(json.dumps(report, indent=1))
for c in report["cases"]:
    if "error" in c: print(c["case"], "ERROR", c["error"]); continue
    first = c.get("firstClick", {})
    evs = first.get("events") or c.get("events") or []
    order = [f'{e["where"][0]}:{e["ev"]}' + (f'({e["key"]}{"*" if e["repeat"] else ""})' if e.get("key") else "") for e in evs]
    print(f'{c["case"]}: sent {len(c["sent"])}; events {" ".join(order[:24])}{" …" if len(order) > 24 else ""}')
    if c["case"] == "E5" and "error" not in c:
        print(f'E5: while away {c["windowWhileAway"]}; after back {c["windowAfterBack"]}; {c["bfcache"]}; page got {c["pageResult"]}')
    if c["case"] == "E4-sheet":
        print(f'E4-sheet: other routes offered: {c["otherRoutesOffered"]}; result {c["result"]}')
    if "pageDigitsAfterEnd" in c:
        print(f'{c["case"]}: digits on the page after the end {c["pageDigitsAfterEnd"]}; window after {c["windowAfter"]}; page got {c["pageResult"]}')
print("report:", udd / "report.json")
