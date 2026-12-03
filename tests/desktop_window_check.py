"""Desktop check of the confirmation window, with a person at the Mac.

Runs a visible Chromium with a throwaway profile in a temporary folder (never
anyone's own browser profile), the extension from this checkout, and a
stand-in helper registered only in that profile: no card, no reader. The
steps appear on the test page itself.

It records what a headless test can't:
  A. where the window appears: its bounds, the page window's, the screen's;
  B. when the window is not in front (another browser window, or another
     app, is) and the person clicks "Use card" in it once, whether the
     window's focus event comes before the click, so the one-second guard
     applies and that first click does nothing;
  C. that a second click, a moment later, does use the card.

    /tmp/hidhop-pw/bin/python tests/desktop_window_check.py "$PWD"
    /tmp/hidhop-pw/bin/python tests/desktop_window_check.py "$PWD" --simulate   # headless, CDP clicks: checks the script only

The report is printed and saved as report.json in the profile folder.
"""
import json, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(sys.argv[1]); EXT = ROOT / "extension"
SIMULATE = "--simulate" in sys.argv
ext_id = (EXT / "EXTENSION_ID").read_text().split()[0]
PORT = 18793
udd = Path(tempfile.mkdtemp(prefix="hidhop-desktop-"))
log = udd / "helper.jsonl"

stand_in = udd / "stand_in.py"
stand_in.write_text(f'''import json, struct, sys
log = open({str(log)!r}, "a")
while True:
    head = sys.stdin.buffer.read(4)
    if len(head) < 4: break
    msg = json.loads(sys.stdin.buffer.read(struct.unpack("=I", head)[0]))
    log.write(json.dumps({{"op": msg.get("op")}}) + "\\n"); log.flush()
    reply = {{"reader": "Test reader", "card": True}} if msg.get("op") == "status" else {{"error": "stand-in helper: no card here", "name": "NotAllowedError"}}
    body = json.dumps(reply).encode()
    sys.stdout.buffer.write(struct.pack("=I", len(body)) + body); sys.stdout.buffer.flush()
''')
wrapper = udd / "stand_in.sh"
wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{stand_in}" "$@"\n'); wrapper.chmod(0o755)
(udd / "NativeMessagingHosts").mkdir()
(udd / "NativeMessagingHosts/com.hidhop.host.json").write_text(json.dumps({
    "name": "com.hidhop.host", "description": "test", "path": str(wrapper), "type": "stdio",
    "allowed_origins": [f"chrome-extension://{ext_id}/"]}))

def card_ops():
    if not log.exists(): return 0
    return sum(1 for line in log.read_text().splitlines() if json.loads(line).get("op") in ("create", "get"))

PAGE = """<!doctype html><title>HID-HOP desktop check</title>
<body style="font: 20px -apple-system, sans-serif; margin: 2em; max-width: 40em">
<h1>HID-HOP desktop check</h1><p id="step">Starting…</p><p id="out" style="color:#666"></p><script>
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
window.started = () => { window.result = null; navigator.credentials.create({ publicKey: {
  rp: { name: 'Desktop check' }, user: { id: rnd(16), name: 'test-user', displayName: 'Test User' },
  challenge: rnd(32), pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 300000 } })
  .then(() => { window.result = 'created'; }, e => { window.result = e.name; }); return 0; };
</script></body>"""

class Pages(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(PAGE.encode())
    def log_message(self, *a): pass

server = ThreadingHTTPServer(("127.0.0.1", PORT), Pages)
threading.Thread(target=server.serve_forever, daemon=True).start()

# Listens in the window, in the capture phase, so the order is the browser's.
INSTRUMENT = """() => {
  if (window.__log) return;
  window.__log = []; const t0 = performance.now(); const use = document.getElementById('use');
  const note = (ev, e) => __log.push({ ev, t: Math.round(performance.now() - t0), useDisabled: use.disabled,
    target: e && e.target && e.target.id || null, trusted: e ? e.isTrusted : null });
  for (const ev of ['focus', 'blur']) window.addEventListener(ev, e => note(ev, e), true);
  for (const ev of ['pointerdown', 'click']) document.addEventListener(ev, e => note(ev, e), true);
}"""

report = {"simulated": SIMULATE, "cases": []}
with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(str(udd), channel="chromium", headless=SIMULATE,
        args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
    sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
    idle = ctx.pages[0]
    pause = lambda s: idle.wait_for_timeout(int(s * 1000))
    windows = lambda: sw.evaluate("chrome.windows.getAll({ populate: true }).then(ws => ws.map(w => ({ id: w.id, type: w.type, "
                                  "left: w.left, top: w.top, width: w.width, height: w.height, focused: w.focused, "
                                  "url: (w.tabs && w.tabs[0] && w.tabs[0].url) || '' })))")
    def wait_confirm(timeout=15.0):
        end = time.time() + timeout
        while time.time() < end:
            found = [c for c in ctx.pages if "confirm.html" in c.url]
            if found: return found[0]
            pause(0.1)
        return None
    def say(pg, text): pg.evaluate("t => { document.getElementById('step').textContent = t; }", text); print("STEP:", text)

    pg = ctx.new_page(); pg.goto(f"http://app.localhost:{PORT}/"); pg.bring_to_front()
    for case, cover in (("B1", "Click once on this page (the window behind the small HID-HOP window), so this page is in front."),
                        ("B2", "Click once on another app's window (Finder or Terminal), so the browser is not in front.")):
        pg.bring_to_front(); pg.evaluate("started()")
        w = wait_confirm()
        if not w:
            report["cases"].append({"case": case, "error": "no window opened"}); continue
        w.wait_for_load_state(); w.evaluate(INSTRUMENT)
        screen = w.evaluate("({ left: screen.availLeft, top: screen.availTop, width: screen.availWidth, height: screen.availHeight })")
        placed = windows()
        ops_before = card_ops()
        say(pg, f"{case}. {cover} Then click \"Use card\" in the small HID-HOP window ONCE, and wait.")
        if SIMULATE:
            pg.bring_to_front(); pause(1.5)
            box = w.locator("#use").bounding_box(); cdp = ctx.new_cdp_session(w)
            for kind in ("mouseMoved", "mousePressed", "mouseReleased"):
                cdp.send("Input.dispatchMouseEvent", {"type": kind, "x": box["x"] + 5, "y": box["y"] + 5, "button": "left", "clickCount": 1})
        end = time.time() + 120
        while time.time() < end and not any(e["ev"] == "click" for e in w.evaluate("window.__log")):
            pause(0.2)
        pause(0.5)
        first = {"events": w.evaluate("window.__log"), "cardUsed": card_ops() > ops_before}
        say(pg, f"{case}. Now wait a second, then click \"Use card\" once more.")
        if SIMULATE:
            pause(1.2); w.mouse.move(box["x"] + 20, box["y"] + 8); w.mouse.down(); w.mouse.up()
        end = time.time() + 60
        while time.time() < end and card_ops() == ops_before:
            pause(0.2)
        second = {"cardUsed": card_ops() > ops_before}
        report["cases"].append({"case": case, "screen": screen, "windows": placed, "firstClick": first, "secondClick": second})
        try:
            if not w.is_closed(): w.click("#cancel", timeout=3000)
        except Exception:
            pass
        pause(1.0)
    say(pg, "Done. Thank you: you can close this browser.")
    pause(1.0)
    ctx.close()
server.shutdown()

(udd / "report.json").write_text(json.dumps(report, indent=1))
print(json.dumps(report, indent=1))
for c in report["cases"]:
    if "error" in c: print(c["case"], "ERROR", c["error"]); continue
    ev = c["firstClick"]["events"]
    order = [e["ev"] for e in ev]
    focus_first = "focus" in order and "click" in order and order.index("focus") < order.index("click")
    print(f'{c["case"]}: events {order}; focus before click: {focus_first}; first click used the card: {c["firstClick"]["cardUsed"]}; '
          f'second click used it: {c["secondClick"]["cardUsed"]}')
print("report:", udd / "report.json")
