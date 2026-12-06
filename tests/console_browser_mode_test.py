# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""The signing console's page, in both modes, on protocol v2.

Browser mode ("tap to get a session"): a CDP virtual NFC authenticator plays
the card and the page's own signer holds the session. Helper mode: the
software card behind tests/fake_stack.py plays the card and the helper holds
the session. Every page is guarded (tests/webauthn_guard.py): no request
reaches a real key. Start the stack first (the console's API on 18766, the
helper with a software card on 18767):

    .venv/bin/python tests/fake_stack.py
    /tmp/hidhop-pw/bin/python tests/console_browser_mode_test.py
"""
import json
import sys
import time
import urllib.request

from playwright.sync_api import sync_playwright
from webauthn_guard import guard, self_check   # no test request may reach a real security key

CONSOLE, HELPER = "http://localhost:18766", "http://localhost:18767"
failures = 0


def check(name, ok, detail=""):
    global failures
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"  ({detail})"))
    failures += 0 if ok else 1


def latest(pg):
    return pg.inner_text(".exch b"), pg.inner_text(".exch .pill"), (pg.inner_text(".exch .muted") if pg.query_selector(".exch .muted") else "")


def server_sessions(pg):
    return pg.evaluate("fetch('/api/status').then(r => r.json())")["sessions"]


def run(ctx, mode):
    print(f"== {mode} mode")
    pg = guard(ctx, ctx.new_page(), transport="nfc", hasUserVerification=False, isUserVerified=False)
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto(f"{CONSOLE}/?mode={mode}&helper={HELPER}")
    time.sleep(0.5)
    check(f"{mode}: the page is in {mode} mode", pg.input_value("#mode") == mode)

    def click(sel, wait=0.8):
        pg.click(sel)
        time.sleep(wait)

    click("#bRegister")
    check(f"{mode}: passkey registered", latest(pg)[1] == "OK", latest(pg))
    before = server_sessions(pg)
    click("#bOpen", 1.5)
    title, pill, note = latest(pg)
    check(f"{mode}: sign-in opens a session and the server checks its clock",
          title == "Session opened" and pill == "OK" and "checked its clock" in note, (title, pill, note))
    check(f"{mode}: the server holds one more session", server_sessions(pg) == before + 1)
    for r in ("balance", "transfer", "echo"):
        click(f"[data-req={r}]")
        check(f"{mode}: signed request {r} accepted", latest(pg)[1].startswith("ACCEPTED 200"), latest(pg))
    for a in ("tamper", "tamper2", "replay", "unsigned"):
        click(f"[data-atk={a}]")
        check(f"{mode}: attack {a} rejected", "as it should" in latest(pg)[1], latest(pg))
    click("[data-atk=nonce]")
    check(f"{mode}: the signer refuses a nonce the page picked", latest(pg)[1] == "OK", latest(pg))
    # Quiet for longer than the 5 s the signer keeps issued values: the page
    # asks again (BEGIN) and the request goes through.
    time.sleep(5.5)
    click("[data-req=transfer]")
    check(f"{mode}: after 5 s quiet the next request still goes through",
          latest(pg)[1].startswith("ACCEPTED 200"), latest(pg))
    pg.fill("#benchN", "3")
    click("#bBench", 0.3)
    pg.wait_for_function("document.getElementById('benchState').textContent.startsWith('done')", timeout=60000)
    check(f"{mode}: benchmark all verified", pg.inner_text("#benchState").startswith("done"), pg.inner_text("#benchState"))
    n = server_sessions(pg)
    click("[data-atk=afterclose]")
    title, pill, note = latest(pg)
    check(f"{mode}: after close, the old handle signs nothing", pill == "OK" and ("no session" in note or "ended" in note),
          (title, pill, note))
    check(f"{mode}: the close reached the server", server_sessions(pg) == n - 1)
    click("#bOpen", 1.5)
    click("#bClose")
    title, pill, note = latest(pg)
    check(f"{mode}: Close ends the session on both sides",
          pill == "OK" and "The server forgot the session." in note and server_sessions(pg) == n - 1, (title, pill, note))
    if mode == "helper":
        click("#bOpen", 1.5)
        urllib.request.urlopen(urllib.request.Request(HELPER + "/fake/remove", data=b"{}", method="POST",
                                                      headers={"Origin": CONSOLE}))
        time.sleep(1.5)
        title, pill, note = latest(pg)
        check("helper: lifting the card ends the session in the page", title == "Session ended", (title, pill, note))
        urllib.request.urlopen(urllib.request.Request(HELPER + "/fake/place", data=b"{}", method="POST",
                                                      headers={"Origin": CONSOLE}))
        st = json.loads(urllib.request.urlopen(urllib.request.Request(HELPER + "/status", headers={"Origin": CONSOLE})).read())
        check("helper: /status says only whether a session is open", st.get("session") is False, st)
    pg.screenshot(path=f"/tmp/console-{mode}-mode.png")
    check(f"{mode}: no page errors", not errs, errs)
    return pg


with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1280, "height": 1300})
    self_check(ctx, None, CONSOLE + "/")
    pg = run(ctx, "browser")
    # The shared vectors, computed by the page's own code.
    got = pg.evaluate("""async () => {
        const nonce = Uint8Array.from({length: 16}, (_, i) => i), pub = Uint8Array.from({length: 64}, (_, i) => 0x40 + i);
        const be = new Uint8Array(12); new DataView(be.buffer).setUint32(0, 900); new DataView(be.buffer).setBigUint64(4, 1767225600n);
        return [hex(await sha256(cat(SESSION_TAG, nonce, pub, be))),
                hex(await makeHandle(Uint8Array.from({length: 16}, (_, i) => 0xa0 + i), Uint8Array.from({length: 16}, (_, i) => 0xb0 + i)))];
    }""")
    check("page: computes the shared challenge vector",
          got[0] == "47d5db0c44bf2d0843db295047525ccf2d42c46c262680b60b94fba3c7f1dd81", got[0])
    check("page: computes the shared handle vector", got[1] == "de4b9d57e7d0d006b5b40c5568a95364", got[1])
    run(ctx, "helper")
    b.close()

print(f"failures: {failures}")
sys.exit(1 if failures else 0)
