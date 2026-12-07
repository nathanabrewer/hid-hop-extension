# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""The signing console's page, in both modes.

The console opens only session protocol v3, which needs the stick's binding;
both of the page's signers speak v2 and can't make one. So each mode first
checks that the console refuses the page's sign-in and the signer lets its
session go. For the page's other checks, the page's session start and finish
then go to the test stack's v2 stand-in (POST /fake/v2/start and
/fake/v2/finish, tests/fake_stack.py), never to a v2 route of the console's
own, which has none.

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
import urllib.error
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


def helper_status():
    return json.loads(urllib.request.urlopen(urllib.request.Request(HELPER + "/status", headers={"Origin": CONSOLE})).read())


def signer_gone(pg, mode):
    """The page holds no session, and neither does its signer."""
    gone = pg.evaluate("session === null && (mode === 'browser' ? !browserCard.active : true)")
    return gone and (helper_status().get("session") is False if mode == "helper" else True)


def stand_in(step):
    """A route that answers the page's session start or finish from the test
    stack's v2 stand-in."""
    def handle(route):
        req = urllib.request.Request(f"{CONSOLE}/fake/v2/{step}", data=route.request.post_data_buffer or b"", method="POST")
        try:
            with urllib.request.urlopen(req) as r:
                status, body = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, body = e.code, e.read()
        route.fulfill(status=status, content_type="application/json", body=body)
    return handle


def run(ctx, mode):
    print(f"== {mode} mode")
    pg = guard(ctx, ctx.new_page(), transport="nfc", hasUserVerification=False, isUserVerified=False)
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto(f"{CONSOLE}/?mode={mode}")
    check(f"{mode}: the page calls the helper port the console server set", pg.evaluate("HELPER") == HELPER)
    time.sleep(0.5)
    check(f"{mode}: the page is in {mode} mode", pg.input_value("#mode") == mode)

    def click(sel, wait=0.8):
        pg.click(sel)
        pg.wait_for_timeout(wait * 1000)   # not time.sleep: route handlers run while Playwright waits

    click("#bRegister")
    check(f"{mode}: passkey registered", latest(pg)[1] == "OK", latest(pg))
    before = server_sessions(pg)
    click("#bOpen", 1.5)
    title, pill, note = latest(pg)
    check(f"{mode}: against the v3 console the {mode} signer refuses to activate; no session on either side",
          pill == "FAILED" and "refused to activate: not authorized" in note and "protocol v3" in note
          and server_sessions(pg) == before and signer_gone(pg, mode), (title, pill, note))
    # From here the page's start and finish go to the v2 stand-in.
    pg.route("**/api/session/start", stand_in("start"))
    pg.route("**/api/session/finish", stand_in("finish"))
    click("#bOpen", 1.5)
    title, pill, note = latest(pg)
    check(f"{mode}: with the v2 stand-in, sign-in opens a session and the server checks its clock",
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
    pg.wait_for_timeout(5500)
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
    # A sign-in the server refuses after the signer opened its session: the
    # page lets the session go on the signer too (CLOSE) and overwrites its
    # copy of the handle.
    def refuse(route):
        route.fulfill(status=200, content_type="application/json", body='{"ok": false, "error": "refused for the test"}')
    pg.route("**/api/session/finish", refuse)     # the latest route runs first
    click("#bOpen", 1.5)
    pg.unroute("**/api/session/finish", refuse)
    title, pill, note = latest(pg)
    gone = signer_gone(pg, mode)
    check(f"{mode}: a sign-in the server refuses: the page and the {mode if mode == 'helper' else 'page signer'} let the session go",
          pill == "FAILED" and "refused for the test" in note and gone, (title, pill, note, gone))
    if mode == "helper":
        # Opening a session while one is open: the page sends CLOSE first,
        # rather than leaving the old session to PREPARE.
        click("#bOpen", 1.5)
        click("#bOpen", 1.5)
        st = helper_status()
        ends = [e["msg"] for e in st["events"] if e["msg"].startswith("session ended")]
        check("helper: a new sign-in CLOSEs the open session first", ends and ends[-1] == "session ended: closed by the page"
              and st.get("session") is True, (ends, st.get("session")))
        urllib.request.urlopen(urllib.request.Request(HELPER + "/fake/remove", data=b"{}", method="POST",
                                                      headers={"Origin": CONSOLE}))
        pg.wait_for_timeout(1500)
        title, pill, note = latest(pg)
        check("helper: lifting the card ends the session in the page", title == "Session ended", (title, pill, note))
        urllib.request.urlopen(urllib.request.Request(HELPER + "/fake/place", data=b"{}", method="POST",
                                                      headers={"Origin": CONSOLE}))
        st = helper_status()
        check("helper: /status says only whether a session is open", st.get("session") is False, st)
    pg.screenshot(path=f"/tmp/console-{mode}-mode.png")
    check(f"{mode}: no page errors", not errs, errs)
    return pg


with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1280, "height": 1300})
    self_check(ctx, None, CONSOLE + "/")
    pg = run(ctx, "browser")
    # The v2 vectors (the helper's, in tests/test_flow.py), computed by the
    # page's own signer.
    got = pg.evaluate("""async () => {
        const nonce = Uint8Array.from({length: 16}, (_, i) => i), pub = Uint8Array.from({length: 64}, (_, i) => 0x40 + i);
        const be = new Uint8Array(12); new DataView(be.buffer).setUint32(0, 900); new DataView(be.buffer).setBigUint64(4, 1767225600n);
        return [hex(await sha256(cat(SESSION_TAG, nonce, pub, be))),
                hex(await makeHandle(Uint8Array.from({length: 16}, (_, i) => 0xa0 + i), Uint8Array.from({length: 16}, (_, i) => 0xb0 + i)))];
    }""")
    check("page: computes the v2 challenge vector",
          got[0] == "47d5db0c44bf2d0843db295047525ccf2d42c46c262680b60b94fba3c7f1dd81", got[0])
    check("page: computes the v2 handle vector", got[1] == "de4b9d57e7d0d006b5b40c5568a95364", got[1])

    # The page signer's base rules: the helper's (check_base), case by case.
    cases = pg.evaluate("""() => {
        const O = location.origin, K = '00112233aabbccdd', N = 7, C = 1767225600;
        const inner = '("@method" "@target-uri" "content-digest" "content-type")';
        const issued = `;created=${C};nonce="${N}";keyid="${K}";alg="ecdsa-p256-sha256"`;
        const L = ['"@method": POST', `"@target-uri": ${O}/api/transfer`, '"content-digest": sha-256=:AAAA:', '"content-type": application/json'];
        const base = (params, lines = L) => new TextEncoder().encode([...lines, `"@signature-params": ${params}`].join('\\n'));
        const t = (params, lines) => checkBase(base(params, lines), N, C, K, O);
        const n16 = ['@method', '@target-uri', ...Array.from({length: 14}, (_, k) => `x-h${k}`)];
        const l16 = [L[0], L[1], ...Array.from({length: 14}, (_, k) => `"x-h${k}": ${k}`)];
        const list = names => '(' + names.map(n => `"${n}"`).join(' ') + ')';
        return {
          ordinary: t(inner + issued),
          plainTag: t(inner + issued + ';tag="batch-1"'),
          sigParams: t('("@method" "@target-uri" "@signature-params")' + issued, [L[0], L[1], '"@signature-params": x']),
          cr: t(inner + issued, [L[0], L[1], L[2], L[3] + '\\r']),
          nonAscii: t(inner + issued, [L[0], L[1], L[2], L[3] + '\\u202e']),
          fragment: t(inner + issued, [L[0], L[1] + '#x', L[2], L[3]]),
          queryNoPath: t(inner + issued, [L[0], `"@target-uri": ${O}?x`, L[2], L[3]]),
          sixteen: t(list(n16) + issued, l16),
          seventeen: t(list([...n16, 'x-h99']) + issued, [...l16, '"x-h99": 99']),
          atInName: t('("@method" "@target-uri" "a@b")' + issued, [L[0], L[1], '"a@b": 1']),
          expires: t(inner + issued + `;expires=${C + 60}`),
          tagColon: t(inner + issued + ';tag="a:b"'),
          hiddenParams: t(inner + issued + ';tag="x;created=1999999999;nonce=4000000000"'),
          nonceTwice: t(inner + ';nonce="999"' + issued),
          ownNonce: t(inner + `;created=${C};nonce="${N + 5}";keyid="${K}";alg="ecdsa-p256-sha256"`),
          otherOrigin: t(inner + issued, [L[0], '"@target-uri": https://bank.example/api', L[2], L[3]]),
        };
    }""")
    want = {"ordinary": 0, "plainTag": 0, "sigParams": 1, "cr": 1, "nonAscii": 1, "fragment": 3, "queryNoPath": 3,
            "sixteen": 0, "seventeen": 1, "atInName": 1, "expires": 1, "tagColon": 1, "hiddenParams": 1,
            "nonceTwice": 1, "ownNonce": 5, "otherOrigin": 3}
    check("page signer: refuses and signs exactly what the helper does (16 cases)", cases == want,
          {k: (cases.get(k), v) for k, v in want.items() if cases.get(k) != v})

    # The page signer's clocks: a session ends when performance.now() and
    # Date.now() part by more than 2 s, or at its time limit; ACTIVATE
    # refuses cross-origin client data; every signature is low-S.
    clock = pg.evaluate("""async () => {
        async function open(clientExtra = {}) {
          const s = new BrowserSigner(); let m = 1000, w = 1767225600000;
          s.now = () => m; s.wall = () => w;
          const [, r] = await s.call(0x01);
          const pub = r.slice(8), nonce = crypto.getRandomValues(new Uint8Array(16)), ttl = 60, time = 1767225600n;
          const be = new Uint8Array(12); new DataView(be.buffer).setUint32(0, ttl); new DataView(be.buffer).setBigUint64(4, time);
          const want = await sha256(cat(SESSION_TAG, nonce, pub, be));
          const cdj = new TextEncoder().encode(JSON.stringify({type: 'webauthn.get', challenge: b64u(want), origin: location.origin, ...clientExtra}));
          const secret = crypto.getRandomValues(new Uint8Array(16));
          const body = cat(new Uint8Array([16]), nonce, le(ttl, 4), le(Number(time), 8), secret, cdj);
          const [st, a] = await s.call(0x02, body);
          const handle = st ? null : await makeHandle(secret, a.slice(4, 20));
          return {s, st, handle, move: (dm, dw) => { m += dm; w += dw; }};
        }
        const begin = async o => (await o.s.call(0x03, o.handle))[0];
        const out = {};
        let o = await open(); out.opened = o.st; out.fresh = await begin(o);
        o.move(0, 3600000); out.slept = [await begin(o), o.s.active];
        o = await open(); o.move(0, -10000); out.setBack = await begin(o);
        o = await open(); o.move(1000, 2000); out.slew = await begin(o);
        o = await open(); o.move(61000, 61000); out.expired = [await begin(o), o.s.active, o.s.key === null];
        out.crossOrigin = (await open({crossOrigin: true})).st;
        out.topOrigin = (await open({topOrigin: 'https://other.example'})).st;
        // 24 signatures: every s at most n/2.
        o = await open(); let high = 0;
        for (let k = 0; k < 24; k++) {
          const [, b] = await o.s.call(0x03, o.handle);
          const dv = new DataView(b.buffer, b.byteOffset), nonce = dv.getUint32(0, true), created = Number(dv.getBigUint64(4, true));
          const params = `("@method" "@target-uri");created=${created};nonce="${nonce}";keyid="${hex(o.s.sid)}";alg="ecdsa-p256-sha256"`;
          const base = new TextEncoder().encode(`"@method": GET\\n"@target-uri": ${location.origin}/x\\n"@signature-params": ${params}`);
          const [st, sig] = await o.s.call(0x08, cat(o.handle, base));
          if (st || BigInt('0x' + hex(sig.slice(32, 64))) > P256_N / 2n) high++;
        }
        out.highS = high;
        return out;
    }""")
    check("page signer: opens a session with injected clocks", clock["opened"] == 0 and clock["fresh"] == 0, clock)
    check("page signer: after a sleep (wall clock 1 h ahead) the session ends", clock["slept"] == [2, False], clock)
    check("page signer: the wall clock set 10 s back ends the session", clock["setBack"] == 2, clock)
    check("page signer: a 1 s step within the 2 s allowed keeps it", clock["slew"] == 0, clock)
    check("page signer: past its time limit, 0x02 and the key dropped", clock["expired"] == [2, False, True], clock)
    check("page signer: ACTIVATE refuses crossOrigin client data", clock["crossOrigin"] == 3, clock)
    check("page signer: ACTIVATE refuses client data with topOrigin", clock["topOrigin"] == 3, clock)
    check("page signer: 24 of 24 signatures are low-S", clock["highS"] == 0, clock)

    # A ?helper= address is never taken, not even another localhost port (a
    # local program could listen there and receive the secret and the PIN):
    # the page keeps the console server's helper port and says so.
    for asked in ("https://attacker.example", "http://localhost:1", "http://localhost:8767"):
        pg2 = guard(ctx, ctx.new_page(), transport="nfc", hasUserVerification=False, isUserVerified=False)
        pg2.goto(f"{CONSOLE}/?mode=browser&helper={asked}")
        time.sleep(0.3)
        used = pg2.evaluate("HELPER")
        check(f"page: ?helper={asked} is ignored and the page says so",
              used == HELPER and pg2.inner_text(".exch b") == "Helper address ignored", used)
        pg2.close()
    with urllib.request.urlopen(CONSOLE + "/") as r:
        csp, xfo = r.headers.get("Content-Security-Policy"), r.headers.get("X-Frame-Options")
    check("console: the page is sent with frame-ancestors 'none' and X-Frame-Options DENY",
          csp == "frame-ancestors 'none'" and xfo == "DENY", (csp, xfo))
    run(ctx, "helper")
    b.close()

print(f"failures: {failures}")
sys.exit(1 if failures else 0)
