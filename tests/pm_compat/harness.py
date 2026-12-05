# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Password-manager compatibility harness: each snippet in snippets/ rebuilds
one extension's WebAuthn hook (see docs/password-manager-compat.md). Runs
them with our inject.js in both load orders in headless Chromium (a CDP
virtual authenticator plays the browser; card_stub.js makes the card say
"use another method") and prints the call chain per scenario. Every page is
guarded (tests/webauthn_guard.py): no request reaches a real key.

    /tmp/hidhop-pw/bin/python tests/pm_compat/harness.py extension/inject.js
"""
import json, sys
from pathlib import Path
from playwright.sync_api import sync_playwright
HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
from webauthn_guard import guard, self_check   # no test request may reach a real security key
INJECT = Path(sys.argv[1]).read_text()
SN = {p.stem: p.read_text() for p in (HERE / 'snippets').glob('*.js')}
CARD = (HERE / 'card_stub.js').read_text()
HTML = "<!doctype html><title>pm</title><body>pm</body>"
FLOW = """async (how) => {
  const T = (window.__pmTrace ||= []); const out = {};
  const u8 = n => crypto.getRandomValues(new Uint8Array(n));
  const call = (kind, o) => how === 'proto' ? CredentialsContainer.prototype[kind].call(navigator.credentials, o) : navigator.credentials[kind](o);
  try {
    T.length = 0;
    const c = await call('create', { publicKey: { rp: { name: 'pm', id: location.hostname }, user: { id: u8(16), name: 'u', displayName: 'u' },
      challenge: u8(32), pubKeyCredParams: [{ type: 'public-key', alg: -7 }], authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' } } });
    out.create = { trace: T.join('>'), result: c && c.id ? (c.authenticatorAttachment || 'none') + (c.rawId instanceof ArrayBuffer ? '' : ':' + c.id) : String(c) };
  } catch (e) { out.create = { trace: T.join('>'), error: e.name + ': ' + e.message }; }
  try {
    T.length = 0;
    const g = await call('get', { publicKey: { challenge: u8(32), rpId: location.hostname, userVerification: 'preferred' } });
    out.get = { trace: T.join('>'), result: g && g.id ? (g.authenticatorAttachment || 'none') + (g.rawId instanceof ArrayBuffer ? '' : ':' + g.id) : String(g) };
  } catch (e) { out.get = { trace: T.join('>'), error: e.name + ': ' + e.message }; }
  try { await navigator.credentials.preventSilentAccess(); out.psa = 'ok'; } catch (e) { out.psa = e.name + ': ' + e.message; }
  out.inst = navigator.credentials instanceof CredentialsContainer;
  return out;
}"""
def run(order, how='method'):
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True)
        ctx = b.new_context()
        ctx.route('https://pm.test/**', lambda r: r.fulfill(status=200, content_type='text/html', body=HTML))
        self_check(ctx, None, 'https://pm.test/')
        pg = guard(ctx, ctx.new_page(), transport='internal')
        pg.add_init_script(CARD)
        for name in order:
            pg.add_init_script(INJECT if name == 'US' else SN[name])
        pg.goto('https://pm.test/')
        r = pg.evaluate(FLOW, how)
        b.close()
        return r
scen = [l.split() for l in sys.argv[2:]] if len(sys.argv) > 2 else None
if not scen:
    scen = [['US']] + [[n, 'US'] for n in sorted(SN)] + [['US', n] for n in sorted(SN)] + [
        ['onepassword', 'US', 'bitwarden'], ['US', 'onepassword', 'bitwarden'], ['dashlane', 'US', 'bitwarden'],
        ['US', 'keeper', 'dashlane'], ['roboform', 'US', 'keepassxc'], ['US', 'enpass', 'nordpass'], ['proto:US'], ['proto:US', 'dashlane']]
for s in scen:
    how = 'method'
    if s[0].startswith('proto:'): how = 'proto'; s = [s[0][6:]] + s[1:]
    r = run(s, how)
    print(('proto-call ' if how == 'proto' else '') + ' -> '.join(s))
    for k in ('create', 'get'): print(f"   {k:6} {json.dumps(r[k])}")
    print(f"   preventSilentAccess={r['psa']}  instanceof={r['inst']}")
