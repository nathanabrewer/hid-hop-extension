#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""A plain WebAuthn site for testing the extension: it knows nothing about
Cryptnox and calls navigator.credentials the standard way. The server
verifies registration and sign-in with python-fido2.

    .venv/bin/python tests/ext_site.py [port]     # default 18770
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fido2.server import Fido2Server
from fido2.webauthn import (AuthenticationResponse, PublicKeyCredentialRpEntity,
                            PublicKeyCredentialUserEntity, RegistrationResponse)

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18770
ORIGIN = f"http://localhost:{PORT}"
rp = Fido2Server(PublicKeyCredentialRpEntity(id="localhost", name="Plain WebAuthn site"),
                 verify_origin=lambda o: o == ORIGIN)
creds, state = [], {}

PAGE = """<!doctype html><meta charset="utf-8"><title>Plain WebAuthn site</title>
<style>body{font:15px system-ui;margin:30px;max-width:720px} button{font:inherit;padding:8px 14px;margin-right:8px}
pre{background:#8881;padding:10px;white-space:pre-wrap;word-break:break-all}</style>
<h1>Plain WebAuthn site</h1>
<p>Uses <code>navigator.credentials</code> like any site. It has no idea a card reader is involved.</p>
<button id="reg">Register a security key</button><button id="login">Sign in</button>
<pre id="out">ready</pre>
<script>
// ?pm=1: act like a password manager that wraps navigator.credentials after
// the Cryptnox extension, saving the previous functions as _create/_get and
// calling back into them when it passes (as 1Password does).
if (new URLSearchParams(location.search).get('pm') === '1') {
  const c = navigator.credentials; window.pmSaw = 0;
  c._create = c.create; c._get = c.get;
  c.create = async function (o) { window.pmSaw++; return this._create(o); };
  c.get = async function (o) { window.pmSaw++; return this._get(o); };
}
// ?pm=2: like 1Password when it loads after us: non-configurable accessors
// for create/get defined on the container itself.
if (new URLSearchParams(location.search).get('pm') === '2') {
  const c = navigator.credentials, P = CredentialsContainer.prototype; window.pmSaw = 0;
  for (const r of ['create', 'get']) {
    const n = async function (o) { window.pmSaw++; return P[r].call(this, o); };
    Object.defineProperty(c, r, { configurable: false, get() { return n; } });
  }
}
const out = document.getElementById('out');
const show = (t, ok) => { out.textContent = t; out.style.color = ok ? 'green' : 'crimson'; };
async function post(path, body) { const r = await fetch(path, {method:'POST', body: JSON.stringify(body || {})}); return r.json(); }
document.getElementById('reg').onclick = async () => {
  try {
    const opts = await post('/register/begin');
    const cred = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(opts.publicKey) });
    const checks = { isPublicKeyCredential: cred instanceof PublicKeyCredential, attachment: cred.authenticatorAttachment,
      transports: cred.response.getTransports(), publicKeyAlgorithm: cred.response.getPublicKeyAlgorithm(),
      publicKeyBytes: cred.response.getPublicKey() && cred.response.getPublicKey().byteLength };
    const r = await post('/register/complete', cred.toJSON());
    show('REGISTERED ' + JSON.stringify({ server: r, page: checks }, null, 1), r.ok);
  } catch (e) { show('register failed: ' + e.name + ': ' + e.message); }
};
document.getElementById('login').onclick = async () => {
  try {
    const opts = await post('/login/begin');
    const a = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(opts.publicKey) });
    const r = await post('/login/complete', a.toJSON());
    show('SIGNED IN ' + JSON.stringify({ server: r, signatureBytes: a.response.signature.byteLength }, null, 1), r.ok);
  } catch (e) { show('sign-in failed: ' + e.name + ': ' + e.message); }
};
</script>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, obj, ctype="application/json"):
        data = obj.encode() if isinstance(obj, str) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.send(200, PAGE, "text/html; charset=utf-8")

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        try:
            if self.path == "/register/begin":
                opts, state["reg"] = rp.register_begin(
                    PublicKeyCredentialUserEntity(id=b"user-1", name="tester", display_name="Tester"), creds,
                    user_verification="discouraged")
                return self.send(200, dict(opts))
            if self.path == "/register/complete":
                auth = rp.register_complete(state.pop("reg"), RegistrationResponse.from_dict(body))
                creds.append(auth.credential_data)
                return self.send(200, {"ok": True, "credentials": len(creds)})
            if self.path == "/login/begin":
                opts, state["login"] = rp.authenticate_begin(creds, user_verification="discouraged")
                return self.send(200, dict(opts))
            if self.path == "/login/complete":
                rp.authenticate_complete(state.pop("login"), creds, AuthenticationResponse.from_dict(body))
                return self.send(200, {"ok": True, "verified": "assertion signature checked by the server"})
        except Exception as e:
            return self.send(400, {"ok": False, "error": f"{type(e).__name__}: {e}"})
        self.send(404, {"error": "not found"})


if __name__ == "__main__":
    print(f"plain WebAuthn site: {ORIGIN}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
