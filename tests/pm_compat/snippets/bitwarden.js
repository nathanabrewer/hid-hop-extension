// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Bitwarden 2026.10 (content/fido2-page-script.js), also Sticky Password
// (spWebAuthnPageScript.js, injected <script>), Zoho Vault (passkey_main.out.js),
// Proton Pass (webauthn.js) and LastPass (web-client-credentials-overrides.js,
// which keeps the bound originals on window.__nativeCredentialsCreate/Get).
// Bound originals from navigator.credentials, then plain assignment onto the
// instance (an own, writable, configurable data property).
(() => {
  const NAME = 'bitwarden', T = (window.__pmTrace ||= []);
  const browserCredentials = {
    create: navigator.credentials.create.bind(navigator.credentials),
    get: navigator.credentials.get.bind(navigator.credentials),
  };
  const wrap = kind => async function (options) {
    if (options == null || !('publicKey' in options)) return browserCredentials[kind](options);
    T.push(NAME);
    if (window.__pmAccept === NAME) return { id: NAME };
    return browserCredentials[kind](options);                      // error.fallbackRequested
  };
  navigator.credentials.create = wrap('create');
  navigator.credentials.get = wrap('get');
})();
