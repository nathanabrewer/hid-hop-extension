// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Enpass 6.11 (injected/scripts/webauthnInterceptor.js): MAIN content script,
// document_start, all_frames. Binds the PROTOTYPE methods to whatever
// navigator.credentials is at load, then assigns plain functions to the PROTOTYPE.
(() => {
  const NAME = 'enpass', T = (window.__pmTrace ||= []);
  if (!('credentials' in navigator)) return;
  const fb = {
    create: CredentialsContainer.prototype.create.bind(navigator.credentials),
    get: CredentialsContainer.prototype.get.bind(navigator.credentials),
  };
  for (const kind of ['create', 'get']) {
    CredentialsContainer.prototype[kind] = function (o) {
      return new Promise((res, rej) => {
        if (!o?.publicKey) return void fb[kind](o).then(res, rej);
        T.push(NAME);
        if (window.__pmAccept === NAME) return res({ id: NAME });
        fb[kind](o).then(res, rej);                                 // user picked "use another device"
      });
    };
  }
  const uv = PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable;
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async (...a) => (await enpassPasskeysEnabled()) || uv.apply(PublicKeyCredential, a);
  async function enpassPasskeysEnabled() { return true; }
})();
