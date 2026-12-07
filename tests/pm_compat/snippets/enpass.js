// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Enpass 6.11 (injected/scripts/webauthnInterceptor.js): MAIN content script,
// document_start, all_frames. Binds the PROTOTYPE methods to whatever
// navigator.credentials is at load, then assigns plain functions to the PROTOTYPE.
(() => {
  const NAME = 'enpass', T = (window.__pmTrace ||= []);
  if (!('credentials' in navigator)) return;
  const kept = {
    create: CredentialsContainer.prototype.create.bind(navigator.credentials),
    get: CredentialsContainer.prototype.get.bind(navigator.credentials),
  };
  for (const kind of ['create', 'get']) {
    CredentialsContainer.prototype[kind] = function (options) {
      return new Promise((resolve, reject) => {
        if (!options?.publicKey) return void kept[kind](options).then(resolve, reject);
        T.push(NAME);
        if (window.__pmAccept === NAME) return resolve({ id: NAME });
        kept[kind](options).then(resolve, reject);                   // the person chose another device
      });
    };
  }
  // isUVPAA answers true while the simulated extension handles passkeys,
  // otherwise it asks the browser's own.
  const browserUvpaa = PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable;
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable =
    async (...args) => (await handlesPasskeys()) || browserUvpaa.apply(PublicKeyCredential, args);
  async function handlesPasskeys() { return true; }
})();
