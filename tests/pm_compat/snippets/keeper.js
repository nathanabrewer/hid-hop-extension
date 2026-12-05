// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Keeper 18.2 (content_scripts/webauthn/webauthn.js): MAIN content script,
// document_start, all_frames. Binds the PROTOTYPE methods to whatever
// navigator.credentials is at load, then assigns onto the instance.
(() => {
  const NAME = 'keeper', T = (window.__pmTrace ||= []);
  const t = window.navigator.credentials;
  if (!window.isSecureContext || !t || !window.PublicKeyCredential) return;
  const g = CredentialsContainer.prototype.create.bind(t), A = CredentialsContainer.prototype.get.bind(t);
  const make = fb => async function (e) {
    if (e == null || !e.publicKey) return fb(e);
    const s = e.signal; delete e.signal;                            // Keeper mutates the caller's options
    T.push(NAME);
    if (window.__pmAccept === NAME) return { id: NAME };
    e.signal = s;
    return await fb(e);
  };
  t.create = make(g);
  t.get = make(A);
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
})();
