// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Keeper 18.2 (content_scripts/webauthn/webauthn.js): MAIN content script,
// document_start, all_frames. Binds the PROTOTYPE methods to whatever
// navigator.credentials is at load, then assigns onto the instance.
(() => {
  const NAME = 'keeper', T = (window.__pmTrace ||= []);
  const container = window.navigator.credentials;
  if (!window.isSecureContext || !container || !window.PublicKeyCredential) return;
  const keptCreate = CredentialsContainer.prototype.create.bind(container);
  const keptGet = CredentialsContainer.prototype.get.bind(container);
  const make = fallback => async function (options) {
    if (options == null || !options.publicKey) return fallback(options);
    const signal = options.signal; delete options.signal;          // Keeper mutates the caller's options
    T.push(NAME);
    if (window.__pmAccept === NAME) return { id: NAME };
    options.signal = signal;
    return await fallback(options);
  };
  container.create = make(keptCreate);
  container.get = make(keptGet);
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
})();
