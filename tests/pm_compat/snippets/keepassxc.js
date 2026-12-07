// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// KeePassXC-Browser 1.10 (content/passkeys.js): an ISOLATED content script at
// document_start waits for two round trips to the extension, then adds its page
// script to the page as a script element, so it runs late (after
// document_start scripts, usually before or around page scripts). Replaces
// navigator.credentials with an OWN, NON-writable, NON-configurable data
// property holding a plain object (no CredentialsContainer prototype).
(() => {
  const NAME = 'keepassxc', T = (window.__pmTrace ||= []);
  const oldContainer = navigator.credentials;
  const replacement = {
    async create(options) {
      if (!options?.publicKey) return null;
      T.push(NAME);
      if (window.__pmAccept === NAME) return { id: NAME };
      return oldContainer.create(options);                          // declined: back to the browser
    },
    async get(options) {
      if (!options?.publicKey || options?.mediation === 'silent') return null;
      if (options?.mediation === 'conditional') return oldContainer.get(options);
      T.push(NAME);
      if (window.__pmAccept === NAME) return { id: NAME };
      return oldContainer.get(options);
    },
    async store(credential) { return oldContainer.store(credential); },
  };
  try {
    Object.defineProperty(navigator, 'credentials', { value: replacement });
    Object.defineProperty(PublicKeyCredential, 'isConditionalMediationAvailable', { value: async () => false });
    Object.defineProperty(PublicKeyCredential, 'isUserVerifyingPlatformAuthenticatorAvailable', { value: async () => true });
  } catch (err) { console.log(`${NAME} simulation: navigator.credentials not replaced`, err); }
})();
