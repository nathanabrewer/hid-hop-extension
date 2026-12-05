// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// KeePassXC-Browser 1.10 (content/passkeys.js): an ISOLATED content script at
// document_start awaits two runtime.sendMessage round-trips, then appends a
// <script src=chrome-extension://.../content/passkeys.js>, so it runs late
// (after document_start scripts, usually before/around page scripts). Replaces
// navigator.credentials with an OWN, NON-writable, NON-configurable data
// property holding a plain object (no CredentialsContainer prototype).
(() => {
  const NAME = 'keepassxc', T = (window.__pmTrace ||= []);
  const originalCredentials = navigator.credentials;
  const passkeysCredentials = {
    async create(options) {
      if (!options?.publicKey) return null;
      T.push(NAME);
      if (window.__pmAccept === NAME) return { id: NAME };
      return originalCredentials.create(options);                  // response.fallback
    },
    async get(options) {
      if (!options?.publicKey || options?.mediation === 'silent') return null;
      if (options?.mediation === 'conditional') return originalCredentials.get(options);
      T.push(NAME);
      if (window.__pmAccept === NAME) return { id: NAME };
      return originalCredentials.get(options);
    },
    async store(credential) { return originalCredentials.store(credential); },
  };
  try {
    Object.defineProperty(navigator, 'credentials', { value: passkeysCredentials });
    Object.defineProperty(PublicKeyCredential, 'isConditionalMediationAvailable', { value: async () => false });
    Object.defineProperty(PublicKeyCredential, 'isUserVerifyingPlatformAuthenticatorAvailable', { value: async () => true });
  } catch (err) { console.log(`${NAME} simulation: navigator.credentials not replaced`, err); }
})();
