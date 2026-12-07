// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// RoboForm 10.0 (inject.js): MAIN content script, document_start, all_frames,
// match_about_blank. Shadows Navigator.prototype.credentials with an OWN data
// property on the navigator instance (writable, configurable) holding a plain
// object whose prototype is copied from the old container. The fallback calls
// the old container's get or create as a method of that container.
(() => {
  const NAME = 'roboform', T = (window.__pmTrace ||= []);
  Object.defineProperty(navigator, 'credentials', {
    value: (function (old) {
      const kept = old ?? { get: async () => null, create: async () => null };
      const replacement = { get, create, preventSilentAccess: kept.preventSilentAccess, store: kept.store };
      if (old) Object.setPrototypeOf(replacement, Object.getPrototypeOf(old));
      return replacement;
      async function get(options) { if (!options.publicKey) return kept.get(options); T.push(NAME); if (window.__pmAccept === NAME) return { id: NAME }; return kept.get(options); }
      async function create(options) { if (!options.publicKey) return kept.create(options); T.push(NAME); if (window.__pmAccept === NAME) return { id: NAME }; return kept.create(options); }
    })(navigator.credentials),
    writable: true, configurable: true,
  });
  for (const m of ['isConditionalMediationAvailable', 'isUserVerifyingPlatformAuthenticatorAvailable'])
    Object.defineProperty(PublicKeyCredential, m, { value: () => Promise.resolve(true), writable: true, configurable: true });
})();
