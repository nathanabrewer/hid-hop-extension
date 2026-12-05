// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// RoboForm 10.0 (inject.js): MAIN content script, document_start, all_frames,
// match_about_blank. Shadows Navigator.prototype.credentials with an OWN data
// property on the navigator instance (writable, configurable) holding a plain
// object whose prototype is copied from the old container. Fallback calls the
// old container as a method: b.get(a) / b.create(a).
(() => {
  const NAME = 'roboform', T = (window.__pmTrace ||= []);
  Object.defineProperty(navigator, 'credentials', {
    value: (function (a) {
      const b = a ?? { get: async () => null, create: async () => null };
      const c = { get: d, create: f, preventSilentAccess: b.preventSilentAccess, store: b.store };
      if (a) Object.setPrototypeOf(c, Object.getPrototypeOf(a));
      return c;
      async function d(o) { if (!o.publicKey) return b.get(o); T.push(NAME); if (window.__pmAccept === NAME) return { id: NAME }; return b.get(o); }
      async function f(o) { if (!o.publicKey) return b.create(o); T.push(NAME); if (window.__pmAccept === NAME) return { id: NAME }; return b.create(o); }
    })(navigator.credentials),
    writable: true, configurable: true,
  });
  for (const m of ['isConditionalMediationAvailable', 'isUserVerifyingPlatformAuthenticatorAvailable'])
    Object.defineProperty(PublicKeyCredential, m, { value: () => Promise.resolve(true), writable: true, configurable: true });
})();
