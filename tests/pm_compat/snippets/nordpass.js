// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// NordPass 7.12 (js/passkeys.js): MAIN content script, document_start,
// all_frames. Assigns a Proxy(apply) to the PROTOTYPE methods; fallback is
// e.apply(t, n) with the caller's `this`. Forces isUVPAA to true.
(() => {
  const NAME = 'nordpass', T = (window.__pmTrace ||= []);
  if (!('credentials' in navigator)) return;
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Promise.resolve(true);
  for (const kind of ['create', 'get']) {
    CredentialsContainer.prototype[kind] = new Proxy(CredentialsContainer.prototype[kind], {
      async apply(e, t, n) {
        const [r] = n;
        if (!r?.publicKey || r.mediation === 'conditional') return e.apply(t, n);
        T.push(NAME);
        if (window.__pmAccept === NAME) return { id: NAME };
        return e.apply(t, n);                                       // choice "use_browser_method"
      },
    });
  }
})();
