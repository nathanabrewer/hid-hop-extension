// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// NordPass 7.12 (js/passkeys.js): MAIN content script, document_start,
// all_frames. Assigns a Proxy(apply) to the PROTOTYPE methods; the fallback
// calls the original with the caller's `this`. Forces isUVPAA to true.
(() => {
  const NAME = 'nordpass', T = (window.__pmTrace ||= []);
  if (!('credentials' in navigator)) return;
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Promise.resolve(true);
  for (const kind of ['create', 'get']) {
    CredentialsContainer.prototype[kind] = new Proxy(CredentialsContainer.prototype[kind], {
      async apply(target, thisArg, argumentsList) {
        const [options] = argumentsList;
        if (!options?.publicKey || options.mediation === 'conditional') return target.apply(thisArg, argumentsList);
        T.push(NAME);
        if (window.__pmAccept === NAME) return { id: NAME };
        return target.apply(thisArg, argumentsList);                // the person chose the browser
      },
    });
  }
})();
