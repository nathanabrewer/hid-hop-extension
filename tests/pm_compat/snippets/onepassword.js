// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// 1Password 8.12 (inline/injected/webauthn-listeners.js): MAIN content script,
// document_start, all_frames. Captures the container's create/get bound to
// whatever navigator.credentials is at load, then installs NON-configurable
// accessors on the container instance (and on PublicKeyCredential statics).
(() => {
  const NAME = '1password', T = (window.__pmTrace ||= []);
  const c = navigator.credentials;
  const ref = { create: c.create.bind(c), get: c.get.bind(c) };  // browserCreateRef / browserGetRef
  const handler = kind => async function (options) {
    if (!options?.publicKey) return ref[kind](options);
    T.push(NAME);
    if (window.__pmAccept === NAME) return { id: NAME };
    return ref[kind](options);                                     // "fallback-requested" / "internal-error"
  };
  for (const kind of ['create', 'get']) {
    const n = handler(kind);
    // Real getter: shouldProtectHook() ? n : this['_' + kind] ?? n  (protected while passkey save/fill is on)
    Object.defineProperty(navigator.credentials, kind, {
      configurable: false, enumerable: true,
      get() { return n; },
      set(v) { console.warn(`${NAME} simulation: navigator.credentials.${kind} stays hooked`); },
    });
  }
  for (const m of ['isConditionalMediationAvailable', 'isUserVerifyingPlatformAuthenticatorAvailable', 'getClientCapabilities']) {
    const orig = PublicKeyCredential[m]?.bind(PublicKeyCredential);
    const n = m === 'getClientCapabilities'
      ? async () => ({ ...(await orig?.()), conditionalGet: true, userVerifyingPlatformAuthenticator: true })
      : async () => true;
    Object.defineProperty(PublicKeyCredential, m, {
      configurable: false, enumerable: true, get() { return n; }, set(v) { this['_' + m] = v; },
    });
  }
})();
