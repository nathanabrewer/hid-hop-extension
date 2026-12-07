// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// 1Password 8.12 (inline/injected/webauthn-listeners.js): MAIN content script,
// document_start, all_frames. Captures the container's create/get bound to
// whatever navigator.credentials is at load, then installs NON-configurable
// accessors on the container instance (and on PublicKeyCredential statics).
(() => {
  const NAME = '1password', T = (window.__pmTrace ||= []);
  const container = navigator.credentials;
  const kept = { create: container.create.bind(container), get: container.get.bind(container) };
  const handler = kind => async function (options) {
    if (!options?.publicKey) return kept[kind](options);
    T.push(NAME);
    if (window.__pmAccept === NAME) return { id: NAME };
    return kept[kind](options);                                     // declined or failed: back to the browser
  };
  for (const kind of ['create', 'get']) {
    const hook = handler(kind);
    // The extension's getter returns its hook while passkey saving or filling is
    // on; otherwise it returns what the page last assigned, if anything.
    Object.defineProperty(navigator.credentials, kind, {
      configurable: false, enumerable: true,
      get() { return hook; },
      set(v) { console.warn(`${NAME} simulation: navigator.credentials.${kind} stays hooked`); },
    });
  }
  const assigned = {};   // what the page assigns to the statics is kept aside, never returned
  for (const m of ['isConditionalMediationAvailable', 'isUserVerifyingPlatformAuthenticatorAvailable', 'getClientCapabilities']) {
    const browserStatic = PublicKeyCredential[m]?.bind(PublicKeyCredential);
    const hook = m === 'getClientCapabilities'
      ? async () => ({ ...(await browserStatic?.()), conditionalGet: true, userVerifyingPlatformAuthenticator: true })
      : async () => true;
    Object.defineProperty(PublicKeyCredential, m, {
      configurable: false, enumerable: true, get() { return hook; }, set(v) { assigned[m] = v; },
    });
  }
})();
