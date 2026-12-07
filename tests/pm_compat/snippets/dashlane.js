// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Dashlane 6.2646 (content/pageScripts/dashlane-webauthn-page-script.js): MAIN
// content script, document_start, all_frames, https only. Wraps the PROTOTYPE
// methods in a Proxy(apply) and re-defines them with defineProperty({value})
// (keeps writable/configurable true). Fallback forwards the caller's `this`.
(() => {
  const NAME = 'dashlane', T = (window.__pmTrace ||= []);
  const proto = Object.getPrototypeOf(window.navigator.credentials) ?? window.navigator.credentials;
  for (const kind of ['get', 'create']) {
    const p = new Proxy(proto[kind], {
      apply: async (target, thisArg, argumentsList) => {
        const [options] = argumentsList;
        if (options?.publicKey) {
          T.push(NAME);
          if (window.__pmAccept === NAME) return { id: NAME };
        }
        return Reflect.apply(target, thisArg, [options]);          // declined: back to the browser
      },
    });
    Object.defineProperty(proto, kind, { value: p });
  }
  // Dashlane also wraps PublicKeyCredential[Symbol.hasInstance] with an async
  // function, so `x instanceof PublicKeyCredential` is always truthy (a Promise).
  Object.defineProperty(PublicKeyCredential, Symbol.hasInstance, {
    value: new Proxy(Function.prototype[Symbol.hasInstance], {
      apply: async (target, thisArg, argumentsList) => Reflect.apply(target, thisArg, argumentsList),
    }),
  });
})();
