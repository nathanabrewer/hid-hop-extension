// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Runs in the page's own JS world (MAIN). Routes navigator.credentials
// create/get for public-key credentials to the card on the reader when the user
// chooses it, and falls back to the browser's own WebAuthn otherwise.
//
// This script only translates. It never decides the origin: bridge.js passes
// the request to the extension, which uses Chrome's sender.origin.
(() => {
  // The platform container, read through the browser's own getter so an own
  // `navigator.credentials` installed by another extension cannot hide it.
  const navDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'credentials');
  const real = navDesc && navDesc.get ? navDesc.get.call(navigator) : navigator.credentials;
  // What the page would see without us: the platform container, or an
  // object another extension already put on the navigator instance.
  const under = navigator.credentials;
  if (!real || !under || !window.PublicKeyCredential || under.__cryptnox) return;
  const proto = CredentialsContainer.prototype;
  const native = { create: proto.create, get: proto.get };
  // The browser's own container methods; on a look-alike object they must
  // still run against the real container.
  const platformFns = new Set(['create', 'get', 'store', 'preventSilentAccess'].map(m => proto[m]).filter(Boolean));
  const u8 = x => x instanceof ArrayBuffer ? new Uint8Array(x) : new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
  const b64u = x => { let s = ''; for (const c of u8(x)) s += String.fromCharCode(c); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
  const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(-s.length & 3)), c => c.charCodeAt(0)).buffer;
  const descriptors = list => (list || []).map(d => ({ type: d.type, id: b64u(d.id), ...(d.transports ? { transports: d.transports } : {}) }));
  // Only extensions that are plain JSON pass through; the rest are dropped.
  const jsonExtensions = ext => { try { return ext ? JSON.parse(JSON.stringify(ext)) : undefined; } catch { return undefined; } };

  function creationJSON(pk) {
    return {
      rp: pk.rp, user: { ...pk.user, id: b64u(pk.user.id) }, challenge: b64u(pk.challenge),
      pubKeyCredParams: pk.pubKeyCredParams, timeout: pk.timeout, excludeCredentials: descriptors(pk.excludeCredentials),
      authenticatorSelection: pk.authenticatorSelection, attestation: pk.attestation, extensions: jsonExtensions(pk.extensions),
      hints: pk.hints,
    };
  }
  function requestJSON(pk) {
    return {
      challenge: b64u(pk.challenge), timeout: pk.timeout, rpId: pk.rpId || location.hostname,
      allowCredentials: descriptors(pk.allowCredentials), userVerification: pk.userVerification,
      extensions: jsonExtensions(pk.extensions), hints: pk.hints,
    };
  }

  // A PublicKeyCredential the site's code can use like a native one: same
  // prototype, ArrayBuffer fields, getters, toJSON().
  function credential(kind, j) {
    const r = j.response, x = j.extra || {};
    let response;
    if (kind === 'create') {
      response = {
        clientDataJSON: unb64u(r.clientDataJSON), attestationObject: unb64u(r.attestationObject),
        getTransports: () => ['nfc'], getAuthenticatorData: () => unb64u(x.authenticatorData),
        getPublicKey: () => (x.publicKey ? unb64u(x.publicKey) : null), getPublicKeyAlgorithm: () => x.publicKeyAlgorithm,
      };
      Object.setPrototypeOf(response, AuthenticatorAttestationResponse.prototype);
    } else {
      response = {
        clientDataJSON: unb64u(r.clientDataJSON), authenticatorData: unb64u(r.authenticatorData),
        signature: unb64u(r.signature), userHandle: r.userHandle ? unb64u(r.userHandle) : null,
      };
      Object.setPrototypeOf(response, AuthenticatorAssertionResponse.prototype);
    }
    const json = {
      id: j.id, rawId: j.rawId, type: 'public-key', authenticatorAttachment: 'cross-platform',
      clientExtensionResults: j.clientExtensionResults || {},
      response: kind === 'create'
        ? { ...r, transports: ['nfc'], publicKey: x.publicKey, publicKeyAlgorithm: x.publicKeyAlgorithm, authenticatorData: x.authenticatorData }
        : r,
    };
    const cred = {
      id: j.id, rawId: unb64u(j.rawId), type: 'public-key', authenticatorAttachment: 'cross-platform', response,
      getClientExtensionResults: () => json.clientExtensionResults, toJSON: () => json,
    };
    return Object.setPrototypeOf(cred, PublicKeyCredential.prototype);
  }


  // The site may limit which authenticators the browser offers: "platform"
  // (built into this device) or the "client-device" hint hide USB and NFC
  // security keys, and stored credentials can be limited to transport
  // "internal". On sites where the user turned on "allow security keys", the
  // extension says so (allowKeys) and only those limits are lifted; the
  // challenge, user, algorithms and verification requirement are passed on
  // unchanged. Copies are made, so the page's own options object is untouched.
  function relax(kind, options) {
    const pk = { ...options.publicKey };
    const lifted = [];
    if (Array.isArray(pk.hints) && pk.hints.includes('client-device')) {
      pk.hints = pk.hints.filter(h => h !== 'client-device'); lifted.push('hint client-device');
    }
    if (kind === 'create' && pk.authenticatorSelection && pk.authenticatorSelection.authenticatorAttachment === 'platform') {
      pk.authenticatorSelection = { ...pk.authenticatorSelection };
      delete pk.authenticatorSelection.authenticatorAttachment; lifted.push('authenticatorAttachment platform');
    }
    if (kind === 'get' && Array.isArray(pk.allowCredentials)) {
      pk.allowCredentials = pk.allowCredentials.map(d => {
        if (!d.transports || d.transports.some(t => t !== 'internal' && t !== 'hybrid')) return d;
        lifted.push('internal-only transports'); const { transports, ...rest } = d; return rest;
      });
    }
    if (lifted.length) console.info('[HID-HOP] security keys allowed on this site; lifted:', lifted.join(', '));
    return { ...options, publicKey: pk };
  }

  let seq = 0;
  const pending = new Map();
  window.addEventListener('message', e => {
    if (e.source !== window || !e.data || e.data.__cryptnox !== 'res') return;
    const done = pending.get(e.data.id);
    if (done) { pending.delete(e.data.id); done(e.data.result); }
  });
  const ask = (op, publicKey) => new Promise(resolve => {
    // A sandboxed frame has an opaque origin: no answer could reach it, and
    // the extension serves top-level pages only. The browser decides there.
    if (self.origin === 'null') { resolve({ fallback: true }); return; }
    const id = `${Date.now()}-${++seq}`;
    pending.set(id, resolve);
    window.postMessage({ __cryptnox: 'req', id, op, publicKey }, location.origin === 'null' ? '*' : location.origin);
  });

  async function route(kind, options) {
    const pk = options && options.publicKey;
    // Passkey autofill (conditional mediation) stays with the browser's UI.
    if (!pk || options.mediation === 'conditional' || (options.signal && options.signal.aborted)) return null;
    let res;
    try { res = await ask(kind, kind === 'create' ? creationJSON(pk) : requestJSON(pk)); }
    catch { return null; }
    if (!res) return null;
    if (res.fallback) return res;   // may carry allowKeys (see relax)
    if (res.error) throw new DOMException(res.error, res.name || 'NotAllowedError');
    return credential(kind, res);
  }

  // Requests already offered to the card, keyed by their challenge buffer. A
  // password manager that wrapped us typically calls back into the function
  // it saved (ours) when it passes; those go straight to the browser.
  const offered = new WeakSet();
  const challengeKey = o => { const c = o && o.publicKey && o.publicKey.challenge; return c && typeof c === 'object' ? (c.buffer || c) : null; };

  let view;
  const wrappers = {};
  for (const kind of ['create', 'get']) {
    wrappers[kind] = { async [kind](options) {
      const k = challengeKey(options);
      if (k && offered.has(k)) return native[kind].call(real, options);
      const mine = await route(kind, options);
      if (mine && !mine.fallback) return mine;
      if (k) offered.add(k);
      if (mine && mine.allowKeys) options = relax(kind, options);
      // "Use another method": whatever is underneath, which may be a
      // password manager's handler (1Password defines create/get on the
      // container as non-configurable accessors) or the browser's own.
      return Reflect.get(under, kind, under).call(under, options);
    } }[kind];
  }

  // Password managers install their own create/get on the container, before
  // or after this script, sometimes non-configurably. Rather than fight over
  // those properties, the page gets a view of the container whose create/get
  // are ours; everything else passes through to the real one.
  view = new Proxy(under, {
    get(target, prop) {
      if (prop === 'create' || prop === 'get') return wrappers[prop];
      if (prop === '__cryptnox') return true;
      const v = Reflect.get(target, prop, target);
      return typeof v === 'function' ? v.bind(platformFns.has(v) ? real : target) : v;
    },
    // Assignments land on the underlying object, exactly as without us, so a
    // later wrapper (or a setter another extension guards) behaves as usual and
    // becomes the "another method" fallback.
    set(target, prop, value) { return Reflect.set(target, prop, value, target); },
  });
  // Other extensions bind CredentialsContainer.prototype methods to whatever
  // navigator.credentials is when they load. That may be this view, or a
  // look-alike object (RoboForm copies the container's prototype onto a plain
  // object and its unbound methods), neither of which is a platform object,
  // so map anything posing as a container back to the real one.
  for (const m of ['create', 'get', 'store', 'preventSilentAccess']) {
    const orig = proto[m];
    if (typeof orig !== 'function') continue;
    const shim = { [m](...args) { return orig.apply(this === view || this instanceof CredentialsContainer ? real : this, args); } }[m];
    try { Object.defineProperty(proto, m, { ...Object.getOwnPropertyDescriptor(proto, m), value: shim }); } catch {}
  }
  const getter = { configurable: true, enumerable: navDesc ? navDesc.enumerable : true, get() { return view; } };
  Object.defineProperty(Navigator.prototype, 'credentials', getter);
  // An own property on the navigator instance shadows the prototype getter.
  const own = Object.getOwnPropertyDescriptor(navigator, 'credentials');
  if (own && own.configurable) Object.defineProperty(navigator, 'credentials', getter);
})();
