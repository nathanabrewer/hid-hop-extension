// Runs in the page's own JS world (MAIN). Routes navigator.credentials
// create/get for public-key credentials to the Cryptnox card when the user
// chooses it, and falls back to the browser's own WebAuthn otherwise.
//
// This script only translates. It never decides the origin: bridge.js passes
// the request to the extension, which uses Chrome's sender.origin.
(() => {
  const creds = navigator.credentials;
  if (!creds || !window.PublicKeyCredential || creds.__cryptnox) return;
  // Browser's own implementation, and whatever sits under us (the browser's,
  // or a password manager's wrapper installed before or after this script).
  const native = { create: CredentialsContainer.prototype.create, get: CredentialsContainer.prototype.get };
  const inner = { create: creds.create, get: creds.get };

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
    };
  }
  function requestJSON(pk) {
    return {
      challenge: b64u(pk.challenge), timeout: pk.timeout, rpId: pk.rpId || location.hostname,
      allowCredentials: descriptors(pk.allowCredentials), userVerification: pk.userVerification,
      extensions: jsonExtensions(pk.extensions),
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

  let seq = 0;
  const pending = new Map();
  window.addEventListener('message', e => {
    if (e.source !== window || !e.data || e.data.__cryptnox !== 'res') return;
    const done = pending.get(e.data.id);
    if (done) { pending.delete(e.data.id); done(e.data.result); }
  });
  const ask = (op, publicKey) => new Promise(resolve => {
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
    if (!res || res.fallback) return null;
    if (res.error) throw new DOMException(res.error, res.name || 'NotAllowedError');
    return credential(kind, res);
  }

  // Requests already offered to the card, keyed by their challenge buffer. A
  // password manager that wrapped us typically calls back into the function
  // it saved (ours) when it passes; those go straight to the browser.
  const offered = new WeakSet();
  const challengeKey = o => { const c = o && o.publicKey && o.publicKey.challenge; return c && typeof c === 'object' ? (c.buffer || c) : null; };

  const wrappers = {};
  for (const kind of ['create', 'get']) {
    wrappers[kind] = { async [kind](options) {
      const k = challengeKey(options);
      if (k && offered.has(k)) return native[kind].call(creds, options);
      const mine = await route(kind, options);
      if (mine) return mine;
      if (k) offered.add(k);
      return inner[kind].call(creds, options);
    } }[kind];
    // Stay the outer layer: if another extension (1Password, Bitwarden, …)
    // assigns its own create/get after us, keep it as the inner fallback, so
    // the card is offered first and "Use another method" reaches it.
    Object.defineProperty(creds, kind, {
      configurable: true, enumerable: true,
      get: () => wrappers[kind],
      set: f => { if (typeof f === 'function' && f !== wrappers[kind]) inner[kind] = f; },
    });
  }
  Object.defineProperty(creds, '__cryptnox', { value: true });
})();
