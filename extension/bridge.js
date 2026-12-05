// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Isolated world: carries requests from inject.js (page world) to the
// extension and answers back. Chrome attaches this frame's real origin to the
// connection (sender.origin), so the page can't speak for another site.
//
// Each request has its own port. Chrome closes it when this document goes
// away (the page navigates to a new document, the frame is removed, the tab
// closes), which is how the extension learns that the page that asked is gone.
// A fragment change or history.pushState keeps the document, and the port.
window.addEventListener('message', e => {
  if (e.source !== window || !e.data || e.data.__cryptnox !== 'req') return;
  const { id, op, publicKey } = e.data;
  let answered = false;
  const answer = result => {
    if (answered) return;
    answered = true;
    window.postMessage({ __cryptnox: 'res', id, result }, location.origin === 'null' ? '*' : location.origin);
  };
  let port;
  try { port = chrome.runtime.connect({ name: 'webauthn' }); }
  catch { answer({ fallback: true }); return; }   // extension reloaded: let the browser handle it
  port.onMessage.addListener(result => { answer(result); port.disconnect(); });
  port.onDisconnect.addListener(() => { void chrome.runtime.lastError; answer({ fallback: true }); });
  port.postMessage({ type: 'webauthn', op, publicKey });
});
