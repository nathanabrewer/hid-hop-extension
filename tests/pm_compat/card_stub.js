// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Stands in for bridge.js + the extension: every request is offered to the
// "card", which answers "fallback" (the user clicked "Use another method").
window.addEventListener('message', e => {
  if (e.source !== window || !e.data || e.data.__cryptnox !== 'req') return;
  (window.__pmTrace ||= []).push('card');
  const result = window.__cardAccept ? { error: 'stub', name: 'NotAllowedError' } : { fallback: true };
  window.postMessage({ __cryptnox: 'res', id: e.data.id, result }, '*');
});
