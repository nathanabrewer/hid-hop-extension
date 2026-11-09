// Isolated world: carries requests from inject.js (page world) to the
// extension and answers back. Chrome attaches this frame's real origin to the
// message (sender.origin), so the page can't speak for another site.
window.addEventListener('message', e => {
  if (e.source !== window || !e.data || e.data.__cryptnox !== 'req') return;
  const { id, op, publicKey } = e.data;
  const answer = result => window.postMessage({ __cryptnox: 'res', id, result }, location.origin === 'null' ? '*' : location.origin);
  try {
    chrome.runtime.sendMessage({ type: 'webauthn', op, publicKey }, result => {
      answer(chrome.runtime.lastError ? { fallback: true } : result);
    });
  } catch { answer({ fallback: true }); }   // extension reloaded: let the browser handle it
});
