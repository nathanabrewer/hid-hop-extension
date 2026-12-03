// Decides, per WebAuthn call, whether the card on the reader handles it. The user
// chooses in a small window that names the site, so a card left on the
// reader can't be used silently by whatever page is open.
const HOST = 'com.hidhop.cryptnox';
importScripts('fieldguard-bg.js');   // toolbar badge for the focused field (see fieldguard.js)
importScripts('context-bg.js');      // tells the paired phone which login field has focus
const waiting = new Map();   // request id -> { resolve, windowId }

const native = msg => new Promise(resolve => chrome.runtime.sendNativeMessage(HOST, msg, r =>
  resolve(chrome.runtime.lastError ? { error: chrome.runtime.lastError.message, hostMissing: true } : r)));

// WebAuthn's own rule: https, or http on localhost.
const secureOrigin = o => /^https:\/\//.test(o || '') || /^http:\/\/([a-z0-9-]+\.)*localhost(:\d+)?$/.test(o || '');

// The site a setting applies to: the registrable domain, approximated as the
// last two labels (three under two-letter country codes such as co.uk).
function siteOf(origin) {
  let host; try { host = new URL(origin).hostname; } catch { return ''; }
  const l = host.split('.');
  if (l.length > 2 && l[l.length - 1].length === 2 && /^(co|com|org|net|gov|ac|edu)$/.test(l[l.length - 2])) return l.slice(-3).join('.');
  return l.slice(-2).join('.');
}

async function handle(msg, sender) {
  const { enabled, keySites } = await chrome.storage.local.get({ enabled: true, keySites: [] });
  const origin = sender.origin;
  const site = siteOf(origin);
  // Whatever the browser ends up handling, tell the page whether this site may use security keys.
  const fallback = { fallback: true, ...(keySites.includes(site) ? { allowKeys: true } : {}) };
  if (secureOrigin(origin) && msg.publicKey) {
    const pk = msg.publicKey;
    chrome.storage.session.set({ ['asked:' + site]: { op: msg.op, at: Date.now(), hints: pk.hints || null,
      attachment: pk.authenticatorSelection ? pk.authenticatorSelection.authenticatorAttachment || null : null,
      residentKey: pk.authenticatorSelection ? pk.authenticatorSelection.residentKey || null : null,
      userVerification: (pk.authenticatorSelection && pk.authenticatorSelection.userVerification) || pk.userVerification || null,
      transports: (pk.allowCredentials || []).map(d => d.transports || null) } });
  }
  if (!enabled || !secureOrigin(origin) || !['create', 'get'].includes(msg.op)) return fallback;
  const st = await native({ op: 'status' });
  if (!st || !st.reader) return fallback;     // no reader (or no host): browser as usual
  const id = crypto.randomUUID();
  const params = new URLSearchParams({ id, op: msg.op, origin, card: st.card ? '1' : '0' });
  const result = new Promise(resolve => waiting.set(id, { resolve }));
  await chrome.storage.session.set({ ['req:' + id]: { op: msg.op, origin, publicKey: msg.publicKey } });
  const win = await chrome.windows.create({ url: 'confirm.html?' + params, type: 'popup', width: 440, height: 360, focused: true });
  waiting.get(id).windowId = win.id;
  const out = await result;
  chrome.storage.session.remove('req:' + id);
  return out && out.fallback ? { ...out, ...fallback } : out;
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type === 'webauthn') { handle(msg, sender).then(reply, () => reply({ fallback: true })); return true; }
  if (msg.type === 'site-of') { reply(siteOf(msg.origin)); return; }
  if (msg.type === 'confirm-result' && waiting.has(msg.id) && (sender.url || '').startsWith(chrome.runtime.getURL('confirm.html'))) {
    const w = waiting.get(msg.id); waiting.delete(msg.id);
    w.resolve(msg.result);
    if (w.windowId) chrome.windows.remove(w.windowId).catch(() => {});
  }
});

// Closing the window is "cancel", as dismissing the browser's own sheet is.
chrome.windows.onRemoved.addListener(windowId => {
  for (const [id, w] of waiting) if (w.windowId === windowId) {
    waiting.delete(id);
    w.resolve({ error: 'The user cancelled', name: 'NotAllowedError' });
  }
});
