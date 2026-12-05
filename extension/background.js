// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Decides, per WebAuthn call, whether the card on the reader handles it. The
// person chooses in a small window that names the site, so a card left on the
// reader can't be used silently by a web page. The browser's own rules for
// WebAuthn are applied before the window opens: only the page in front (the
// active tab of the focused window, top-level document), one request at a
// time, and a site's request for a built-in passkey is honoured.
const HOST = 'com.hidhop.host';
importScripts('helper-version.js');  // which helper the card is offered through
importScripts('fieldguard-bg.js');   // toolbar badge for the focused field (see fieldguard.js)
importScripts('context-bg.js');      // tells the paired phone which login field has focus

// Content scripts run in every page's renderer; they get no access to the
// extension's settings (field-label settings reach them by message).
chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});

// request id -> { resolve, windowId, tabId, host, timer, deadline, engaged, working, expired, ceiling }
const waiting = new Map();
const MAX_REQUEST = 64 * 1024;   // bytes of JSON a page may hand over in one request
const WORK_GRACE = 60 * 1000;    // how long past the time limit a running card operation may take

const native = msg => new Promise(resolve => chrome.runtime.sendNativeMessage(HOST, msg, r =>
  resolve(chrome.runtime.lastError ? { error: chrome.runtime.lastError.message, hostMissing: true } : r)));

// WebAuthn's own rule: https, or http on localhost.
const secureOrigin = o => /^https:\/\//.test(o || '') || /^http:\/\/([a-z0-9-]+\.)*localhost(:\d+)?$/.test(o || '');
// A page on an IP address has no relying party; the browser refuses it.
function onAddress(origin) {
  let host; try { host = new URL(origin).hostname; } catch { return true; }
  const last = host.split('.').pop().toLowerCase();
  return host.includes(':') || host.startsWith('[') || /^\d+$/.test(last) || last.startsWith('0x');
}

// The site a setting applies to: the registrable domain, approximated as the
// last two labels (three under two-letter country codes such as co.uk).
function siteOf(origin) {
  let host; try { host = new URL(origin).hostname; } catch { return ''; }
  const l = host.split('.');
  if (l.length > 2 && l[l.length - 1].length === 2 && /^(co|com|org|net|gov|ac|edu)$/.test(l[l.length - 2])) return l.slice(-3).join('.');
  return l.slice(-2).join('.');
}

// A request that asks for a passkey built into this device: "platform"
// attachment, the "client-device" hint, or saved keys that are internal only.
function platformOnly(op, pk) {
  if (Array.isArray(pk.hints) && pk.hints.includes('client-device')) return true;
  if (op === 'create') return !!(pk.authenticatorSelection && pk.authenticatorSelection.authenticatorAttachment === 'platform');
  const list = Array.isArray(pk.allowCredentials) ? pk.allowCredentials : [];
  return list.length > 0 && list.every(d => Array.isArray(d.transports) && d.transports.length > 0 &&
    d.transports.every(t => t === 'internal' || t === 'hybrid'));
}

const UV = new Set(['required', 'preferred', 'discouraged']);
const ATTACHMENT = new Set(['platform', 'cross-platform']);
const known = (set, v) => (set.has(v) ? v : null);

// What the popup may show about the last request on a site: known values
// only, so a page can't put words of its own in the popup.
function askedSummary(op, pk) {
  const sel = pk.authenticatorSelection && typeof pk.authenticatorSelection === 'object' ? pk.authenticatorSelection : {};
  return {
    op, at: Date.now(),
    hints: Array.isArray(pk.hints) ? pk.hints.filter(h => ['security-key', 'client-device', 'hybrid'].includes(h)) : null,
    attachment: known(ATTACHMENT, sel.authenticatorAttachment),
    residentKey: known(UV, sel.residentKey),
    userVerification: known(UV, sel.userVerification || pk.userVerification),
    transports: (Array.isArray(pk.allowCredentials) ? pk.allowCredentials : []).slice(0, 16)
      .map(d => (Array.isArray(d.transports) ? d.transports.filter(t => typeof t === 'string').slice(0, 8) : null)),
  };
}

async function inFront(sender) {
  if (!sender.tab || !sender.tab.active || sender.frameId !== 0) return false;
  try { return (await chrome.windows.get(sender.tab.windowId)).focused; } catch { return false; }
}

async function handle(msg, sender, page) {
  const { enabled, keySites } = await chrome.storage.local.get({ enabled: true, keySites: [] });
  const origin = sender.origin;
  const site = siteOf(origin);
  // Whatever the browser ends up handling, tell the page whether this site may use security keys.
  const allowKeys = keySites.includes(site);
  const fallback = { fallback: true, ...(allowKeys ? { allowKeys: true } : {}) };
  const pk = msg.publicKey;
  if (!['create', 'get'].includes(msg.op) || !pk || typeof pk !== 'object' || Array.isArray(pk)) return fallback;
  if (secureOrigin(origin)) chrome.storage.session.set({ ['asked:' + site]: askedSummary(msg.op, pk) }).catch(() => {});
  if (!enabled || !secureOrigin(origin) || onAddress(origin)) return fallback;
  // The browser's own rules, applied before anything is shown: the page in
  // front only, no frames (the browser applies its permission policy there),
  // one request at a time, and no oversized requests.
  if (!(await inFront(sender))) return fallback;
  if (waiting.size > 0) return fallback;
  let size = 0; try { size = JSON.stringify(pk).length; } catch { return fallback; }
  if (size > MAX_REQUEST) return fallback;
  // A site that asked for a passkey built into this device gets the browser,
  // unless the person allowed security keys on this site.
  const builtInAsked = platformOnly(msg.op, pk);
  if (builtInAsked && !allowKeys) return fallback;
  // An older helper doesn't keep what the window says, and its status check
  // selects the card, so it is sent nothing else; the toolbar popup says why.
  const helper = await native({ op: 'version' });
  const fit = helperFit(helper && helper.version);
  if (!fit.ok) return fallback;
  const st = await native({ op: 'status' });
  if (!st || !st.reader) return fallback;     // no reader (or no helper): browser as usual
  if (waiting.size > 0 || page.gone) return fallback;
  const id = crypto.randomUUID();
  // A window left open would hold the card for every site, so it lasts as
  // long as the site said its request does, within the browser's usual bounds.
  const limit = Math.min(Math.max(Number(pk.timeout) || 120000, 10000), 300000);
  const timer = setTimeout(() => expire(id), limit);
  const result = new Promise(resolve => waiting.set(id, { resolve, tabId: sender.tab.id, host: new URL(origin).host, timer, deadline: Date.now() + limit }));
  page.id = id;   // from here, the page's port closing ends the request
  const rpId = msg.op === 'create' ? (pk.rp && typeof pk.rp.id === 'string' ? pk.rp.id : null) : (typeof pk.rpId === 'string' ? pk.rpId : null);
  await chrome.storage.session.set({ ['req:' + id]: { op: msg.op, origin, rpId, publicKey: pk, builtInAsked, card: !!st.card, devHelper: fit.dev ? helper.version : null } });
  try {
    const win = await chrome.windows.create({ url: 'confirm.html?id=' + id, type: 'popup', width: 440, height: 400, focused: true });
    // Ended while the window was opening (its page gone): nothing was shown yet.
    if (waiting.has(id)) waiting.get(id).windowId = win.id;
    else chrome.windows.remove(win.id).catch(() => {});
  } catch {
    settle(id, { fallback: true });
  }
  const out = await result;
  chrome.storage.session.remove('req:' + id);
  // On a hand-back the page learns only that, never why (the card had no key
  // for the site, say), as it would from the browser.
  return out && out.fallback ? fallback : out;
}

// Ends a pending request and answers the page.
//
// A window that has started a card operation, and so may be showing the PIN
// field, is never closed from here. When a window closes, the keyboard goes to
// the window before it, which is the page that asked: the rest of a PIN being
// typed would reach that page. The window is told instead; it empties and
// disables the PIN field, sends nothing more to the card, and stays until the
// person closes it. A window that hasn't started anything holds nothing being
// typed, and is closed.
function settle(id, result) {
  const w = waiting.get(id);
  if (!w) return;
  waiting.delete(id);
  clearTimeout(w.timer); clearTimeout(w.ceiling);
  w.resolve(result);
  if (w.engaged) chrome.runtime.sendMessage({ type: 'request-ended', id }).catch(() => {});
  else if (w.windowId) chrome.windows.remove(w.windowId).catch(() => {});
}

// The time limit bounds how long the window waits for the person. A card
// operation the person started finishes first and its result goes to the
// page; nothing new is started after the limit.
function expire(id) {
  const w = waiting.get(id);
  if (!w) return;
  if (w.working) w.expired = true;
  else settle(id, timedOut);
}
const cancelled = { error: 'The user cancelled', name: 'NotAllowedError' };
const timedOut = { error: 'The operation either timed out or was not allowed.', name: 'NotAllowedError' };

// A page's request comes on a port of its own (bridge.js), which closes when
// the page's document goes away. A fragment change or history.pushState keeps
// the document, so a page can't end a request that way.
chrome.runtime.onConnect.addListener(port => {
  if (port.name !== 'webauthn') return;
  const page = { id: null, gone: false };
  let asked = false;
  const send = r => { try { port.postMessage(r); } catch {} };
  port.onDisconnect.addListener(() => { page.gone = true; if (page.id) settle(page.id, cancelled); });
  port.onMessage.addListener(msg => {
    if (asked || !msg || msg.type !== 'webauthn') return;
    asked = true;
    handle(msg, port.sender, page).then(send, () => send({ fallback: true }));
  });
});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type === 'site-of') { reply(siteOf(msg.origin)); return; }
  // The toolbar popup says when a request is waiting in its window, since
  // until it is answered other sites get the browser's own sign-in.
  if (msg.type === 'card-waiting' && (sender.url || '').startsWith(chrome.runtime.getURL('popup.html'))) {
    const [w] = waiting.values(); reply(w ? w.host : null); return;
  }
  if (msg.type === 'fieldguard-settings') {
    chrome.storage.local.get({ fieldGuard: { enabled: true, showOther: true } }).then(r => reply(r.fieldGuard), () => reply(null));
    return true;
  }
  const fromConfirm = (sender.url || '').startsWith(chrome.runtime.getURL('confirm.html'));
  // The window asks before each card operation: a request whose page has
  // gone, whose time is up, or whose service worker restarted must not drive
  // the card for nobody. From here on the window is never closed from outside.
  if (msg.type === 'confirm-start' && fromConfirm) {
    const w = waiting.get(msg.id);
    if (w) {
      w.engaged = true; w.working = true;
      // A card operation gets a minute past the time limit to finish. A helper
      // that never answers would otherwise hold the card path for every site;
      // the request ends then, and the window is told, never closed.
      clearTimeout(w.ceiling);
      w.ceiling = setTimeout(() => settle(msg.id, timedOut), Math.max(w.deadline - Date.now(), 0) + WORK_GRACE);
    }
    reply(!!w); return;
  }
  // The card wants its PIN: the window waits for the person again, so the
  // time limit applies again.
  if (msg.type === 'confirm-waiting' && fromConfirm) {
    const w = waiting.get(msg.id);
    if (w) { w.working = false; clearTimeout(w.ceiling); if (w.expired) settle(msg.id, timedOut); }
    reply(waiting.has(msg.id)); return;
  }
  if (msg.type === 'confirm-result' && fromConfirm && waiting.has(msg.id)) settle(msg.id, msg.result);
});

// Closing the window is "cancel", as dismissing the browser's own sheet is.
chrome.windows.onRemoved.addListener(windowId => {
  for (const [id, w] of waiting) if (w.windowId === windowId) settle(id, cancelled);
});
// The request ends with the tab that asked (its port closes too).
chrome.tabs.onRemoved.addListener(tabId => {
  for (const [id, w] of waiting) if (w.tabId === tabId) settle(id, cancelled);
});
