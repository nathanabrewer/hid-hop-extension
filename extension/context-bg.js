// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Tells the paired phone which login field has focus (see hopctx.js for the
// message and why it carries fingerprints instead of addresses).
//
// What this file decides:
// - whose focus counts: only the active tab of the focused window, and only
//   the frame that last claimed a field. A background tab that focuses a
//   field by script says nothing to the phone;
// - the site: Chrome's own origin for the reporting frame (sender.origin),
//   never anything the page or the content script said;
// - how often: a change goes out at once (four a second at most), the same
//   state again every second so the phone knows it is still true, and "focus
//   left" once. The phone treats silence as "no field has focus".
//
// The phone does not type because of these messages alone. They say where
// focus is; a person approves the sign-in on the phone.
//
// The native helper only passes the lines to the dongle's serial port. It
// does not hold the pairing key and cannot read or forge a message.
importScripts('hopctx.js');

const CTX_HOST = 'com.hidhop.cryptnox';
const REFRESH_MS = 1000;
const MIN_GAP_MS = 250;
const COUNTER_BLOCK = 256;

let ctxPort = null;
let ctxPortDownUntil = 0;
let ctxState = null;        // loaded once: { keys, counter, reserved } or { keys: null }
let ctxCurrent = null;      // { tabId, frameId, origin, k, f, s, e, c }
let ctxSent = { sig: '', at: 0, element: 0, change: 0 };
let ctxFlushTimer = null;
let ctxChain = Promise.resolve();
const ctxTabs = new Map();  // tab id -> { origin, token }: the phone's handle for "this tab, on this origin"
const ctxStatus = { helper: 'unknown', dongle: 'unknown', lastSentAt: 0 };
let ctxIdleTitle = 'HID-HOP';

// The toolbar icon says how things stand at a glance: greyed when this
// browser is not paired, a green dot when it is and the dongle is plugged in,
// an amber dot when it is paired but nothing can reach the dongle. What it
// cannot say is whether the phone is listening: the browser never hears from
// the phone after pairing.
async function ctxRefreshIcon() {
  let record = null;
  try { record = await ctxDB('readonly', store => store.get('keys')); } catch { /* treated as not paired */ }
  const linked = ctxStatus.helper === 'ok' && ctxStatus.dongle === 'ok';
  const state = !record ? 'off' : linked ? 'ok' : 'warn';
  ctxIdleTitle = !record ? 'HID-HOP: not paired with a phone'
    : linked ? 'HID-HOP: paired, dongle plugged in'
    : ctxStatus.helper === 'missing' ? 'HID-HOP: paired, but the helper is not installed'
    : 'HID-HOP: paired, but no dongle is plugged in';
  chrome.action.setIcon({ path: { 16: `icons/${state}-16.png`, 32: `icons/${state}-32.png`, 48: `icons/${state}-48.png` } });
  chrome.action.setTitle({ title: ctxIdleTitle });
}

// Asks the helper whether a dongle is plugged in, without opening its port.
function ctxProbe() {
  return new Promise(resolve => {
    try {
      chrome.runtime.sendNativeMessage(CTX_HOST, { op: 'dongle.status' }, r => {
        if (chrome.runtime.lastError || !r) { ctxStatus.helper = 'missing'; ctxStatus.dongle = 'unknown'; }
        else { ctxStatus.helper = 'ok'; ctxStatus.dongle = r.dongle ? 'ok' : 'not found'; }
        resolve();
      });
    } catch { ctxStatus.helper = 'missing'; resolve(); }
  });
}

// The keys live in the extension's own IndexedDB as non-extractable
// CryptoKeys. A content script cannot open this database, and nothing, this
// file included, can read the key bytes back out; the pairing key itself is
// never stored.
function ctxDB(mode, run) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('hidhop', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('ctx');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction('ctx', mode);
      const request = run(tx.objectStore('ctx'));
      tx.oncomplete = () => { open.result.close(); resolve(request ? request.result : undefined); };
      tx.onerror = () => { open.result.close(); reject(tx.error); };
    };
  });
}

async function ctxLoad() {
  const keys = await ctxDB('readonly', store => store.get('keys'));
  if (!keys) return { keys: null };
  // The counter must never repeat, and the service worker can stop at any
  // moment. Numbers are reserved in blocks: on start, skip to the end of the
  // last block reserved, so one written to storage is never handed out twice.
  const { ctxReserved } = await chrome.storage.local.get({ ctxReserved: 0 });
  const reserved = ctxReserved + COUNTER_BLOCK;
  await chrome.storage.local.set({ ctxReserved: reserved });
  return { keys, counter: ctxReserved, reserved };
}

const ctxReady = () => (ctxState ||= ctxLoad());

async function ctxNextCounter(state) {
  state.counter += 1;
  if (state.counter >= state.reserved) {
    state.reserved += COUNTER_BLOCK;
    await chrome.storage.local.set({ ctxReserved: state.reserved });
  }
  return state.counter;
}

function ctxConnect() {
  if (ctxPort) return ctxPort;
  if (Date.now() < ctxPortDownUntil) return null;
  try {
    const port = chrome.runtime.connectNative(CTX_HOST);
    port.onMessage.addListener(msg => {
      if (!msg || msg.op !== 'dongle.sent') return;
      const now = msg.ok ? 'ok' : (msg.error === 'no dongle' ? 'not found' : msg.error || 'not found');
      if (now !== ctxStatus.dongle || ctxStatus.helper !== 'ok') { ctxStatus.dongle = now; ctxStatus.helper = 'ok'; ctxRefreshIcon(); }
    });
    port.onDisconnect.addListener(() => {
      void chrome.runtime.lastError;
      if (ctxPort === port) ctxPort = null;
      ctxPortDownUntil = Date.now() + 15000;      // don't relaunch a missing helper on every focus
      ctxProbe().then(ctxRefreshIcon);            // the helper went away: find out whether it is still installed
    });
    ctxPort = port;
    ctxStatus.helper = 'ok';
    return port;
  } catch {
    ctxPortDownUntil = Date.now() + 15000;
    return null;
  }
}

// The phone ties an approved sign-in to this token. It is per tab and per
// origin: when the reported origin in a tab changes, even to another host of
// the same site, the token is a new one and the approval does not come
// along. Only the current origin's token is kept, so going away and coming
// back is a new token too: leaving ends an approval, it does not pause it.
// The token is random and says nothing about the origin.
function ctxTab(tabId, origin) {
  const held = ctxTabs.get(tabId);
  if (held && held.origin === origin) return held.token;
  const token = 1 + (crypto.getRandomValues(new Uint16Array(1))[0] % 65535);
  ctxTabs.set(tabId, { origin, token });
  return token;
}

async function ctxSend(kind, flags, state, element, tab, origin) {
  const loaded = await ctxReady();
  if (!loaded.keys) return false;
  const port = ctxConnect();
  if (!port) return false;
  const n = await ctxNextCounter(loaded);
  const bytes = await HopContext.encode({
    ts: Math.floor(Date.now() / 1000), n, kind, flags, state, element, tab,
    sites: kind === 'x' || kind === 'h' ? [] : HopContext.sites(origin),
  }, loaded.keys);
  try { port.postMessage({ op: 'dongle.send', lines: HopContext.lines(bytes, HopContext.tagFor(n)) }); } catch { return false; }
  ctxStatus.lastSentAt = Date.now();
  return true;
}

// One message is built and handed over at a time, so they leave in counter
// order; the phone drops any that arrive out of order.
function ctxEnqueue(job) {
  ctxChain = ctxChain.catch(() => {}).then(job);
  return ctxChain;
}

function ctxFlush() {
  clearTimeout(ctxFlushTimer);
  ctxFlushTimer = null;
  const c = ctxCurrent;
  const sig = c ? [c.tabId, c.frameId, c.origin, c.k, c.f, c.s, c.e, c.c].join('|') : 'x';
  const now = Date.now();
  if (sig === ctxSent.sig && (sig === 'x' || now - ctxSent.at < REFRESH_MS)) return;
  // A page that moves focus in a loop must not flood the dongle: a minimum
  // gap, and whatever is true at the end of it goes out.
  if (now - ctxSent.at < MIN_GAP_MS) { ctxFlushTimer = setTimeout(ctxFlush, MIN_GAP_MS - (now - ctxSent.at) + 5); return; }
  // "The content changed since the message before": how the phone hears that
  // what it typed arrived in this field.
  const changed = c && ctxSent.element === c.e && ctxSent.change !== c.c;
  ctxSent = { sig, at: now, element: c ? c.e : 0, change: c ? c.c : 0 };
  if (c) ctxEnqueue(() => ctxSend(c.k, c.f, c.s | (changed ? 4 : 0), c.e, ctxTab(c.tabId, c.origin), c.origin));
  else ctxEnqueue(() => ctxSend('x', 0, 0, 0, 0, ''));
}

async function ctxReport(msg, sender) {
  const tab = sender.tab;
  if (!tab || typeof sender.frameId !== 'number') return;
  const mine = ctxCurrent && ctxCurrent.tabId === tab.id && ctxCurrent.frameId === sender.frameId;
  const login = ['u', 'p', 'n', 'o'].includes(msg.k);
  if (!login) {
    // "Nothing here" only counts from the frame that had the focus; another
    // frame of the page saying so must not cancel it.
    if (mine) { ctxCurrent = null; ctxFlush(); }
    return;
  }
  // Only the tab the user is looking at.
  if (!tab.active) return;
  let focused = false;
  try { focused = (await chrome.windows.get(tab.windowId)).focused; } catch { /* window closed */ }
  if (!focused) return;
  // sender.origin is the frame's real origin. "null" is a sandboxed or data:
  // document, which has no site to match.
  const origin = sender.origin || '';
  if (!HopContext.sites(origin).length) { if (mine) { ctxCurrent = null; ctxFlush(); } return; }
  ctxCurrent = { tabId: tab.id, frameId: sender.frameId, origin, k: msg.k, f: (msg.f | 0) & 255,
    s: (msg.s | 0) & 0x0b, e: (msg.e | 0) & 65535, c: (msg.c | 0) & 65535 };
  ctxFlush();
}

function ctxDrop(match) {
  if (ctxCurrent && match(ctxCurrent)) { ctxCurrent = null; ctxFlush(); }
}

chrome.tabs.onActivated.addListener(({ tabId }) => ctxDrop(c => c.tabId !== tabId));
chrome.tabs.onRemoved.addListener(tabId => { ctxTabs.delete(tabId); ctxDrop(c => c.tabId === tabId); });
chrome.tabs.onReplaced.addListener((added, removed) => { ctxTabs.delete(removed); ctxDrop(c => c.tabId === removed); });
chrome.tabs.onUpdated.addListener((tabId, info) => { if (info.status === 'loading') ctxDrop(c => c.tabId === tabId); });
chrome.windows.onFocusChanged.addListener(() => {
  // Focus went to another window or another app: whatever field was reported
  // no longer has the keyboard.
  const c = ctxCurrent;
  if (!c) return;
  chrome.tabs.get(c.tabId).then(tab => chrome.windows.get(tab.windowId)).then(w => { if (!w.focused) ctxDrop(() => true); },
    () => ctxDrop(() => true));
});

// Pairing and status come only from this extension's own pages. A content
// script runs inside a web page's process and is not one of them.
const ctxOwnPage = sender => sender.id === chrome.runtime.id && (sender.url || '').startsWith(chrome.runtime.getURL(''));

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type === 'hopctx') { ctxReport(msg, sender); return; }
  if (!ctxOwnPage(sender)) return;
  if (msg.type === 'hopctx-pair') {
    (async () => {
      const key = await HopContext.parsePairingText(msg.text || '');
      if (!key) { reply({ ok: false }); return; }
      const keys = await HopContext.keys(key);
      await ctxDB('readwrite', store => store.put({ ...keys, pairedAt: Date.now(), confirmedAt: 0 }, 'keys'));
      await chrome.storage.local.set({ ctxReserved: 0 });
      ctxState = null;
      ctxCurrent = null;
      ctxSent = { sig: '', at: 0, element: 0, change: 0 };
      ctxPortDownUntil = 0;
      // The answer the phone is waiting for: proof this browser has the key.
      const sent = await ctxEnqueue(() => ctxSend('h', 0, 0, 0, 0, ''));
      await ctxProbe();
      ctxRefreshIcon();
      reply({ ok: true, sent });
    })();
    return true;
  }
  if (msg.type === 'hopctx-confirm') {
    // The phone's answer, typed through the dongle into the pairing page.
    (async () => {
      const record = await ctxDB('readonly', store => store.get('keys'));
      if (!record || (msg.text || '') !== await HopContext.confirmation(record)) { reply({ ok: false }); return; }
      await ctxDB('readwrite', store => store.put({ ...record, confirmedAt: Date.now() }, 'keys'));
      reply({ ok: true });
    })();
    return true;
  }
  if (msg.type === 'hopctx-unpair') {
    ctxDB('readwrite', store => store.delete('keys')).then(() => { ctxState = null; ctxCurrent = null; ctxRefreshIcon(); reply({ ok: true }); });
    return true;
  }
  if (msg.type === 'hopctx-status') {
    (async () => {
      let k = null;
      try { k = await ctxDB('readonly', store => store.get('keys')); } catch { /* not paired */ }
      await ctxProbe();
      ctxRefreshIcon();
      reply({ paired: !!k, pairedAt: k ? k.pairedAt : 0, confirmedAt: k ? k.confirmedAt || 0 : 0, ...ctxStatus });
    })();
    return true;
  }
});

// When the worker starts: show the right icon. A browser that is not paired
// is not asked about the dongle at all.
ctxDB('readonly', store => store.get('keys')).then(k => (k ? ctxProbe() : null), () => null).then(ctxRefreshIcon);
