// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// The window that asks before the card is used. Only the request's id is in
// its address; what it shows and sends comes from the extension's session
// storage, which pages and content scripts can't reach.
const id = new URLSearchParams(location.search).get('id');
const $ = s => document.getElementById(s);
const HOST = 'com.hidhop.host';
const native = msg => new Promise(resolve => chrome.runtime.sendNativeMessage(HOST, msg, r =>
  resolve(chrome.runtime.lastError ? { error: chrome.runtime.lastError.message, name: 'NotAllowedError' } : r)));
// The person's own answer ends the request, and the window closes itself.
let finishing = false;
const report = result => { finishing = true; return chrome.runtime.sendMessage({ type: 'confirm-result', id, result }).catch(() => {}); };
const finish = result => report(result).finally(() => window.close());
// What a page learns when the card path fails: the error's name and the
// browser's own words, not the card's state.
const forPage = r => ({ error: 'The operation either timed out or was not allowed.', name: r.name || 'NotAllowedError' });

let req = null, busy = false, ended = false, poll = 0, armTimer = 0, useFocusedAt = 0, moved = false, pointerAt = null;

// The request ended without the person (its time ran out, or the page that
// asked went away) after this window had used the card. The extension doesn't
// close this window then: the keyboard would go to the page that asked, with
// the rest of a PIN being typed. The PIN field is emptied and disabled, keys
// typed now go nowhere, and the person closes the window.
function endHere(text) {
  if (ended) return;
  ended = busy = true;
  clearInterval(poll); clearTimeout(armTimer);
  $('pin').value = ''; $('pin').disabled = true;
  $('use').hidden = $('other').hidden = true;
  $('status').className = 'muted';
  $('status').textContent = text;
  $('cancel').disabled = false; $('cancel').textContent = 'Close';
  $('cancel').onclick = () => window.close();
}
const endedText = 'This request has ended. Nothing more is sent to the card. Close this window when you are ready.';
chrome.runtime.onMessage.addListener(m => {
  if (m && m.type === 'request-ended' && m.id === id && !finishing) endHere(endedText);
});

// A click counts only once the pointer has been seen in two places in this
// window: if the window opens under a pointer that a page keeps clicking in
// one spot, those clicks do nothing. Anyone reaching for the button moves it.
document.addEventListener('pointermove', e => {
  if (pointerAt && (e.screenX !== pointerAt[0] || e.screenY !== pointerAt[1])) moved = true;
  pointerAt = [e.screenX, e.screenY];
});

// "Use card" answers only after the window has been in front for a second,
// so a click or key meant for the page behind can't land on it.
function arm() {
  if (busy) return;
  $('use').disabled = true;
  clearTimeout(armTimer);
  armTimer = setTimeout(() => { if (!busy && req) $('use').disabled = false; }, 1000);
}
window.addEventListener('focus', arm);

async function showCard() {
  if (busy) return;
  const st = await native({ op: 'status' });
  if (busy) return;
  $('card').textContent = st.card ? `Card on the reader (${st.reader}).` : `Place your card on the reader (${st.reader || 'no reader'}).`;
  $('card').className = st.card ? 'ok' : 'muted';
}

async function start() {
  arm();
  $('cancel').focus();
  const { ['req:' + id]: r } = await chrome.storage.session.get('req:' + id);
  if (!r) { window.close(); return; }
  req = r;
  const url = new URL(r.origin);
  $('title').textContent = r.op === 'create' ? 'Save a passkey on your card?' : 'Sign in with your card?';
  $('site').textContent = url.host;
  if (r.rpId && r.rpId !== url.hostname) { $('rp').textContent = `The card signs for ${r.rpId}.`; $('rp').hidden = false; }
  const notes = [];
  if (r.builtInAsked) notes.push('This site asked for a passkey built into this device. You allowed security keys here, but the site may refuse the card.');
  // The helper passes the card's attestation on only when the site asks for it.
  if (r.op === 'create' && ['direct', 'indirect'].includes(r.publicKey && r.publicKey.attestation)) {
    notes.push('This site also asks which model of card you use. If you choose Use card, it is told.');
  }
  if (r.devHelper) { $('dev').textContent = `A development helper (${r.devHelper}) is answering, not an installed release.`; $('dev').hidden = false; }
  if (notes.length) { $('note').textContent = notes.join(' '); $('note').hidden = false; }
  $('card').textContent = r.card ? 'Card on the reader.' : 'Place your card on the reader.';
  showCard();
  poll = setInterval(showCard, 1500);
  arm();
}

// How many wrong PINs the card still allows, as the card itself reported.
// After that many the card's PIN is blocked, so say it plainly when few are left.
function triesLeft(n) {
  if (!Number.isInteger(n) || n < 0) return '';
  if (n === 1) return ' One try left: one more wrong PIN blocks the card\'s PIN.';
  if (n <= 3) return ` ${n} tries left before the card blocks its PIN.`;
  return ` ${n} tries left.`;
}

async function useCard() {
  if (busy || !req || $('use').disabled) return;
  busy = true; clearInterval(poll);
  for (const b of document.querySelectorAll('button')) b.disabled = true;
  $('status').className = 'muted';
  $('status').textContent = 'Keep the card on the reader…';
  // Is anyone still waiting for this? If the page went away or the time is
  // up, leave the card alone.
  const wanted = await chrome.runtime.sendMessage({ type: 'confirm-start', id }).catch(() => false);
  if (!wanted) { endHere('This request has ended. Nothing was sent to the card. Close this window when you are ready.'); return; }
  const pin = $('pin').value || undefined;
  $('pin').value = '';
  let r = await native({ op: req.op, origin: req.origin, publicKey: req.publicKey, pin });
  if (ended) return;   // the page went away while the card worked; its answer goes nowhere
  if (r && r.need === 'pin' && r.retries === 0) {
    r = { error: 'The card has blocked its PIN: it has to be reset before it can be used with a PIN.', name: 'NotAllowedError' };
  }
  if (r && r.need === 'pin') {
    // The PIN field shows only if the request is still alive: its time may
    // have run out while the card worked.
    const alive = await chrome.runtime.sendMessage({ type: 'confirm-waiting', id }).catch(() => false);
    if (!alive || ended) { endHere(endedText); return; }
    $('pinRow').hidden = false; $('pin').focus();
    $('status').textContent = (r.wrong ? 'That PIN was not right.' : 'The card asks for its PIN.') + triesLeft(r.retries);
    busy = false;
    for (const b of document.querySelectorAll('button')) b.disabled = false;
    return;
  }
  if (r && r.fallback) { $('status').textContent = r.why || 'Handing back to the browser.'; }
  if (r && r.error) {
    // The page is answered now, with only the error's name; the window says
    // why and stays until the person closes it.
    report(forPage(r));
    $('status').textContent = r.error; $('status').className = 'err';
    $('use').hidden = $('other').hidden = true;
    $('cancel').disabled = false; $('cancel').textContent = 'Close'; $('cancel').focus();
    $('cancel').onclick = () => window.close();
    return;
  }
  finish(r);
}

$('use').addEventListener('focus', () => { useFocusedAt = Date.now(); });
$('use').onclick = e => {
  // A key press (detail 0) counts only once the button has had the focus for
  // a moment: Tab then Enter, typed by habit, does nothing.
  if (e.detail === 0 && Date.now() - useFocusedAt < 700) return;
  if (e.detail > 0 && !moved) return;
  useCard();
};
$('pin').onkeydown = e => { if (e.key === 'Enter') useCard(); };
$('other').onclick = () => finish({ fallback: true });
$('cancel').onclick = () => finish({ error: 'The user cancelled', name: 'NotAllowedError' });
// Escape cancels; in an ended window it does nothing, so no key closes it.
document.addEventListener('keydown', e => { if (e.key === 'Escape' && !ended) $('cancel').click(); });
start();
