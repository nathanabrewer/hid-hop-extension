// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Pairing page. The phone makes the key and the dongle types it here: 64 hex
// characters and 8 check characters.
//
// - Keys are taken only for a minute after "Start pairing" is clicked on this
//   page, so the page has to be in front and asked for it.
// - There is no text box. The keys are read by their position on the keyboard
//   (KeyboardEvent.code), so the key arrives the same on any keyboard layout,
//   and nothing typed is shown or left in a field.
// - A key that did not arrive whole fails its check and is not stored.
// - This browser then answers the phone under the new key, through the
//   dongle. The phone keeps the pairing only if that answer arrives in a few
//   seconds, and says so the only way it can: it types eight more characters,
//   which only a holder of the key can produce. When they check out, both
//   sides know the pairing stands.
const $ = id => document.getElementById(id);
const KEY_LENGTH = 72, CONFIRM_LENGTH = 8;
const ARMED_MS = 60000, CONFIRM_MS = 20000;
let phase = 'idle';          // idle | key | confirm
let collected = '', timer = null, paired = false;

function show(text, cls) {
  $('state').textContent = text;
  $('state').className = cls || '';
}

async function refresh() {
  const s = await chrome.runtime.sendMessage({ type: 'hopctx-status' });
  paired = !!s.paired;
  hopRenderStatus($('status'), s);
  $('unpair').hidden = !s.paired;
}

function stop() {
  phase = 'idle';
  collected = '';
  clearTimeout(timer);
  $('meter').hidden = true;
  $('bar').style.width = '0';
  $('start').disabled = false;
}

function listen(next, length, ms, onTimeout) {
  phase = next;
  collected = '';
  $('bar').style.width = '0';
  $('meter').hidden = false;
  $('start').disabled = true;
  clearTimeout(timer);
  timer = setTimeout(() => { if (phase === next) { stop(); onTimeout(); refresh(); } }, ms);
}

$('start').addEventListener('click', () => {
  if (paired && !confirm('This browser is already paired. Replace the key with a new one from the phone?')) return;
  $('start').blur();
  show('Ready. Tap "Type the pairing key" on the phone.');
  listen('key', KEY_LENGTH, ARMED_MS, () => show('Nothing arrived. Click Start pairing to try again.'));
});

// The character a key stands for on a US keyboard, from where the key is.
function hexOf(code) {
  let m = /^(?:Digit|Numpad)([0-9])$/.exec(code);
  if (m) return m[1];
  m = /^Key([A-F])$/.exec(code);
  return m ? m[1].toLowerCase() : null;
}

document.addEventListener('keydown', async e => {
  if (phase === 'idle' || !e.isTrusted) return;
  const ch = hexOf(e.code);
  if (!ch) return;
  e.preventDefault();
  collected += ch;
  const want = phase === 'key' ? KEY_LENGTH : CONFIRM_LENGTH;
  $('bar').style.width = Math.min(100, collected.length / want * 100) + '%';
  if (collected.length < want) return;
  const text = collected, was = phase;
  phase = 'idle';
  clearTimeout(timer);

  if (was === 'key') {
    const r = await chrome.runtime.sendMessage({ type: 'hopctx-pair', text });
    if (!r || !r.ok) { stop(); show('The key did not arrive whole. Click Start pairing and try again.', 'err'); return; }
    if (!r.sent) {
      stop();
      show('The key arrived, but the dongle could not be reached to answer the phone, so the phone will not keep it.', 'err');
      refresh();
      return;
    }
    show('Key received and answered. Waiting for the phone to confirm.');
    listen('confirm', CONFIRM_LENGTH, CONFIRM_MS, () =>
      show('The key was received, but the phone did not confirm here. If the phone says Paired, it works; if it says nothing was paired, start again.', 'err'));
    refresh();
    return;
  }

  const r = await chrome.runtime.sendMessage({ type: 'hopctx-confirm', text });
  stop();
  show(r && r.ok ? 'Paired. The phone confirmed it.' : 'What the phone typed back did not match. Start pairing again.', r && r.ok ? 'ok' : 'err');
  refresh();
}, true);

$('unpair').addEventListener('click', async () => {
  await chrome.runtime.sendMessage({ type: 'hopctx-unpair' });
  stop();
  show('Unpaired. Remove this browser in the phone\'s vault settings too.');
  refresh();
});

refresh();
