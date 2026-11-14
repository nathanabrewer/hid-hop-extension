// Pairing page. The phone makes the key and the dongle types it here: 64 hex
// characters and 8 check characters.
//
// - Keys are taken only for a minute after "Start pairing" is clicked on this
//   page, so the page has to be in front and asked for it.
// - There is no text box. The keys are read by their position on the keyboard
//   (KeyboardEvent.code), so the key arrives the same on any keyboard layout,
//   and nothing typed is shown or left in a field.
// - A key that did not arrive whole fails its check and is not stored.
// - The phone only counts the pairing when this browser answers under the new
//   key within a few seconds, through the same dongle. A key typed anywhere
//   else, or captured on the way, never becomes a pairing.
const $ = id => document.getElementById(id);
const KEY_LENGTH = 72;
const ARMED_MS = 60000;
let collected = '', armedUntil = 0, disarmTimer = null, paired = false;

function show(text, cls) {
  $('state').textContent = text;
  $('state').className = cls || '';
}

async function refresh() {
  const s = await chrome.runtime.sendMessage({ type: 'hopctx-status' });
  paired = !!s.paired;
  $('paired').textContent = s.paired
    ? `Paired${s.pairedAt ? ' on ' + new Date(s.pairedAt).toLocaleDateString() : ''}. Pairing again replaces the key.`
    : 'Not paired yet.';
  $('unpair').hidden = !s.paired;
  $('link').textContent = s.helper === 'missing'
    ? 'The helper is not installed: run scripts/install_native_host.sh, then reload this page.'
    : s.dongle === 'ok' ? 'The dongle is connected.'
    : s.dongle === 'unknown' ? '' : `The dongle was not reached (${s.dongle}).`;
}

function disarm() {
  armedUntil = 0;
  collected = '';
  clearTimeout(disarmTimer);
  $('meter').hidden = true;
  $('bar').style.width = '0';
  $('start').disabled = false;
}

$('start').addEventListener('click', () => {
  if (paired && !confirm('This browser is already paired. Replace the key with a new one from the phone?')) return;
  collected = '';
  armedUntil = Date.now() + ARMED_MS;
  $('start').disabled = true;
  $('start').blur();
  $('meter').hidden = false;
  show('Ready. Tap "Type the pairing key" on the phone.');
  clearTimeout(disarmTimer);
  disarmTimer = setTimeout(() => { if (armedUntil) { disarm(); show('Nothing arrived. Click Start pairing to try again.'); } }, ARMED_MS);
});

// The character a key stands for on a US keyboard, from where the key is.
function hexOf(code) {
  let m = /^(?:Digit|Numpad)([0-9])$/.exec(code);
  if (m) return m[1];
  m = /^Key([A-F])$/.exec(code);
  return m ? m[1].toLowerCase() : null;
}

document.addEventListener('keydown', async e => {
  if (!armedUntil || Date.now() > armedUntil || !e.isTrusted) return;
  const ch = hexOf(e.code);
  if (!ch) return;
  e.preventDefault();
  collected += ch;
  $('bar').style.width = Math.min(100, collected.length / KEY_LENGTH * 100) + '%';
  if (collected.length < KEY_LENGTH) return;
  const text = collected;
  disarm();
  const r = await chrome.runtime.sendMessage({ type: 'hopctx-pair', text });
  if (!r || !r.ok) { show('The key did not arrive whole. Click Start pairing and try again.', 'err'); return; }
  show(r.sent ? 'Key received. The phone should now say Paired.'
              : 'Key received, but the dongle could not be reached to answer the phone, so the phone will not count it.',
       r.sent ? 'ok' : 'err');
  setTimeout(refresh, 600);
}, true);

$('unpair').addEventListener('click', async () => {
  await chrome.runtime.sendMessage({ type: 'hopctx-unpair' });
  show('Unpaired. Remove this browser in the phone\'s vault settings too.');
  refresh();
});

refresh();
