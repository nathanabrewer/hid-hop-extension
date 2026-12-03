const q = new URLSearchParams(location.search);
const id = q.get('id'), op = q.get('op'), origin = q.get('origin');
const $ = s => document.getElementById(s);
const HOST = 'com.hidhop.cryptnox';
const native = msg => new Promise(resolve => chrome.runtime.sendNativeMessage(HOST, msg, r =>
  resolve(chrome.runtime.lastError ? { error: chrome.runtime.lastError.message, name: 'NotAllowedError' } : r)));
const finish = result => chrome.runtime.sendMessage({ type: 'confirm-result', id, result });

$('title').textContent = op === 'create' ? 'Save a passkey on your card?' : 'Sign in with your card?';
$('site').textContent = new URL(origin).host;
let busy = false;

async function showCard() {
  if (busy) return;
  const st = await native({ op: 'status' });
  if (busy) return;
  $('card').textContent = st.card ? `Card on the reader (${st.reader}).` : `Place your card on the reader (${st.reader || 'no reader'}).`;
  $('card').className = st.card ? 'ok' : 'muted';
}
showCard(); const poll = setInterval(showCard, 1500);
if (q.get('card') === '1') $('card').textContent = 'Card on the reader.';

$('use').onclick = async () => {
  busy = true; clearInterval(poll);
  for (const b of document.querySelectorAll('button')) b.disabled = true;
  $('status').textContent = 'Keep the card on the reader…';
  const { ['req:' + id]: req } = await chrome.storage.session.get('req:' + id);
  const pin = $('pin').value || undefined;
  const r = await native({ op, origin: req.origin, publicKey: req.publicKey, pin });
  if (r && r.need === 'pin') {
    $('pinRow').hidden = false; $('pin').focus();
    $('status').textContent = r.wrong ? 'That PIN was not right. Try again.' : 'The card asks for its PIN.';
    if (r.wrong) $('pin').value = '';
    for (const b of document.querySelectorAll('button')) b.disabled = false;
    return;
  }
  if (r && r.fallback) { $('status').textContent = r.why || 'Handing back to the browser.'; }
  if (r && r.error) {
    // Say why before the site gets its error; closing the window delivers it.
    $('status').textContent = r.error; $('status').className = 'err';
    $('use').hidden = $('other').hidden = true;
    $('cancel').disabled = false; $('cancel').textContent = 'Close';
    $('cancel').onclick = () => finish(r);
    return;
  }
  finish(r);
};
$('pin').onkeydown = e => { if (e.key === 'Enter') $('use').click(); };
$('other').onclick = () => finish({ fallback: true });
$('cancel').onclick = () => finish({ error: 'The user cancelled', name: 'NotAllowedError' });
document.addEventListener('keydown', e => { if (e.key === 'Escape') $('cancel').click(); });
