const $ = s => document.getElementById(s);
chrome.runtime.sendMessage({ type: 'hopctx-status' }).then(s => {
  $('phone').textContent = !s.paired ? 'Not paired. Pair to have your phone offer the right login when a login field has focus.'
    : s.helper === 'missing' ? 'Paired, but the helper is not installed.'
    : s.dongle === 'ok' || s.dongle === 'unknown' ? 'Paired. Login fields on sites in your vault are offered on your phone.'
    : `Paired, but the dongle was not reached (${s.dongle}).`;
  $('pair').textContent = s.paired ? 'Pair again or unpair' : 'Pair with my phone';
});
$('pair').onclick = () => chrome.tabs.create({ url: chrome.runtime.getURL('pair.html') });
chrome.storage.local.get({ enabled: true }).then(({ enabled }) => { $('enabled').checked = enabled; });
$('enabled').onchange = () => chrome.storage.local.set({ enabled: $('enabled').checked });
chrome.runtime.sendNativeMessage('com.hidhop.cryptnox', { op: 'status' }, st => {
  if (chrome.runtime.lastError) { $('state').textContent = 'Helper not installed: run scripts/install_native_host.sh'; return; }
  $('state').textContent = !st.reader ? 'No card reader connected.' : st.card ? `${st.reader}: card on the reader.` : `${st.reader}: no card.`;
});

// Per-site: allow security keys where the site asked for built-in passkeys only.
chrome.tabs.query({ active: true, currentWindow: true }).then(async ([tab]) => {
  let origin = ''; try { origin = new URL(tab.url).origin; } catch {}
  const site = origin ? await chrome.runtime.sendMessage({ type: 'site-of', origin }) : '';
  if (!site || !/^https?:/.test(origin)) { $('siteTitle').textContent = 'This page'; $('allowKeys').disabled = true; return; }
  $('siteTitle').textContent = site;
  const { keySites } = await chrome.storage.local.get({ keySites: [] });
  $('allowKeys').checked = keySites.includes(site);
  $('allowKeys').onchange = async () => {
    const { keySites } = await chrome.storage.local.get({ keySites: [] });
    const next = keySites.filter(s => s !== site);
    if ($('allowKeys').checked) next.push(site);
    await chrome.storage.local.set({ keySites: next });
  };
  const asked = (await chrome.storage.session.get('asked:' + site))['asked:' + site];
  if (asked) {
    const limits = [];
    if (asked.attachment === 'platform') limits.push('built-in passkeys only');
    if (asked.hints && asked.hints.includes('client-device')) limits.push('hint: this device');
    if ((asked.transports || []).some(t => t && t.every(x => x === 'internal' || x === 'hybrid'))) limits.push('its saved passkey is marked built-in');
    $('asked').textContent = `Last ${asked.op === 'create' ? 'passkey setup' : 'sign-in'} here asked for: ` +
      (limits.length ? limits.join(', ') : 'any authenticator') + (asked.userVerification ? ` · verification ${asked.userVerification}` : '') + '.';
  }
});
