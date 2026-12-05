// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

const $ = s => document.getElementById(s);
chrome.runtime.sendMessage({ type: 'hopctx-status' }).then(s => {
  hopRenderStatus($('status'), s);
  $('pair').textContent = s.paired ? 'Pair again or unpair' : 'Pair with my phone';
});
$('pair').onclick = () => chrome.tabs.create({ url: chrome.runtime.getURL('pair.html') });
chrome.storage.local.get({ enabled: true }).then(({ enabled }) => { $('enabled').checked = enabled; });
$('enabled').onchange = () => chrome.storage.local.set({ enabled: $('enabled').checked });
const native = msg => new Promise(resolve => chrome.runtime.sendNativeMessage('com.hidhop.host', msg, r =>
  resolve(chrome.runtime.lastError ? null : r)));
(async () => {
  // The helper's version first: an older helper's status check selects the
  // card, and the card isn't offered through it anyway.
  const helper = await native({ op: 'version' });
  if (!helper) { $('state').textContent = 'The HID-HOP helper for Mac is not installed.'; return; }
  const fit = helperFit(helper.version);
  if (!fit.ok) { $('state').textContent = helperTooOld(helper.version); return; }
  const st = await native({ op: 'status' }) || {};
  let text = !st.reader ? 'No card reader connected.' : st.card ? `${st.reader}: card on the reader.` : `${st.reader}: no card.`;
  if (fit.dev) text += ` A development helper (${helper.version}) is answering, not an installed release.`;
  const host = await chrome.runtime.sendMessage({ type: 'card-waiting' }).catch(() => null);
  if (host) text += ` A request from ${host} is waiting in its own window; until it is answered, other sites get the browser's sign-in.`;
  $('state').textContent = text;
})();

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
