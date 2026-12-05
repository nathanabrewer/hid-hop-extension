// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Which helper this extension offers the card through.
//
// What the extension's windows say about the card path is kept by helper 0.6.0
// and later: the site learns the card's model only if it asks, checking for a
// card leaves the card alone, and tries left are shown before a PIN is typed.
// The extension updates through the browser and the helper through its
// installer, so an older helper can be the one answering for a while after a
// release. The extension asks the helper's version before it sends it anything
// else, and offers the card only through a helper that keeps those promises.
const HELPER_NEEDED = '0.6.0';

// "0.6.0" is a release. "0.6.0-dev" is a development helper (the Python
// helper's software card for tests). Anything else, or no answer, is unknown
// and gets no card.
function helperFit(version) {
  const m = /^(\d{1,4})\.(\d{1,4})\.(\d{1,4})(-dev)?$/.exec(typeof version === 'string' ? version : '');
  if (!m) return { ok: false, dev: false };
  const have = m.slice(1, 4).map(Number), need = HELPER_NEEDED.split('.').map(Number);
  let order = 0;
  for (let i = 0; i < 3 && order === 0; i++) order = have[i] - need[i];
  return { ok: order >= 0, dev: !!m[4] };
}

// What the toolbar popup says about a helper the card isn't offered through.
function helperTooOld(version) {
  const which = typeof version === 'string' && /^[\w.-]{1,32}$/.test(version) ? `is version ${version}` : 'is an older version';
  return `The HID-HOP helper on this Mac ${which}. This extension needs ${HELPER_NEEDED} or later to use your card, ` +
    'so until the helper is updated, sites get the browser\'s own sign-in.';
}
