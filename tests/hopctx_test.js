// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Unit test of the message format (extension/hopctx.js) against a vector
// computed independently in Python (hid-hop-ios VaultKit, make_fixtures.py).
// The phone app's tests check the same bytes.
//
//     node tests/hopctx_test.js
const assert = require('assert');
const H = require('../extension/hopctx.js');

(async () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i);
  const k = await H.keys(key);
  const sites = H.sites('https://login.example.co.uk');
  assert.deepStrictEqual(sites, ['https://login.example.co.uk', 'https://example.co.uk', 'https://co.uk']);
  const filler = Uint8Array.from({ length: 8 }, (_, i) => 0xa0 + i);
  const bytes = await H.encode({ ts: 1794650000, n: 1042, kind: 'p', flags: 3, state: 3, element: 0x9c1f, tab: 0x51a7, sites, filler }, k);
  assert.strictEqual(H.toHex(bytes),
    '026af82f90000004127003039c1f51a704836e1ebbba42d19d354feab089b799656dd73f17f7870cf3a0a1a2a3a4a5a6a7d04496bc770dbffd');

  // Lines: what the dongle will relay, 62 bytes at most, in the one allowed shape.
  const lines = H.lines(bytes, H.tagFor(1042));
  assert.strictEqual(lines.length, 2);
  for (const l of lines) {
    assert.ok(Buffer.byteLength(l) <= 62, l);
    assert.match(l, /^\{"to":"phone","c":"[A-Za-z0-9_-]{3,41}"\}$/);
  }
  const joined = lines.map(l => JSON.parse(l).c.slice(3)).join('');
  assert.strictEqual(Buffer.from(joined, 'base64url').toString('hex'), H.toHex(bytes));

  // Every focus message is one size, whatever the host; unused slots are random.
  const short = await H.encode({ ts: 1, n: 1, kind: 'p', sites: ['https://a.com'] }, k);
  const short2 = await H.encode({ ts: 1, n: 1, kind: 'p', sites: ['https://a.com'] }, k);
  assert.strictEqual(short.length, 57);
  assert.strictEqual(H.toHex(short.slice(17, 25)), H.toHex(short2.slice(17, 25)));
  assert.notStrictEqual(H.toHex(short.slice(25, 49)), H.toHex(short2.slice(25, 49)));
  assert.strictEqual(H.lines(short, 'a').length, 2);
  assert.strictEqual((await H.encode({ ts: 1, n: 1, kind: 'x' }, k)).length, 25);
  assert.strictEqual(H.lines(await H.encode({ ts: 1, n: 1, kind: 'x' }, k), 'a').length, 1);

  // The same site never looks the same twice.
  const again = await H.encode({ ts: 1794650000, n: 1043, kind: 'p', flags: 3, element: 0x9c1f, sites }, k);
  assert.notStrictEqual(H.toHex(bytes.slice(17, 25)), H.toHex(again.slice(17, 25)));

  // Names a host is reported under.
  assert.deepStrictEqual(H.candidates('github.com'), ['github.com']);
  assert.deepStrictEqual(H.candidates('Gist.GitHub.com.'), ['gist.github.com', 'github.com']);
  assert.deepStrictEqual(H.candidates('a.b.c.d.example.co.uk'), ['a.b.c.d.example.co.uk', 'd.example.co.uk', 'example.co.uk', 'co.uk']);
  assert.deepStrictEqual(H.candidates('192.168.1.10'), ['192.168.1.10']);
  assert.deepStrictEqual(H.candidates('[::1]'), ['::1']);
  assert.deepStrictEqual(H.candidates('[::1]', '3000'), ['::1:3000']);
  assert.deepStrictEqual(H.candidates('localhost'), ['localhost']);
  // A port that is not the scheme's own is part of the page's own name, and
  // the plain host is then reported as a site-level name.
  assert.deepStrictEqual(H.sites('http://localhost:3000'), ['http://localhost:3000']);
  assert.deepStrictEqual(H.sites('https://example.com:8443'), ['https://example.com:8443', 'https://example.com']);
  assert.deepStrictEqual(H.sites('https://example.com:443'), ['https://example.com']);
  assert.deepStrictEqual(H.sites('https://a.b.example.com:8443'),
    ['https://a.b.example.com:8443', 'https://a.b.example.com', 'https://b.example.com', 'https://example.com']);
  assert.strictEqual(H.sites('https://a.b.c.d.example.com:8443').length, 4);
  // Not web origins: nothing to report.
  for (const o of ['null', '', 'chrome-extension://abc', 'file://', 'data:text/html,x', 'about:blank']) assert.deepStrictEqual(H.sites(o), [], o);

  // What the phone types back at pairing (independent vector).
  assert.strictEqual(await H.confirmation(k), 'ae3d93d1');

  // Pairing key text.
  const text = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f630dcd29';
  assert.strictEqual(H.toHex(await H.parsePairingText(text)), H.toHex(key));
  assert.strictEqual(H.toHex(await H.parsePairingText(text.toUpperCase())), H.toHex(key));
  assert.strictEqual(await H.parsePairingText(text.slice(0, -1) + '8'), null);
  assert.strictEqual(await H.parsePairingText(text.slice(0, -2)), null);
  assert.strictEqual(await H.parsePairingText(text.replace('a', 'q')), null);
  console.log('hopctx: all checks passed');
})().catch(e => { console.error(e); process.exit(1); });
