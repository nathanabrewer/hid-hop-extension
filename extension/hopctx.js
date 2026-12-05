// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// What the phone is told about the focused login field: the message format.
//
// The phone holds the passwords and the dongle types them; this extension only
// says which kind of login field has focus, and on which site. The site is
// never sent as an address. It goes as fingerprints keyed with a secret shared
// only with the paired phone, so the phone recognises the sites it has logins
// for and learns nothing about any other, and nothing in between (the helper,
// the dongle) learns a site at all. Every message carries a counter, a
// timestamp and a MAC, so a recorded one cannot be replayed and one cannot be
// invented without the key.
//
// The same format is implemented in the phone app (VaultKit,
// BrowserContext.swift). Both are checked against one independent test vector.
const HopContext = (() => {
  // 2: the tab token is per tab and origin, and flag 8 exists. The phone
  // relies on both and does not accept version 1.
  const VERSION = 2;
  const SLOTS = 4;
  const CHUNK = 38;             // the dongle relays at most 62 bytes per line
  const enc = new TextEncoder();
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

  async function keys(pairingKey) {
    const base = await crypto.subtle.importKey('raw', pairingKey, 'HKDF', false, ['deriveBits']);
    const derive = async leaf => crypto.subtle.importKey('raw',
      await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('hidhop/ctx/v1/' + leaf) }, base, 256),
      { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return { site: await derive('site'), fp: await derive('fp'), mac: await derive('mac') };
  }

  const hmac = async (key, bytes) => new Uint8Array(await crypto.subtle.sign('HMAC', key, bytes));
  const u32 = v => [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];

  // The names a host is reported under, four at most: the page's own host
  // (with its port when that is not the scheme's own) first, then the host
  // cut to its last four, three and two labels. With a port, the plain host
  // is one of those cuts. Which of them is "the site" depends on the
  // public-suffix list, and that judgement is the phone's: it only accepts a
  // shorter name where the list says every host under it is the same site,
  // and it treats only the first name as "exactly the saved address". An IP
  // address or a single-label name is reported as itself only.
  function candidates(hostname, port) {
    let host = hostname.toLowerCase();
    if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
    while (host.endsWith('.')) host = host.slice(0, -1);
    if (!host) return [];
    const out = [port ? host + ':' + port : host];
    const labels = host.split('.');
    const ipv4 = labels.length === 4 && labels.every(l => /^\d{1,3}$/.test(l) && Number(l) <= 255);
    if (host.includes(':') || labels.length < 2 || ipv4) return out;
    for (const k of [4, 3, 2]) if (k < labels.length || (k === labels.length && port)) out.push(labels.slice(-k).join('.'));
    return out.slice(0, SLOTS);
  }

  // "scheme://name" for each candidate, or [] for anything that is not a web
  // origin (extension pages, sandboxed frames, data: and file: documents).
  // `origin` must be the browser's own word for the frame (sender.origin).
  function sites(origin) {
    let url;
    try { url = new URL(origin); } catch { return []; }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return [];
    return candidates(url.hostname, url.port).map(name => url.protocol.slice(0, -1) + '://' + name);
  }

  // kind: one character (u p n o x h). Returns the message bytes.
  //
  //   version 1 | ts 4 | n 4 | kind 1 | flags 1 | state 1 | element 2 | tab 2 | count 1 | fingerprints | mac 8
  //
  // A focused field always carries four fingerprint slots, the unused ones
  // random, so the message is one size and does not show how many labels the
  // host has. "Focus left" and hello carry none.
  async function encode({ ts, n, kind, flags = 0, state = 0, element = 0, tab = 0, sites: names = [], filler }, k) {
    const body = [VERSION, ...u32(ts), ...u32(n), kind.charCodeAt(0), flags & 255, state & 255,
      (element >>> 8) & 255, element & 255, (tab >>> 8) & 255, tab & 255];
    if (!names.length) {
      body.push(0);
    } else {
      const list = names.slice(0, SLOTS);
      body.push(SLOTS);
      for (const name of list) {
        const digest = (await hmac(k.site, enc.encode(name))).slice(0, 16);
        body.push(...(await hmac(k.fp, new Uint8Array([...u32(ts), ...u32(n), ...digest]))).slice(0, 8));
      }
      const spare = 8 * (SLOTS - list.length);
      body.push(...(filler ? filler.slice(0, spare) : crypto.getRandomValues(new Uint8Array(spare))));
    }
    const mac = (await hmac(k.mac, new Uint8Array(body))).slice(0, 8);
    return new Uint8Array([...body, ...mac]);
  }

  function base64url(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i], b = bytes[i + 1], c = bytes[i + 2];
      out += B64[a >> 2] + B64[((a & 3) << 4) | ((b || 0) >> 4)];
      if (i + 1 < bytes.length) out += B64[((b & 15) << 2) | ((c || 0) >> 6)];
      if (i + 2 < bytes.length) out += B64[c & 63];
    }
    return out;
  }

  // The serial lines for one message. `tag` marks the parts of one message.
  function lines(bytes, tag) {
    const text = base64url(bytes), parts = [];
    for (let i = 0; i < text.length; i += CHUNK) parts.push(text.slice(i, i + CHUNK));
    return parts.map((p, i) => `{"to":"phone","c":"${tag}${i}${parts.length}${p}"}`);
  }

  const tagFor = n => B64[n % 64];

  // The pairing key as the phone types it: 64 hex characters, then 8 that are
  // the start of its SHA-256. Null when it did not arrive intact.
  async function parsePairingText(text) {
    const hex = text.toLowerCase().replace(/\s+/g, '');
    if (!/^[0-9a-f]{72}$/.test(hex)) return null;
    const bytes = Uint8Array.from(hex.match(/../g), h => parseInt(h, 16));
    const key = bytes.slice(0, 32);
    const sum = new Uint8Array(await crypto.subtle.digest('SHA-256', key));
    for (let i = 0; i < 4; i++) if (sum[i] !== bytes[32 + i]) return null;
    return key;
  }

  const toHex = bytes => [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');

  // What the phone types back once it has verified this browser's hello: eight
  // hex characters only a holder of the key can produce. It is how this side
  // learns that the phone kept the pairing, there being no other way for the
  // phone to say anything to the browser. The zero byte keeps it apart from
  // message MACs, whose input always starts with the version.
  async function confirmation(k) {
    return toHex((await hmac(k.mac, new Uint8Array([0, ...enc.encode('paired')]))).slice(0, 4));
  }
  const fromHex = hex => Uint8Array.from(hex.match(/../g) || [], h => parseInt(h, 16));

  return { keys, candidates, sites, encode, lines, tagFor, parsePairingText, confirmation, base64url, toHex, fromHex };
})();

if (typeof module !== 'undefined') module.exports = HopContext;
