// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Field guard: says what kind of field has the keyboard focus, and on which
// site, before anything is typed into it. A password typed by hand or by the
// HID-HOP dongle should only ever land in a password field on the site it
// belongs to; a chat box, a search bar or a look-alike page is where a typed
// secret gets published. The page can't hide or restyle the label: it lives in
// a closed shadow root and takes the site name from this frame's own location.
(() => {
  if (window.__hidhopFieldGuard) return;
  window.__hidhopFieldGuard = true;

  const KIND = {
    password:     { label: 'PASSWORD',      color: '#16a34a' },
    'new-password': { label: 'NEW PASSWORD', color: '#0d9488' },
    username:     { label: 'USERNAME',      color: '#2563eb' },
    otp:          { label: 'ONE-TIME CODE', color: '#d97706' },
    other:        { label: 'NOT A LOGIN FIELD', color: '#6b7280' },
    hidden:       { label: 'HIDDEN FIELD: DON\'T TYPE', color: '#dc2626' },
  };
  const NON_TEXT = new Set(['checkbox', 'radio', 'button', 'submit', 'reset', 'image', 'file',
    'hidden', 'range', 'color', 'date', 'datetime-local', 'month', 'week', 'time']);
  const OTP_WORDS = /\b(otp|one[\s_-]?time|2fa|mfa|totp|passcode|verification[\s_-]?code|security[\s_-]?code|auth(entication)?[\s_-]?code|sms[\s_-]?code)\b/i;
  const USER_WORDS = /user(name)?|login|log[\s_-]?in|e-?mail|account|identifier|acct/i;

  const tokens = el => (el.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/);
  // Names are split into words first (otpCode, user_otp, otp1), so a word is
  // matched as a word: "otp" is not found inside "hotpink".
  const hints = el => [el.name, el.id, el.getAttribute('placeholder'), el.getAttribute('aria-label'),
    el.getAttribute('data-testid'), el.labels && [...el.labels].map(l => l.textContent).join(' ')]
    .filter(Boolean).join(' ').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Za-z])(\d)/g, '$1 $2').replace(/[_-]+/g, ' ');

  function passwordFieldsNear(el) {
    const scope = el.form || el.getRootNode();
    return scope.querySelectorAll ? [...scope.querySelectorAll('input[type=password]')] : [];
  }

  function splitOtp(el) {
    // Codes split across 4-8 one-character boxes in the same container.
    if (el.maxLength !== 1) return false;
    const box = el.parentElement && el.parentElement.parentElement || el.parentElement;
    if (!box) return false;
    const singles = [...box.querySelectorAll('input')].filter(i => i.maxLength === 1);
    return singles.length >= 4 && singles.length <= 8;
  }

  function classify(el) {
    if (!el || el.nodeType !== 1) return null;
    if (el.isContentEditable) return 'other';
    if (el.tagName === 'TEXTAREA') return 'other';
    if (el.tagName !== 'INPUT') return null;
    const type = (el.getAttribute('type') || 'text').toLowerCase();
    if (NON_TEXT.has(type)) return null;
    const ac = tokens(el);
    if (ac.includes('one-time-code')) return 'otp';
    if (ac.includes('new-password')) return 'new-password';
    if (ac.includes('current-password')) return 'password';
    if (type === 'password') return passwordFieldsNear(el).length >= 2 ? 'new-password' : 'password';
    if (ac.includes('username') || ac.includes('email') || ac.includes('webauthn')) return 'username';
    const h = hints(el);
    const numeric = el.inputMode === 'numeric' || type === 'tel' || type === 'number' || /\d/.test(el.pattern || '');
    if (splitOtp(el) || (OTP_WORDS.test(h) && (numeric || (el.maxLength >= 4 && el.maxLength <= 8)))) return 'otp';
    if (OTP_WORDS.test(h) && !USER_WORDS.test(h)) return 'otp';
    if (type === 'email') return 'username';
    if (USER_WORDS.test(h) && (passwordFieldsNear(el).length || document.querySelector('input[type=password]'))) return 'username';
    return 'other';
  }

  // A login field the user can't actually see is how clickjacking pages steal fills.
  function visible(el) {
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return false;
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.display === 'none' || parseFloat(cs.opacity) < 0.1) return false;
    for (let a = el.parentElement; a; a = a.parentElement) if (parseFloat(getComputedStyle(a).opacity) < 0.1) return false;
    const cx = Math.min(Math.max(r.left + r.width / 2, 0), innerWidth - 1), cy = Math.min(Math.max(r.top + r.height / 2, 0), innerHeight - 1);
    const root = el.getRootNode();
    const top = (root.elementFromPoint ? root : document).elementFromPoint(cx, cy);
    return !top || top === el || el.contains(top) || top.contains(el) || (el.labels && [...el.labels].some(l => l.contains(top)));
  }

  function siteText() {
    const host = location.hostname || location.protocol.replace(':', '');
    const parts = [host];
    if (location.protocol === 'http:' && !/^(localhost|127\.|\[::1\])/.test(host)) parts.push('NOT SECURE (http)');
    // A login box inside a frame from another site: name both, the page can't fake either.
    const anc = location.ancestorOrigins && location.ancestorOrigins.length ? location.ancestorOrigins[location.ancestorOrigins.length - 1] : null;
    if (anc && new URL(anc).hostname !== host) parts.push('in a frame on ' + new URL(anc).hostname);
    return parts.join(' · ');
  }

  // The label: one closed shadow root, so page CSS and scripts can't reach it.
  const host = document.createElement('hidhop-field-guard');
  const shadow = host.attachShadow({ mode: 'closed' });
  shadow.innerHTML = `<style>
    :host { all: initial; }
    .chip { position: fixed; z-index: 2147483647; pointer-events: none; display: none;
      font: 600 12px/1.2 -apple-system, BlinkMacSystemFont, "Segoe UI", Arial, sans-serif;
      color: #fff; padding: 4px 8px; border-radius: 6px; outline: 1px solid rgba(255,255,255,.55);
      white-space: nowrap; max-width: 90vw; overflow: hidden; text-overflow: ellipsis; letter-spacing: .02em; }
    .chip b { font-weight: 800; }
  </style><div class="chip" part="none"></div>`;
  const chip = shadow.querySelector('.chip');
  let current = null, settings = { enabled: true, showOther: true };

  // Settings come from the extension's service worker: content scripts have
  // no access to the extension's storage.
  try {
    chrome.runtime.sendMessage({ type: 'fieldguard-settings' }, r => { void chrome.runtime.lastError; if (r) settings = r; });
  } catch (e) { /* extension reloaded */ }

  function report(kind) {
    try { chrome.runtime.sendMessage({ type: 'fieldguard', kind, site: location.hostname }); } catch (e) { /* extension reloaded */ }
  }

  // ---- What the paired phone is told (context-bg.js) ----
  //
  // The kind of login field that has focus and the shape of its form. Never a
  // value or a length.
  //   f: 1 the form shows a username field, 2 a password field, 4 a code
  //      field, 8 Enter in the field submits a form, 32 a frame above this
  //      one has another origin, 64 the field is hidden or covered, 128 the
  //      field already has something in it
  //   s: 1 the user clicked or tabbed into the field, 2 a real type=password
  //      input, 8 the browser confirms the whole field can be seen
  //   e: a random number for this element, so the phone can tell the same
  //      field reported again from a different field
  //   c: how many times the field's content has changed
  const CODE = { username: 'u', password: 'p', 'new-password': 'n', otp: 'o' };
  const elementTokens = new WeakMap();
  const directed = new WeakMap();
  const changes = new WeakMap();
  let pointer = { el: null, at: 0 }, tabKey = { at: 0, directed: false };
  let seen = { el: null, visible: false }, observer = null;

  // The element that really has the keyboard, through open shadow roots. A
  // frame or a remembered element is not it.
  function deepActive() {
    let a = document.activeElement;
    while (a && a.shadowRoot && a.shadowRoot.activeElement) a = a.shadowRoot.activeElement;
    return a;
  }

  function framedByAnotherOrigin() {
    if (window.top === window) return false;
    const a = location.ancestorOrigins;
    if (!a || !a.length) return true;
    // self.origin, not location.origin: a blank or srcdoc frame has no
    // location of its own but does have the origin of the page that made it.
    for (let i = 0; i < a.length; i++) if (a[i] !== self.origin) return true;
    return false;
  }

  // The browser's own answer to "can the user see all of this element": it
  // accounts for covering elements that ignore the pointer, off-screen
  // placement and see-through ancestors, which the checks in visible() can
  // be fooled by. It also says no for harmless things, such as a "show
  // password" button drawn over the field's edge, so it is reported as its
  // own fact and is not what marks a field hidden.
  function watch(el) {
    if (seen.el === el) return;
    if (observer) observer.disconnect();
    observer = null;
    seen = { el, visible: false };
    if (!el || typeof IntersectionObserver !== 'function') return;
    try {
      observer = new IntersectionObserver(entries => {
        if (seen.el !== el) return;
        seen.visible = entries[entries.length - 1].isVisible === true;
        reportContext(current);
      }, { threshold: [0, 0.5, 1], trackVisibility: true, delay: 100 });
      observer.observe(el);
    } catch { observer = null; }
  }

  // Enter in this field would sign in: nothing more and nothing else.
  //
  // The phone presses Enter only when told this, and only after it has heard
  // that what it typed is in the field. Enter activates a form's default
  // button, which is its first submit button in document order (one attached
  // from outside with form= counts), so that is the button looked at: it must
  // be enabled and in view, and not say it does something other than sign in.
  // And the form must be a sign-in form with nothing left to fill: every
  // visible control is a username, password or code field with something in
  // it, or a checkbox. A search box, a comment box, a "type DELETE" field or a
  // second password to choose means this is some other form.
  const NOT_SIGN_IN = /\b(delete|remove|deactivate|close|transfer|pay|send|post|publish|resend)\b/i;
  function submits(el) {
    const form = el.form;
    if (!form) return false;
    const controls = [...form.elements].slice(0, 60);
    const isSubmit = c => (c.tagName === 'BUTTON' && (c.getAttribute('type') || 'submit').toLowerCase() === 'submit')
      || (c.tagName === 'INPUT' && (c.type === 'submit' || c.type === 'image'));
    const button = controls.find(isSubmit);
    if (!button || button.disabled || !visible(button)) return false;
    if (NOT_SIGN_IN.test([button.textContent, button.value, button.getAttribute('aria-label')].filter(Boolean).join(' '))) return false;
    for (const c of controls) {
      if (c.tagName === 'BUTTON' || c.tagName === 'FIELDSET' || c.tagName === 'OUTPUT' || c.tagName === 'OBJECT' || c.disabled) continue;
      const type = c.tagName === 'INPUT' ? (c.getAttribute('type') || 'text').toLowerCase() : '';
      if (['hidden', 'checkbox', 'submit', 'image', 'button', 'reset'].includes(type)) continue;
      if (c !== el && !visible(c)) continue;
      const kind = c === el ? classify(el) : classify(c);
      if (kind !== 'username' && kind !== 'password' && kind !== 'otp') return false;
      if (!c.value) return false;
    }
    return true;
  }

  function contextOf(el) {
    if (!el || !el.isConnected) { watch(null); return { k: 'x' }; }
    // A field in a tab or window the user is not looking at has no keyboard,
    // and neither has a field that focus has since left for a frame.
    if (!document.hasFocus() || document.visibilityState !== 'visible' || deepActive() !== el) return { k: 'x' };
    const kind = classify(el);
    if (!CODE[kind]) return { k: 'x' };
    watch(el);
    if (!elementTokens.has(el)) elementTokens.set(el, 1 + Math.floor(Math.random() * 65535));
    let f = 0;
    const scope = el.form || el.getRootNode();
    for (const i of scope.querySelectorAll ? [...scope.querySelectorAll('input')].slice(0, 40) : []) {
      const c = i === el ? kind : classify(i);
      const bit = c === 'username' ? 1 : (c === 'password' || c === 'new-password') ? 2 : c === 'otp' ? 4 : 0;
      if (bit && !(f & bit) && (i === el || visible(i))) f |= bit;
    }
    if (submits(el)) f |= 8;
    if (framedByAnotherOrigin()) f |= 32;
    if (!visible(el)) f |= 64;
    if (el.value) f |= 128;
    let st = 0;
    if (directed.get(el)) st |= 1;
    if (el.tagName === 'INPUT' && el.type === 'password') st |= 2;
    if (seen.el === el && seen.visible) st |= 8;
    return { k: CODE[kind], f, s: st, e: elementTokens.get(el), c: (changes.get(el) || 0) & 0xffff };
  }

  function reportContext(el) {
    try { chrome.runtime.sendMessage({ type: 'hopctx', ...contextOf(el) }); } catch (e) { /* extension reloaded */ }
  }

  // The label can be switched off; what the phone is told does not depend on it.
  function render() {
    draw();
    reportContext(current);
  }

  function draw() {
    const el = current;
    if (!el || !settings.enabled || !el.isConnected || document.activeElement === document.body) { chip.style.display = 'none'; report('none'); return; }
    let kind = classify(el);
    if (!kind) { chip.style.display = 'none'; report('none'); return; }
    if (kind !== 'other' && !visible(el)) kind = 'hidden';
    if (kind === 'other' && !settings.showOther) { chip.style.display = 'none'; report(kind); return; }
    const k = KIND[kind];
    chip.style.background = k.color;
    chip.textContent = '';
    const b = document.createElement('b'); b.textContent = k.label;
    chip.append(b, document.createTextNode('  ' + siteText()));
    if (!host.isConnected) (document.documentElement || document).appendChild(host);
    chip.style.display = 'block';
    const r = el.getBoundingClientRect(), ch = chip.offsetHeight || 22;
    chip.style.left = Math.max(4, Math.min(r.left, innerWidth - chip.offsetWidth - 4)) + 'px';
    // Clear of the field, and with no shadow: the browser counts anything
    // drawn over a field, a soft shadow included, as covering it, and the
    // label must not be what makes a field look covered.
    const gap = 8;
    chip.style.top = (r.top - ch - gap >= 0 ? r.top - ch - gap : Math.min(r.bottom + gap, innerHeight - ch - 4)) + 'px';
    report(kind);
  }

  const target = e => (e.composedPath && e.composedPath()[0]) || e.target;
  addEventListener('focusin', e => {
    if (!e.isTrusted) return;          // a page can dispatch focus events of its own; they move nothing
    current = target(e);
    // Did the user put the focus here? A click on the field or its label, or
    // Tab from a field the user had put it in. Script focus and autofocus
    // leave this unset.
    const now = Date.now();
    directed.set(current, (pointer.el === current && now - pointer.at < 1000) || (tabKey.directed && now - tabKey.at < 1000));
    render();
  }, true);
  addEventListener('pointerdown', e => {
    if (!e.isTrusted) return;
    const t = target(e);
    const label = t && t.closest ? t.closest('label') : null;
    const field = t && t.tagName === 'INPUT' ? t : (label && label.control) || null;
    pointer = { el: field, at: Date.now() };
    if (field && field === current) { directed.set(field, true); reportContext(current); }
  }, true);
  addEventListener('keydown', e => {
    if (e.isTrusted && e.key === 'Tab') tabKey = { at: Date.now(), directed: !!(current && directed.get(current)) };
  }, true);
  addEventListener('pagehide', () => reportContext(null));
  addEventListener('focusout', () => { setTimeout(() => {
    const a = document.activeElement;
    if (!a || a === document.body || a === document.documentElement) { current = null; render(); report('none'); }
  }, 0); }, true);
  addEventListener('blur', () => { chip.style.display = 'none'; report('none'); reportContext(null); });     // focus went to the address bar or another app
  // The field's content changing is news to the phone: it does not type into
  // a field that already has something, and it waits to hear that the first
  // characters of a password landed here before it types the rest.
  addEventListener('input', e => {
    if (!current || target(e) !== current) return;
    changes.set(current, (changes.get(current) || 0) + 1);
    reportContext(current);
  }, true);
  addEventListener('focus', () => { current = document.activeElement; render(); });
  addEventListener('scroll', () => current && render(), true);
  addEventListener('resize', () => current && render());
  // Fields that change type (show-password toggles) or get covered after focus.
  setInterval(() => { if (current && document.hasFocus()) render(); }, 400);
})();
