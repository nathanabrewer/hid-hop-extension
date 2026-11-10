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
  const OTP_WORDS = /\b(otp|one[\s_-]?time|2fa|mfa|totp|passcode|verification[\s_-]?code|security[\s_-]?code|auth(entication)?[\s_-]?code|sms[\s_-]?code)\b|otp|totp/i;
  const USER_WORDS = /user(name)?|login|log[\s_-]?in|e-?mail|account|identifier|acct/i;

  const tokens = el => (el.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/);
  const hints = el => [el.name, el.id, el.getAttribute('placeholder'), el.getAttribute('aria-label'),
    el.getAttribute('data-testid'), el.labels && [...el.labels].map(l => l.textContent).join(' ')]
    .filter(Boolean).join(' ');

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
      color: #fff; padding: 4px 8px; border-radius: 6px; box-shadow: 0 2px 8px rgba(0,0,0,.25);
      white-space: nowrap; max-width: 90vw; overflow: hidden; text-overflow: ellipsis; letter-spacing: .02em; }
    .chip b { font-weight: 800; }
  </style><div class="chip" part="none"></div>`;
  const chip = shadow.querySelector('.chip');
  let current = null, settings = { enabled: true, showOther: true };

  chrome.storage.local.get({ fieldGuard: settings }, r => { settings = r.fieldGuard; });
  chrome.storage.onChanged.addListener(c => { if (c.fieldGuard) { settings = c.fieldGuard.newValue; render(); } });

  function report(kind) {
    try { chrome.runtime.sendMessage({ type: 'fieldguard', kind, site: location.hostname }); } catch (e) { /* extension reloaded */ }
  }

  function render() {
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
    chip.style.top = (r.top - ch - 4 >= 0 ? r.top - ch - 4 : Math.min(r.bottom + 4, innerHeight - ch - 4)) + 'px';
    report(kind);
  }

  const target = e => (e.composedPath && e.composedPath()[0]) || e.target;
  addEventListener('focusin', e => { current = target(e); render(); }, true);
  addEventListener('focusout', () => { setTimeout(() => {
    const a = document.activeElement;
    if (!a || a === document.body || a === document.documentElement) { current = null; render(); report('none'); }
  }, 0); }, true);
  addEventListener('blur', () => { chip.style.display = 'none'; report('none'); });     // focus went to the address bar or another app
  addEventListener('focus', () => { current = document.activeElement; render(); });
  addEventListener('scroll', () => current && render(), true);
  addEventListener('resize', () => current && render());
  // Fields that change type (show-password toggles) or get covered after focus.
  setInterval(() => { if (current && document.hasFocus()) render(); }, 500);
})();
