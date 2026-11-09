# Password managers and passkey extensions: how they hook WebAuthn, and how we coexist

Researched 2026-11-09 against the current Chrome Web Store builds. Each CRX was
downloaded into `/tmp/pm-crx/<name>/`, unzipped and read statically; none was
executed or installed. Each mechanism was then rebuilt as a small simulation
script (below). Those scripts were run in headless Chromium with a CDP virtual
authenticator, a stub for the card ("Use another method" every time), and our
`extension/inject.js`, in both load orders.

Evidence labels: **source** = read in the shipped extension code (file path
inside the CRX, version given); **docs** = vendor or press documentation;
**inferred** = our reasoning, not seen directly; **simulated** = reproduced
in the harness.

Load order between extensions is not something we control. Chrome runs the
static `content_scripts` of different extensions in extension load order, which
users cannot see or choose, and runs `scripting.registerContentScripts`
scripts according to registration. Treat "before us" and "after us" as equally
likely for every MAIN-world document_start script (inferred).

## Summary table

| Extension (version) | Intercepts passkeys in page? | How it gets in / when | What it hooks | How it falls back to the browser | Current inject.js | With proposed fix |
|---|---|---|---|---|---|---|
| 1Password (8.12.44) | Yes | static MAIN content script, document_start, all_frames | **Non-configurable accessors** for `create`/`get` on the container *instance*, plus `PublicKeyCredential.isConditionalMediationAvailable`/`isUserVerifyingPlatformAuthenticatorAvailable`/`getClientCapabilities` | Calls `navigator.credentials.create/get.bind(navigator.credentials)`, captured at load | OK in both orders. If Bitwarden-style code assigns after us, 1Password gets skipped | OK; 1Password keeps its "protected" behaviour |
| Bitwarden (2026.10.2) | Yes | `scripting.registerContentScripts` world MAIN, document_start, allFrames, https + localhost (+ `executeScript` into open tabs) | Plain assignment `navigator.credentials.create/get = fn` (own data property on the instance) | Calls `navigator.credentials.X.bind(navigator.credentials)`, captured at load | OK in both orders | OK |
| Proton Pass (1.43.0) | Yes | static MAIN content script, document_start, top frame only | Plain assignment on the instance, plus plain assignment of the 2 PKC statics | Calls `i.create.bind(navigator.credentials)`, captured at load | OK (same as Bitwarden) | OK |
| LastPass (4.157.0) | Yes | `registerContentScripts` world MAIN, document_start, allFrames, https | Plain assignment on the instance, plus the PKC statics forced to `true` | Calls `window.__nativeCredentialsCreate/Get`, a page-visible global bound at load. Resolves `null` on cancel | OK (same as Bitwarden) | OK |
| Sticky Password (8.9.11) | Yes | ISOLATED content script appends `<script src=…spWebAuthnPageScript.js>`, which runs late | Plain assignment (Bitwarden-derived code) | Calls `navigatorCredentials.X`, bound at load | OK (same as Bitwarden) | OK |
| Zoho Vault (6.10.1) | Yes | static MAIN content script, document_start, top frame | Plain assignment | Calls `originalCredentials.X.apply(this, arguments)`, bound at load | OK (same as Bitwarden) | OK |
| Dashlane (6.2646.1) | Yes | static MAIN content script, document_start, all_frames, https | **`CredentialsContainer.prototype` create/get** replaced via `defineProperty({value: new Proxy(orig,{apply})})`. Also `PublicKeyCredential[Symbol.hasInstance]` and the 3 PKC statics | `Reflect.apply(original, thisArg, args)`, which forwards the caller's `this` | OK in both orders. A page that calls `CredentialsContainer.prototype.get.call(navigator.credentials)` gets **Illegal invocation** | OK |
| NordPass (7.12.16) | Yes | static MAIN content script, document_start, all_frames | Assignment `CredentialsContainer.prototype.create/get = new Proxy(orig,{apply})`. `isUVPAA` forced to `true` | `e.apply(t, n)`, which forwards the caller's `this` | OK (same as Dashlane) | OK |
| Keeper (18.2.0) | Yes | static MAIN content script, document_start, all_frames, `<all_urls>` | `CredentialsContainer.prototype.create.bind(navigator.credentials)`, then plain assignment on the instance. `isUVPAA` forced to `true`. Deletes `options.signal` while prompting | Calls the bound prototype method | **BREAKS when Keeper loads after us:** it binds the native method to our Proxy, so "another method" throws `TypeError: Illegal invocation` (simulated) | OK |
| Enpass (6.11.18) | Yes | static MAIN content script, document_start, all_frames | `CredentialsContainer.prototype.X.bind(navigator.credentials)`, then **plain assignment to the prototype**. PKC statics wrapped | Calls the bound prototype method | **BREAKS when Enpass loads after us:** same Illegal invocation (simulated) | OK |
| RoboForm (10.0.2.0) | Yes | static MAIN content script, document_start, all_frames, match_about_blank | **Own data property `credentials` on the `navigator` instance** (writable, configurable): a plain object with the old container's prototype. Also defines the PKC statics and the `parse*FromJSON` helpers | `b.get(a)`/`b.create(a)` on the object `navigator.credentials` returned at load | **BREAKS when RoboForm loads before us:** its own property hides our `Navigator.prototype` getter, so the card is never offered (simulated). After us: RoboForm prompts first, then us | OK in both orders (card first) |
| KeePassXC-Browser (1.10.4.1) | Yes, if passkeys are enabled in its settings | ISOLATED document_start script waits for 2 `runtime.sendMessage` round-trips, then appends `<script src=…/content/passkeys.js>`. This runs late | **Own `navigator.credentials` data property, non-writable and NON-configurable**: a plain object with no prototype, no `preventSilentAccess`. PKC statics are non-configurable too | Calls `originalCredentials.create/get(options)` as a method of whatever it replaced | Usual order (it runs after us): KeePassXC prompts first, then the card, then the browser (works). If it ever ran first, the card would be bypassed, and that cannot be fixed | Same; the "it runs first" case cannot be fixed |
| Apple iCloud Passwords (3.4.0) | **No** | — | Nothing. Only reads `autocomplete="… webauthn"` tokens | — | No conflict | — |
| Strongbox AutoFill (1.2.5) | **No** | — | Nothing (passkeys go through macOS system AutoFill) | — | No conflict | — |
| Norton Password Manager (8.3.1), Kaspersky Password Manager (11.0.43), Avira Password Manager (2.21) | **No** | — | Nothing | — | No conflict | — |
| Google Password Manager | **Not an extension** | Built into Chrome. Passkeys are handled by the browser's own WebAuthn UI in the browser process | — | — | Nothing on the page to collide with. It is what our "native" fallback reaches | — |
| Microsoft Edge wallet / password manager | **Not an extension** | Built into Edge (browser process) | — | — | No conflict | — |
| Microsoft Autofill (Chrome extension) | Retired | Retired 14 Dec 2024. The Web Store CRX endpoint returns 0 bytes. It handled passwords only, never passkeys (docs) | — | — | n/a | — |

Mechanisms found (each has a simulation snippet below):

1. **Non-configurable accessors on the container instance** (1Password).
2. **Bound instance methods plus plain assignment on the instance** (Bitwarden, Proton Pass, LastPass, Sticky Password, Zoho Vault).
3. **Prototype method wrapped in a Proxy that forwards the caller's `this`** (Dashlane via `defineProperty`, NordPass via assignment).
4. **Prototype method bound to `navigator.credentials` at load, then assigned on the instance or the prototype** (Keeper, Enpass). This is the mechanism that breaks our current Proxy.
5. **Own `navigator.credentials` property on the navigator instance**: configurable (RoboForm) or non-configurable (KeePassXC-Browser).
6. **`PublicKeyCredential` statics overridden.** Almost every manager forces `isUserVerifyingPlatformAuthenticatorAvailable` (and often `isConditionalMediationAvailable`) to `true`. 1Password and KeePassXC make them non-configurable. We do not touch these, so there is no conflict. Do not plan to override them: on 1Password/KeePassXC pages it would silently fail or throw.

## What breaks our current approach, and why

* **Keeper or Enpass loading after us.** Each runs
  `CredentialsContainer.prototype.create.bind(navigator.credentials)`. Once our
  getter is installed, `navigator.credentials` is our Proxy. A Proxy is not a
  platform object, so when they fall back, the native method rejects with
  `TypeError: Failed to execute 'create' on 'CredentialsContainer': Illegal invocation`.
  Flow: card, then Keeper/Enpass, then the error. The site gets an exception
  instead of the browser dialog (simulated: `US -> keeper`, `US -> enpass`,
  `US -> keeper -> dashlane`, `US -> enpass -> nordpass`).
* **RoboForm loading before us.** RoboForm defines an own `credentials` property
  on the `navigator` object, which takes precedence over our
  `Navigator.prototype` getter. The page never sees our view, so the card is
  never offered. In this order our script also reads RoboForm's plain object as
  `creds`, so a call like `native.create.call(creds)` would throw Illegal
  invocation (simulated: `roboform -> US`, `roboform -> US -> keepassxc`).
* **Page code that calls prototype methods directly**, e.g.
  `CredentialsContainer.prototype.get.call(navigator.credentials, …)` (some
  polyfills and wrappers do this), gets Illegal invocation even with no
  password manager installed. The same applies to Dashlane/NordPass wrappers
  that forward `this` (simulated: `proto-call US`).
* **Our `set` trap changes other managers' behaviour (not a crash).** We keep
  assignments in `assigned` instead of letting them reach the container, so a
  later Bitwarden-style assignment replaces 1Password in the chain. Without
  us, 1Password's guarded setter would refuse it and 1Password would stay in
  charge (simulated: `onepassword -> US -> bitwarden` gives card, then
  bitwarden; 1Password never runs).
* **KeePassXC-Browser running before us** cannot be fixed: it makes
  `navigator.credentials` non-configurable. In practice it runs after us,
  because it waits on async messages and then loads an external script; in
  that order it hands off to us correctly.

Loops: none were seen in any order. Every manager's fallback calls a function
it captured at load time; none calls `navigator.credentials.X` again. Our
`offered` WeakSet sends a request straight to the browser when it comes back
to us. That covers the managers that captured *our* wrapper
(Bitwarden/Proton/LastPass/Sticky/Zoho/1Password/RoboForm/KeePassXC after
us).

## Concrete changes for inject.js

Verified: the harness ran all 25 scenarios against a patched copy
(`/tmp/pm-sim/inject-fixed.js`, diff below). Every scenario ends in the
browser's own WebAuthn with no error, and the card is offered in every one
except "KeePassXC first", which cannot be fixed. RoboForm or KeePassXC loading
*after* us still prompts before the card, because they replace
`navigator.credentials` on top of us; that is acceptable. Nothing in the repo
was changed.

1. **Read the real container through the browser's own getter**:
   `Object.getOwnPropertyDescriptor(Navigator.prototype,'credentials').get.call(navigator)`.
   Use it (`real`) for every native call. Keep `under = navigator.credentials`
   (possibly RoboForm's object) as the "what the page would have had" layer
   for "Use another method".
2. **Shim `CredentialsContainer.prototype.{create,get,store,preventSilentAccess}`**
   so a call whose `this` is our view gets `real` as `this`. Keep the property
   attributes. This fixes Keeper/Enpass binding to our Proxy, Dashlane/NordPass
   forwarding the page's `this`, and pages calling prototype methods directly.
   Capture `native` *before* installing the shim.
3. **Drop `assigned`; let the Proxy `set` trap forward to the underlying
   object** (`Reflect.set(target, prop, value, target)`). Then fall back with
   `Reflect.get(under, kind, under).call(under, options)`. Without the extra
   state the behaviour matches the no-extension case: 1Password's guarded
   setter keeps working, and Bitwarden's "restore on destroy" puts our wrapper
   back as expected.
4. **Also install our getter on the `navigator` instance when an own
   `credentials` property is already there and configurable** (RoboForm
   loaded first). Make the Proxy target `under`, so RoboForm stays reachable
   as "another method".
5. Keep: no changes to `PublicKeyCredential` statics; conditional mediation
   is passed straight down; `offered` handles re-entry.
6. Optional: if `navigator` has a non-configurable own `credentials`
   (KeePassXC got there first), log it once. Nothing else can be done.
7. Add the simulation snippets below to the Playwright test (`?pm=` pages or
   `add_init_script` before/after the extension). The current `?pm=1`/`?pm=2`
   simulations do not cover mechanisms 3–5. Also note that `?pm=2` calls
   `P[r].call(this, o)`, but real 1Password calls bound references captured
   at load.

```diff
@@ -5,15 +5,16 @@
 // This script only translates. It never decides the origin: bridge.js passes
 // the request to the extension, which uses Chrome's sender.origin.
 (() => {
-  const creds = navigator.credentials;
-  if (!creds || !window.PublicKeyCredential || creds.__cryptnox) return;
-  // The browser's own implementation; used for requests that come back to us
-  // after another wrapper passed on them.
-  const native = { create: CredentialsContainer.prototype.create, get: CredentialsContainer.prototype.get };
-  // Functions a page or extension assigned to navigator.credentials.create/get
-  // after us; they become the fallback under the card.
-  const assigned = {};
-
+  // The platform container, read through the browser's own getter so an own
+  // `navigator.credentials` installed by another extension cannot hide it.
+  const navDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'credentials');
+  const real = navDesc && navDesc.get ? navDesc.get.call(navigator) : navigator.credentials;
+  // What the page would see without us: the platform container, or an
+  // object another extension already put on the navigator instance.
+  const under = navigator.credentials;
+  if (!real || !under || !window.PublicKeyCredential || under.__cryptnox) return;
+  const proto = CredentialsContainer.prototype;
+  const native = { create: proto.create, get: proto.get };
   const u8 = x => x instanceof ArrayBuffer ? new Uint8Array(x) : new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
   const b64u = x => { let s = ''; for (const c of u8(x)) s += String.fromCharCode(c); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
   const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(-s.length & 3)), c => c.charCodeAt(0)).buffer;
@@ -105,15 +106,14 @@
   for (const kind of ['create', 'get']) {
     wrappers[kind] = { async [kind](options) {
       const k = challengeKey(options);
-      if (k && offered.has(k)) return native[kind].call(creds, options);
+      if (k && offered.has(k)) return native[kind].call(real, options);
       const mine = await route(kind, options);
       if (mine) return mine;
       if (k) offered.add(k);
       // "Use another method": whatever is underneath, which may be a
       // password manager's handler (1Password defines create/get on the
       // container as non-configurable accessors) or the browser's own.
-      if (assigned[kind]) return assigned[kind].call(view, options);
-      return Reflect.get(creds, kind, creds).call(creds, options);
+      return Reflect.get(under, kind, under).call(under, options);
     } }[kind];
   }
 
@@ -121,23 +121,30 @@
   // or after this script, sometimes non-configurably. Rather than fight over
   // those properties, the page gets a view of the container whose create/get
   // are ours; everything else passes through to the real one.
-  view = new Proxy(creds, {
+  view = new Proxy(under, {
     get(target, prop) {
       if (prop === 'create' || prop === 'get') return wrappers[prop];
       if (prop === '__cryptnox') return true;
       const v = Reflect.get(target, prop, target);
       return typeof v === 'function' ? v.bind(target) : v;
     },
-    set(target, prop, value) {
-      if ((prop === 'create' || prop === 'get') && typeof value === 'function') {
-        if (value !== wrappers[prop]) assigned[prop] = value;
-        return true;
-      }
-      return Reflect.set(target, prop, value, target);
-    },
+    // Assignments land on the underlying object, exactly as without us, so a
+    // later wrapper (or a setter another extension guards) behaves as usual and
+    // becomes the "another method" fallback.
+    set(target, prop, value) { return Reflect.set(target, prop, value, target); },
   });
-  const nav = Object.getOwnPropertyDescriptor(Navigator.prototype, 'credentials');
-  Object.defineProperty(Navigator.prototype, 'credentials', {
-    configurable: true, enumerable: nav ? nav.enumerable : true, get() { return view; },
-  });
+  // Other extensions bind CredentialsContainer.prototype methods to whatever
+  // navigator.credentials is when they load. That may be this view, which is
+  // not a platform object, so map it back to the real container.
+  for (const m of ['create', 'get', 'store', 'preventSilentAccess']) {
+    const orig = proto[m];
+    if (typeof orig !== 'function') continue;
+    const shim = { [m](...args) { return orig.apply(this === view ? real : this, args); } }[m];
+    try { Object.defineProperty(proto, m, { ...Object.getOwnPropertyDescriptor(proto, m), value: shim }); } catch {}
+  }
+  const getter = { configurable: true, enumerable: navDesc ? navDesc.enumerable : true, get() { return view; } };
+  Object.defineProperty(Navigator.prototype, 'credentials', getter);
+  // An own property on the navigator instance shadows the prototype getter.
+  const own = Object.getOwnPropertyDescriptor(navigator, 'credentials');
+  if (own && own.configurable) Object.defineProperty(navigator, 'credentials', getter);
 })();
```

## Per-extension details

### 1Password 8.12.44.33
* **Hooks passkeys:** yes (source: `inline/injected/webauthn-listeners.js`,
  MAIN, document_start, all_frames, https + localhost; the ISOLATED
  `inline/injected/webauthn.js` is its messenger).
* **Mechanism (source):** at load, `d = new h(window)` keeps
  `browserCreateRef: navigator.credentials.create.bind(navigator.credentials)`
  (and the same for get). Then `Q()` runs, for each of
  `navigator.credentials.create/get` and
  `PublicKeyCredential.isConditionalMediationAvailable`/`isUserVerifyingPlatformAuthenticatorAvailable`/`getClientCapabilities`:
  `Object.defineProperty(parent, name, {configurable:false, enumerable:true, get(){return o()?n:this["_"+r]??n}, set(i){ if(o()){console.warn(...);return} this["_"+r]=i }})`.
  `o()` is "save passkeys" / "fill passkeys" enabled. When enabled, assignments
  are refused with a console warning. When disabled, they are stored as
  `_create`/`_get`. The getter still returns 1Password's own handler unless
  `_create` exists, and that handler forwards to the browser.
  This is where the `_create`/`_get` we saw come from: Bitwarden-style code
  assigning after 1Password.
* **Fallback (source):** `reason === "user-cancelled"` resolves `null`.
  `fallback-requested`/`internal-error`/`invalid-request` and "no receiving end"
  call `d.credentials.create(e)`, i.e. the bound reference captured at load.
  For conditional get with fallback-requested it deletes `mediation` and calls
  the bound get.
* **Risk to us:** after us, `parentRef` is our Proxy. `defineProperty` has no
  trap, so it lands on the real container, which is harmless because our `get`
  trap still answers. Its bound refs point at our wrapper and `offered` stops
  the re-entry. Before us, our fallback reads the accessor and reaches
  1Password. The only problem is item 4 above (our `set` trap hides
  1Password behind later assigners).

### Bitwarden 2026.10.2 (open source, bitwarden/clients `apps/browser/src/autofill/fido2/content/`)
* **Hooks passkeys:** yes, when the passkey setting is on (source:
  `background.js` registers `{id:"fido2-page-script-registration", js:["content/fido2-page-script.js"], world:"MAIN"}`
  with `matches:["https://*/*","http://localhost/*"], excludeMatches:["https://*/*.xml*"], allFrames:true, runAt:"document_start"`
  via `chrome.scripting.registerContentScripts`, and injects into open tabs
  with `scripting.executeScript` world MAIN).
* **Mechanism (source, `content/fido2-page-script.js` L1199–1250):**
  `browserCredentials = { create: navigator.credentials.create.bind(navigator.credentials), get: … }`,
  then `navigator.credentials.create = createWebAuthnCredential; navigator.credentials.get = getWebAuthnCredential;`.
  If the browser has no PublicKeyCredential it polyfills `navigator.credentials`
  (never the case in Chrome). If isUVPAA is false it assigns
  `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Promise.resolve(true)`.
  It skips sandboxed iframes and non-HTML documents.
* **Fallback (source, L1277–1283, L1348–1354):** only when
  `error.fallbackRequested`. It waits for window focus, then calls
  `browserCredentials.create/get(options)`. On teardown (`destroy`, L1426–1430)
  it assigns `browserCredentials.*` back.
* **Risk to us:** none. When it runs after us, its bound "original" is our
  wrapper and `offered` sends the re-entry to the browser. Its assignment goes
  through our `set` trap.

### Proton Pass 1.43.0 (open source, ProtonMail/WebClients `applications/pass-extension`)
* **Hooks passkeys:** yes (source: `webauthn.js`, MAIN, document_start,
  **top frame only**, http+https).
* **Mechanism (source):** `i = navigator.credentials;
  u = i.create.bind(navigator.credentials); E = i.get.bind(…)`, then
  `i.create = …; i.get = …` (plain assignment; in Firefox it uses
  `exportFunction`). It also assigns `PublicKeyCredential.isConditionalMediationAvailable`
  and `isUserVerifyingPlatformAuthenticatorAvailable` (each ORs Pass's answer
  with the original).
* **Fallback (source):** when there is no `publicKey`, the bridge is
  disconnected, `intercept:false` (the user cancelled the intercept), or
  BridgeTimeout/BridgeDisconnected, it calls the bound `u(e)`/`E(e)`.
  BridgeAbort and other errors reject with NotAllowedError.
* **Risk to us:** none (same as Bitwarden).

### LastPass 4.157.0
* **Hooks passkeys:** yes (source: `background-redux-new.js`
  `registerContentScripts([{id:"credentialsLibrary", world:"MAIN", matches:["https://*/*"], excludeMatches:[lastpass.com], js:["web-client-credentials-overrides.js"], runAt:"document_start", allFrames:true}, …])`).
* **Mechanism (source, `web-client-credentials-overrides.js`):**
  `window.__nativeCredentialsCreate ||= navigator.credentials.create.bind(navigator.credentials)`
  (and the same for Get; these are **page-visible globals**), then
  `navigator.credentials.create = t => new Promise(…)` (arrow functions, plain
  assignment). It saves the PKC statics on `window.__isConditionalMediationAvailable`/`__isUserVerifyingPlatformAuthenticatorAvailable`
  and forces both to `() => Promise.resolve(true)`.
* **Fallback (source):** restores the two PKC statics, then
  `window.__nativeCredentialsCreate(t)`. A cancel or abort with
  `cancelWithoutNative` **resolves `null`** (it does not throw).
* **Risk to us:** none. Because of `||=`, a second copy in the same frame
  keeps the first original.

### Sticky Password 8.9.11
* **Hooks passkeys:** yes (source: `spWebAuthnContent.js` L302–311, an
  ISOLATED document_start content script, calls
  `HTMLTools.InjectPageScriptForDocument` → `<script src="/spWebAuthnPageScript.js">`.
  As an injected external script it runs **later** than document_start
  MAIN scripts; inferred).
* **Mechanism (source, `spWebAuthnPageScript.js` L506–511):** a Bitwarden-derived
  copy: `navigatorCredentials = {create: navigator.credentials.create.bind(navigator.credentials), …}`,
  then plain assignment.
* **Fallback (source, L519/540/551/632):** `navigatorCredentials.create/get(options)`.
* **Risk to us:** none.

### Zoho Vault 6.10.1
* **Hooks passkeys:** yes (source: `js/content_scripts/passkey_main.out.js`,
  MAIN, document_start, top frame).
* **Mechanism (source, L474–480):** `originalCredentials = {create: navigator.credentials.create.bind(navigator.credentials), …}`,
  then `window.navigator.credentials.create = createPasskey` (plain assignment).
* **Fallback (source, L511–534, L644–666):** `originalCredentials.create.apply(this, arguments)`.
  The binding makes the `this` irrelevant.
* **Risk to us:** none.

### Dashlane 6.2646.1
* **Hooks passkeys:** yes (source: `content/pageScripts/dashlane-webauthn-page-script.js`,
  static MAIN content script, document_start, all_frames, https).
* **Mechanism (source):** `s(e=Object.getPrototypeOf(window.navigator.credentials)??window.navigator.credentials,"get",…)`,
  where `s(obj,key,fn)` is `Object.defineProperty(obj, key, {value: new Proxy(obj[key], {apply:(orig,thisArg,args)=>fn({original:orig,thisArg,apply:Reflect.apply},...args)})})`.
  So it wraps **`CredentialsContainer.prototype.get/create`**; attributes stay
  writable and configurable. It also wraps `PublicKeyCredential[Symbol.hasInstance]`,
  `AuthenticatorAssertionResponse[Symbol.hasInstance]` and
  `AuthenticatorAttestationResponse[Symbol.hasInstance]` with **async**
  functions. They return a Promise, which is always truthy, so on Dashlane
  pages `anything instanceof PublicKeyCredential` is `true`. It also wraps
  `isConditionalMediationAvailable`, `getClientCapabilities` and
  `isUserVerifyingPlatformAuthenticatorAvailable`.
* **Fallback (source):** `status === "useFallback"` (for conditional get with
  reason `otherAuthenticator` it also deletes `mediation`) calls
  `Reflect.apply(original, thisArg, [options])`, using **the caller's `this`**.
* **Risk to us:** low. `Object.getPrototypeOf(ourProxy)` correctly gives
  `CredentialsContainer.prototype`. We always call it with `this` set to the
  real container. If it loads before us, our captured `native` *is* Dashlane's
  wrapper. Then a request that comes back to us still goes through Dashlane
  once more before reaching the browser (seen as `card>bitwarden>dashlane`).
  That is harmless. A page that calls prototype methods with
  `this = navigator.credentials` hits Illegal invocation until the prototype
  shim (change 2) is in place.

### NordPass 7.12.16
* **Hooks passkeys:** yes (source: `js/passkeys.js`, static MAIN, document_start,
  all_frames, http+https).
* **Mechanism (source):** `` `credentials` in navigator && (PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Promise.resolve(!0), CredentialsContainer.prototype.create = new Proxy(CredentialsContainer.prototype.create, {async apply(e,t,n){…}}), CredentialsContainer.prototype.get = new Proxy(…)) ``.
  It forces isUVPAA to true **unconditionally**.
* **Fallback (source):** `e.apply(t, n)` (the caller's `this`). Triggers:
  no publicKey, not logged in or not allowed, conditional mediation,
  `LOGIN_OR_MP_SCREEN_CLOSED`, or `choice === "use_browser_method"`.
* **Risk to us:** same as Dashlane.

### Keeper 18.2.0
* **Hooks passkeys:** yes (source: `content_scripts/webauthn/webauthn.js`, static
  MAIN, document_start, all_frames, `<all_urls>`. It only runs when
  `window.isSecureContext`).
* **Mechanism (source):** `!function(t,n){ … g = CredentialsContainer.prototype.create.bind(t), A = CredentialsContainer.prototype.get.bind(t), t.create = this.create, t.get = this.get, PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async()=>!0 … }(window.navigator.credentials, window.PublicKeyCredential)`.
  It **deletes `options.signal`** while it prompts and puts it back before
  falling back.
* **Fallback (source):** if the user declines (falsy result), `await g(e)` /
  `await A(e)`.
* **Risk to us: HIGH when Keeper loads after us.** `t` is our Proxy, so `g`
  is the native method bound to a non-platform object, and the fallback rejects
  with Illegal invocation (simulated). Fixed by change 2. Assigning
  `t.create` goes through our `set` trap, which is fine.

### Enpass 6.11.18
* **Hooks passkeys:** yes (source: `injected/scripts/webauthnInterceptor.js`, static
  MAIN, document_start, all_frames, http+https).
* **Mechanism (source):** `if('credentials' in navigator){ const e = CredentialsContainer.prototype.create.bind(navigator.credentials), n = CredentialsContainer.prototype.get.bind(navigator.credentials); CredentialsContainer.prototype.create = function(n){…}; CredentialsContainer.prototype.get = function(e){…} }`.
  Plain assignment to the **prototype**. It also wraps isUVPAA (true when Enpass
  passkeys are enabled) and, via `l?.apply(PublicKeyCredential, …)`, a signal
  API.
* **Fallback (source):** the bound `e(n)` / `n(e)`. It also falls back for
  origins Enpass does not handle (`!w(window.origin)`) and when there is no
  `user.id`.
* **Risk to us: HIGH when Enpass loads after us.** Same as Keeper (simulated).
  Fixed by change 2.

### RoboForm 10.0.2.0
* **Hooks passkeys:** yes (source: `inject.js`, static MAIN, document_start,
  all_frames, **match_about_blank**, `<all_urls>`; it skips roboform.com/.eu).
* **Mechanism (source, `inject.js` L6–36):** `Object.defineProperty(navigator, "credentials", {value: (function(a){ const b = a ?? {…stubs}; const c = {get:d, create:f, preventSilentAccess:b.preventSilentAccess, store:b.store}; a && Object.setPrototypeOf(c, Object.getPrototypeOf(a)); return c; …})(navigator.credentials), writable:true, configurable:true})`.
  This is an **own property on the navigator instance**. It also uses
  `defineProperty` for `PublicKeyCredential.isConditionalMediationAvailable`,
  `isUserVerifyingPlatformAuthenticatorAvailable`, `getClientCapabilities`,
  `signalUnknownCredential`, `signalCurrentUserDetails`,
  `parseRequestOptionsFromJSON` and `parseCreationOptionsFromJSON` (all
  writable and configurable). The copied `preventSilentAccess`/`store` are
  unbound native methods, so `navigator.credentials.preventSilentAccess()`
  throws Illegal invocation on every RoboForm page. That is RoboForm's own
  bug, with or without us.
* **Fallback (source):** if not enabled, no publicKey, or no credential
  returned, it calls `b.get(a)`/`b.create(a)` on the old container. If the
  native messaging call returns nothing it resolves `null`.
* **Risk to us: HIGH when RoboForm loads before us.** Its own property hides
  `Navigator.prototype.credentials`, so the card is never offered (simulated).
  Fixed by change 4, after which the card is offered first and RoboForm is
  "another method". After us: RoboForm prompts first, then falls back to us
  (works).

### KeePassXC-Browser 1.10.4.1 (open source, keepassxreboot/keepassxc-browser)
* **Hooks passkeys:** only if "passkeys" is enabled in its settings. Source:
  `content/passkeys-inject.js` (ISOLATED, document_start, all_frames,
  `<all_urls>`). It awaits `runtime.sendMessage({action:'load_settings'})` and
  `is_site_ignored`, then appends `<script src=chrome-extension://…/content/passkeys.js>`
  and removes it. So it runs **late**: after all document_start MAIN scripts,
  and possibly after early inline page scripts (inferred).
* **Mechanism (source, `content/passkeys.js` L267–337):** `originalCredentials = navigator.credentials;`
  `Object.defineProperty(navigator, 'credentials', { value: passkeysCredentials })`.
  This is a **non-writable, non-configurable** own data property holding a plain
  object `{create, get, store}`: no prototype, no `preventSilentAccess`, and
  `instanceof CredentialsContainer` is false. It also uses non-configurable
  `defineProperty` to set `PublicKeyCredential.isConditionalMediationAvailable`
  to `async () => false` and `isUserVerifyingPlatformAuthenticatorAvailable`
  to `async () => true`.
* **Fallback (source):** when `response.fallback` is set (the user setting
  `passkeysFallback`), it waits for focus, then calls
  `originalCredentials.create/get(options)` as a method. Conditional get goes
  straight to `originalCredentials.get`. With no publicKey it returns `null`.
* **Risk to us:** after us (the normal case) it works: KeePassXC prompts, then
  the card, then the browser. If KeePassXC ever got in first we could not
  install anything, because the property is non-configurable. In that case we
  should detect it and say so.

### Apple iCloud Passwords 3.4.0
* **No page-level WebAuthn hook** (source: no reference to `navigator.credentials`,
  `CredentialsContainer` or the `PublicKeyCredential` statics anywhere. The only
  WebAuthn mention is in `content_script.js`, reading `autocomplete` tokens
  that contain `webauthn` to classify username fields). Apple passkeys in
  Chrome on macOS come from Chrome's own iCloud Keychain support in the
  browser process, not from the extension (inferred from the code; consistent
  with Chrome's built-in support).

### Strongbox AutoFill 1.2.5, Norton Password Manager 8.3.1, Kaspersky Password Manager 11.0.43, Avira Password Manager 2.21
* **No page-level WebAuthn hook** (source: no matching references). Avira
  mentions `CredentialsContainer` only in a bundled lint globals table.
  Strongbox passkeys go through the macOS system credential provider (docs:
  strongboxsafe.com AutoFill pages).

### Google Password Manager (Chrome) and the Microsoft Edge wallet / password manager
* **Not extensions.** Both are browser features handled in the browser process.
  Nothing is injected into the page, so they cannot collide with our Proxy.
  They are what `native.create/get` finally reaches (inferred; nothing to
  download).
* **Microsoft Autofill for Chrome** was retired on 14 Dec 2024 and only ever
  handled passwords (docs: Wikipedia "Microsoft Autofill", Windows blogs). The
  Web Store update endpoint now returns an empty CRX for
  `fiedbfgcleddlbcmgdigjgdfcggjcion`.

## Simulation snippets

Each snippet records into `window.__pmTrace` and always declines (or accepts
if `window.__pmAccept === '<name>'`, returning a stub object). Run each one
as a page init script (Playwright `add_init_script`) **before or after** the
extension's script to emulate either load order. Without the extension, add
`extension/inject.js` with `add_init_script` too; init scripts run in the
order they were added. Real Chrome only runs the extension's content script
at document_start of the real page, so in a test with the actual unpacked
extension, an init script runs *before* us. To emulate *after* us, use a
synchronous inline `<script>` at the top of the test page (as `?pm=1` does).

### Mechanism 1: non-configurable instance accessors (1Password)

```js
// 1Password 8.12 (inline/injected/webauthn-listeners.js): MAIN content script,
// document_start, all_frames. Captures the container's create/get bound to
// whatever navigator.credentials is at load, then installs NON-configurable
// accessors on the container instance (and on PublicKeyCredential statics).
(() => {
  const NAME = '1password', T = (window.__pmTrace ||= []);
  const c = navigator.credentials;
  const ref = { create: c.create.bind(c), get: c.get.bind(c) };  // browserCreateRef / browserGetRef
  const handler = kind => async function (options) {
    if (!options?.publicKey) return ref[kind](options);
    T.push(NAME);
    if (window.__pmAccept === NAME) return { id: NAME };
    return ref[kind](options);                                     // "fallback-requested" / "internal-error"
  };
  for (const kind of ['create', 'get']) {
    const n = handler(kind);
    // Real getter: shouldProtectHook() ? n : this['_' + kind] ?? n  (protected while passkey save/fill is on)
    Object.defineProperty(navigator.credentials, kind, {
      configurable: false, enumerable: true,
      get() { return n; },
      set(v) { console.warn(`Cannot overwrite navigator.credentials.${kind} method while 1Password is enabled`); },
    });
  }
  for (const m of ['isConditionalMediationAvailable', 'isUserVerifyingPlatformAuthenticatorAvailable', 'getClientCapabilities']) {
    const orig = PublicKeyCredential[m]?.bind(PublicKeyCredential);
    const n = m === 'getClientCapabilities'
      ? async () => ({ ...(await orig?.()), conditionalGet: true, userVerifyingPlatformAuthenticator: true })
      : async () => true;
    Object.defineProperty(PublicKeyCredential, m, {
      configurable: false, enumerable: true, get() { return n; }, set(v) { this['_' + m] = v; },
    });
  }
})();
```

### Mechanism 2: bound instance methods + plain assignment (Bitwarden, Proton Pass, LastPass, Sticky, Zoho)

```js
// Bitwarden 2026.10 (content/fido2-page-script.js), also Sticky Password
// (spWebAuthnPageScript.js, injected <script>), Zoho Vault (passkey_main.out.js),
// Proton Pass (webauthn.js) and LastPass (web-client-credentials-overrides.js,
// which keeps the bound originals on window.__nativeCredentialsCreate/Get).
// Bound originals from navigator.credentials, then plain assignment onto the
// instance (an own, writable, configurable data property).
(() => {
  const NAME = 'bitwarden', T = (window.__pmTrace ||= []);
  const browserCredentials = {
    create: navigator.credentials.create.bind(navigator.credentials),
    get: navigator.credentials.get.bind(navigator.credentials),
  };
  const wrap = kind => async function (options) {
    if (options == null || !('publicKey' in options)) return browserCredentials[kind](options);
    T.push(NAME);
    if (window.__pmAccept === NAME) return { id: NAME };
    return browserCredentials[kind](options);                      // error.fallbackRequested
  };
  navigator.credentials.create = wrap('create');
  navigator.credentials.get = wrap('get');
})();
```

### Mechanism 3a: prototype Proxy via defineProperty, forwards `this` (Dashlane)

```js
// Dashlane 6.2646 (content/pageScripts/dashlane-webauthn-page-script.js): MAIN
// content script, document_start, all_frames, https only. Wraps the PROTOTYPE
// methods in a Proxy(apply) and re-defines them with defineProperty({value})
// (keeps writable/configurable true). Fallback forwards the caller's `this`.
(() => {
  const NAME = 'dashlane', T = (window.__pmTrace ||= []);
  const proto = Object.getPrototypeOf(window.navigator.credentials) ?? window.navigator.credentials;
  for (const kind of ['get', 'create']) {
    const p = new Proxy(proto[kind], {
      apply: async (original, thisArg, args) => {
        const [options] = args;
        if (options?.publicKey) {
          T.push(NAME);
          if (window.__pmAccept === NAME) return { id: NAME };
        }
        return Reflect.apply(original, thisArg, [options]);       // status "useFallback"
      },
    });
    Object.defineProperty(proto, kind, { value: p });
  }
  // Dashlane also wraps PublicKeyCredential[Symbol.hasInstance] with an async
  // function, so `x instanceof PublicKeyCredential` is always truthy (a Promise).
  Object.defineProperty(PublicKeyCredential, Symbol.hasInstance, {
    value: new Proxy(Function.prototype[Symbol.hasInstance], { apply: async (o, t, a) => Reflect.apply(o, t, a) }),
  });
})();
```

### Mechanism 3b: prototype Proxy via assignment, forwards `this` (NordPass)

```js
// NordPass 7.12 (js/passkeys.js): MAIN content script, document_start,
// all_frames. Assigns a Proxy(apply) to the PROTOTYPE methods; fallback is
// e.apply(t, n) with the caller's `this`. Forces isUVPAA to true.
(() => {
  const NAME = 'nordpass', T = (window.__pmTrace ||= []);
  if (!('credentials' in navigator)) return;
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Promise.resolve(true);
  for (const kind of ['create', 'get']) {
    CredentialsContainer.prototype[kind] = new Proxy(CredentialsContainer.prototype[kind], {
      async apply(e, t, n) {
        const [r] = n;
        if (!r?.publicKey || r.mediation === 'conditional') return e.apply(t, n);
        T.push(NAME);
        if (window.__pmAccept === NAME) return { id: NAME };
        return e.apply(t, n);                                       // choice "use_browser_method"
      },
    });
  }
})();
```

### Mechanism 4a: prototype method bound to navigator.credentials + instance assignment (Keeper)

```js
// Keeper 18.2 (content_scripts/webauthn/webauthn.js): MAIN content script,
// document_start, all_frames. Binds the PROTOTYPE methods to whatever
// navigator.credentials is at load, then assigns onto the instance.
(() => {
  const NAME = 'keeper', T = (window.__pmTrace ||= []);
  const t = window.navigator.credentials;
  if (!window.isSecureContext || !t || !window.PublicKeyCredential) return;
  const g = CredentialsContainer.prototype.create.bind(t), A = CredentialsContainer.prototype.get.bind(t);
  const make = fb => async function (e) {
    if (e == null || !e.publicKey) return fb(e);
    const s = e.signal; delete e.signal;                            // Keeper mutates the caller's options
    T.push(NAME);
    if (window.__pmAccept === NAME) return { id: NAME };
    e.signal = s;
    return await fb(e);
  };
  t.create = make(g);
  t.get = make(A);
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
})();
```

### Mechanism 4b: prototype method bound to navigator.credentials + prototype assignment (Enpass)

```js
// Enpass 6.11 (injected/scripts/webauthnInterceptor.js): MAIN content script,
// document_start, all_frames. Binds the PROTOTYPE methods to whatever
// navigator.credentials is at load, then assigns plain functions to the PROTOTYPE.
(() => {
  const NAME = 'enpass', T = (window.__pmTrace ||= []);
  if (!('credentials' in navigator)) return;
  const fb = {
    create: CredentialsContainer.prototype.create.bind(navigator.credentials),
    get: CredentialsContainer.prototype.get.bind(navigator.credentials),
  };
  for (const kind of ['create', 'get']) {
    CredentialsContainer.prototype[kind] = function (o) {
      return new Promise((res, rej) => {
        if (!o?.publicKey) return void fb[kind](o).then(res, rej);
        T.push(NAME);
        if (window.__pmAccept === NAME) return res({ id: NAME });
        fb[kind](o).then(res, rej);                                 // user picked "use another device"
      });
    };
  }
  const uv = PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable;
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async (...a) => (await enpassPasskeysEnabled()) || uv.apply(PublicKeyCredential, a);
  async function enpassPasskeysEnabled() { return true; }
})();
```

### Mechanism 5a: configurable own `navigator.credentials` (RoboForm)

```js
// RoboForm 10.0 (inject.js): MAIN content script, document_start, all_frames,
// match_about_blank. Shadows Navigator.prototype.credentials with an OWN data
// property on the navigator instance (writable, configurable) holding a plain
// object whose prototype is copied from the old container. Fallback calls the
// old container as a method: b.get(a) / b.create(a).
(() => {
  const NAME = 'roboform', T = (window.__pmTrace ||= []);
  Object.defineProperty(navigator, 'credentials', {
    value: (function (a) {
      const b = a ?? { get: async () => null, create: async () => null };
      const c = { get: d, create: f, preventSilentAccess: b.preventSilentAccess, store: b.store };
      if (a) Object.setPrototypeOf(c, Object.getPrototypeOf(a));
      return c;
      async function d(o) { if (!o.publicKey) return b.get(o); T.push(NAME); if (window.__pmAccept === NAME) return { id: NAME }; return b.get(o); }
      async function f(o) { if (!o.publicKey) return b.create(o); T.push(NAME); if (window.__pmAccept === NAME) return { id: NAME }; return b.create(o); }
    })(navigator.credentials),
    writable: true, configurable: true,
  });
  for (const m of ['isConditionalMediationAvailable', 'isUserVerifyingPlatformAuthenticatorAvailable'])
    Object.defineProperty(PublicKeyCredential, m, { value: () => Promise.resolve(true), writable: true, configurable: true });
})();
```

### Mechanism 5b: non-configurable own `navigator.credentials`, injected late (KeePassXC-Browser)

```js
// KeePassXC-Browser 1.10 (content/passkeys.js): an ISOLATED content script at
// document_start awaits two runtime.sendMessage round-trips, then appends a
// <script src=chrome-extension://.../content/passkeys.js>, so it runs late
// (after document_start scripts, usually before/around page scripts). Replaces
// navigator.credentials with an OWN, NON-writable, NON-configurable data
// property holding a plain object (no CredentialsContainer prototype).
(() => {
  const NAME = 'keepassxc', T = (window.__pmTrace ||= []);
  const originalCredentials = navigator.credentials;
  const passkeysCredentials = {
    async create(options) {
      if (!options?.publicKey) return null;
      T.push(NAME);
      if (window.__pmAccept === NAME) return { id: NAME };
      return originalCredentials.create(options);                  // response.fallback
    },
    async get(options) {
      if (!options?.publicKey || options?.mediation === 'silent') return null;
      if (options?.mediation === 'conditional') return originalCredentials.get(options);
      T.push(NAME);
      if (window.__pmAccept === NAME) return { id: NAME };
      return originalCredentials.get(options);
    },
    async store(credential) { return originalCredentials.store(credential); },
  };
  try {
    Object.defineProperty(navigator, 'credentials', { value: passkeysCredentials });
    Object.defineProperty(PublicKeyCredential, 'isConditionalMediationAvailable', { value: async () => false });
    Object.defineProperty(PublicKeyCredential, 'isUserVerifyingPlatformAuthenticatorAvailable', { value: async () => true });
  } catch (err) { console.log('Cannot override navigator.credentials: ', err); }
})();
```

## Harness used for the results above

Headless Chromium (Playwright 1.64.1 Chromium). Page: `https://pm.test/`
served by `context.route`. CDP `WebAuthn.addVirtualAuthenticator` (ctap2,
internal, resident key, UV, automatic presence), so the browser's own
create/get really succeed; `platform` in the results means the virtual
authenticator answered, i.e. the request reached the browser. Init scripts in
order: the card stub, then the listed scripts (`US` = `extension/inject.js`).
The full script is `/tmp/pm-sim/harness.py`; it is not in the repo.

Card stub (replaces bridge.js/background; always answers "Use another method"):

```js
// Stands in for bridge.js + the extension: every request is offered to the
// "card", which answers "fallback" (the user clicked "Use another method").
window.addEventListener('message', e => {
  if (e.source !== window || !e.data || e.data.__cryptnox !== 'req') return;
  (window.__pmTrace ||= []).push('card');
  const result = window.__cardAccept ? { error: 'stub', name: 'NotAllowedError' } : { fallback: true };
  window.postMessage({ __cryptnox: 'res', id: e.data.id, result }, '*');
});
```

Page flow (`how === 'proto'` calls `CredentialsContainer.prototype.X.call(navigator.credentials, …)`):

```js
const flow = async (how) => {
  const T = (window.__pmTrace ||= []); const out = {};
  const u8 = n => crypto.getRandomValues(new Uint8Array(n));
  const call = (kind, o) => how === 'proto' ? CredentialsContainer.prototype[kind].call(navigator.credentials, o) : navigator.credentials[kind](o);
  try {
    T.length = 0;
    const c = await call('create', { publicKey: { rp: { name: 'pm', id: location.hostname }, user: { id: u8(16), name: 'u', displayName: 'u' },
      challenge: u8(32), pubKeyCredParams: [{ type: 'public-key', alg: -7 }], authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' } } });
    out.create = { trace: T.join('>'), result: c && c.id ? (c.authenticatorAttachment || 'none') + (c.rawId instanceof ArrayBuffer ? '' : ':' + c.id) : String(c) };
  } catch (e) { out.create = { trace: T.join('>'), error: e.name + ': ' + e.message }; }
  try {
    T.length = 0;
    const g = await call('get', { publicKey: { challenge: u8(32), rpId: location.hostname, userVerification: 'preferred' } });
    out.get = { trace: T.join('>'), result: g && g.id ? (g.authenticatorAttachment || 'none') + (g.rawId instanceof ArrayBuffer ? '' : ':' + g.id) : String(g) };
  } catch (e) { out.get = { trace: T.join('>'), error: e.name + ': ' + e.message }; }
  try { await navigator.credentials.preventSilentAccess(); out.psa = 'ok'; } catch (e) { out.psa = e.name + ': ' + e.message; }
  out.inst = navigator.credentials instanceof CredentialsContainer;
  return out;
};
```

### Results with the current inject.js

`trace` is who prompted, in order. `preventSilentAccess`'s NotSupportedError
is normal in headless Chromium; Illegal invocation / "is not a function" is the
real signal.

```
US
   create {"trace": "card", "result": "platform"}
   get    {"trace": "card", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
bitwarden -> US
   create {"trace": "card>bitwarden", "result": "platform"}
   get    {"trace": "card>bitwarden", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
dashlane -> US
   create {"trace": "card>dashlane", "result": "platform"}
   get    {"trace": "card>dashlane", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
enpass -> US
   create {"trace": "card>enpass", "result": "platform"}
   get    {"trace": "card>enpass", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
keepassxc -> US
   create {"trace": "keepassxc", "result": "platform"}
   get    {"trace": "keepassxc", "result": "platform"}
   preventSilentAccess=TypeError: navigator.credentials.preventSilentAccess is not a function  instanceof=False
keeper -> US
   create {"trace": "card>keeper", "result": "platform"}
   get    {"trace": "card>keeper", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
nordpass -> US
   create {"trace": "card>nordpass", "result": "platform"}
   get    {"trace": "card>nordpass", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
onepassword -> US
   create {"trace": "card>1password", "result": "platform"}
   get    {"trace": "card>1password", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
roboform -> US
   create {"trace": "roboform", "result": "platform"}
   get    {"trace": "roboform", "result": "platform"}
   preventSilentAccess=TypeError: Failed to execute 'preventSilentAccess' on 'CredentialsContainer': Illegal invocation  instanceof=True
US -> bitwarden
   create {"trace": "card>bitwarden", "result": "platform"}
   get    {"trace": "card>bitwarden", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> dashlane
   create {"trace": "card>dashlane", "result": "platform"}
   get    {"trace": "card>dashlane", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> enpass
   create {"trace": "card>enpass", "error": "TypeError: Failed to execute 'create' on 'CredentialsContainer': Illegal invocation"}
   get    {"trace": "card>enpass", "error": "TypeError: Failed to execute 'get' on 'CredentialsContainer': Illegal invocation"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> keepassxc
   create {"trace": "keepassxc>card", "result": "platform"}
   get    {"trace": "keepassxc>card", "result": "platform"}
   preventSilentAccess=TypeError: navigator.credentials.preventSilentAccess is not a function  instanceof=False
US -> keeper
   create {"trace": "card>keeper", "error": "TypeError: Failed to execute 'create' on 'CredentialsContainer': Illegal invocation"}
   get    {"trace": "card>keeper", "error": "TypeError: Failed to execute 'get' on 'CredentialsContainer': Illegal invocation"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> nordpass
   create {"trace": "card>nordpass", "result": "platform"}
   get    {"trace": "card>nordpass", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> onepassword
   create {"trace": "card>1password", "result": "platform"}
   get    {"trace": "card>1password", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> roboform
   create {"trace": "roboform>card", "result": "platform"}
   get    {"trace": "roboform>card", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
onepassword -> US -> bitwarden
   create {"trace": "card>bitwarden", "result": "platform"}
   get    {"trace": "card>bitwarden", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> onepassword -> bitwarden
   create {"trace": "card>bitwarden", "result": "platform"}
   get    {"trace": "card>bitwarden", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
dashlane -> US -> bitwarden
   create {"trace": "card>bitwarden>dashlane", "result": "platform"}
   get    {"trace": "card>bitwarden>dashlane", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> keeper -> dashlane
   create {"trace": "card>keeper", "error": "TypeError: Failed to execute 'create' on 'CredentialsContainer': Illegal invocation"}
   get    {"trace": "card>keeper", "error": "TypeError: Failed to execute 'get' on 'CredentialsContainer': Illegal invocation"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
roboform -> US -> keepassxc
   create {"trace": "keepassxc>roboform", "result": "platform"}
   get    {"trace": "keepassxc>roboform", "result": "platform"}
   preventSilentAccess=TypeError: navigator.credentials.preventSilentAccess is not a function  instanceof=False
US -> enpass -> nordpass
   create {"trace": "card>nordpass>enpass", "error": "TypeError: Failed to execute 'create' on 'CredentialsContainer': Illegal invocation"}
   get    {"trace": "card>nordpass>enpass", "error": "TypeError: Failed to execute 'get' on 'CredentialsContainer': Illegal invocation"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
proto-call US
   create {"trace": "", "error": "TypeError: Failed to execute 'create' on 'CredentialsContainer': Illegal invocation"}
   get    {"trace": "", "error": "TypeError: Failed to execute 'get' on 'CredentialsContainer': Illegal invocation"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
proto-call US -> dashlane
   create {"trace": "dashlane", "error": "TypeError: Failed to execute 'create' on 'CredentialsContainer': Illegal invocation"}
   get    {"trace": "dashlane", "error": "TypeError: Failed to execute 'get' on 'CredentialsContainer': Illegal invocation"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
```

### Results with the proposed inject.js (`/tmp/pm-sim/inject-fixed.js`)

```
US
   create {"trace": "card", "result": "platform"}
   get    {"trace": "card", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
bitwarden -> US
   create {"trace": "card>bitwarden", "result": "platform"}
   get    {"trace": "card>bitwarden", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
dashlane -> US
   create {"trace": "card>dashlane", "result": "platform"}
   get    {"trace": "card>dashlane", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
enpass -> US
   create {"trace": "card>enpass", "result": "platform"}
   get    {"trace": "card>enpass", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
keepassxc -> US
   create {"trace": "keepassxc", "result": "platform"}
   get    {"trace": "keepassxc", "result": "platform"}
   preventSilentAccess=TypeError: navigator.credentials.preventSilentAccess is not a function  instanceof=False
keeper -> US
   create {"trace": "card>keeper", "result": "platform"}
   get    {"trace": "card>keeper", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
nordpass -> US
   create {"trace": "card>nordpass", "result": "platform"}
   get    {"trace": "card>nordpass", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
onepassword -> US
   create {"trace": "card>1password", "result": "platform"}
   get    {"trace": "card>1password", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
roboform -> US
   create {"trace": "card>roboform", "result": "platform"}
   get    {"trace": "card>roboform", "result": "platform"}
   preventSilentAccess=TypeError: Failed to execute 'preventSilentAccess' on 'CredentialsContainer': Illegal invocation  instanceof=True
US -> bitwarden
   create {"trace": "card>bitwarden", "result": "platform"}
   get    {"trace": "card>bitwarden", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> dashlane
   create {"trace": "card>dashlane", "result": "platform"}
   get    {"trace": "card>dashlane", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> enpass
   create {"trace": "card>enpass", "result": "platform"}
   get    {"trace": "card>enpass", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> keepassxc
   create {"trace": "keepassxc>card", "result": "platform"}
   get    {"trace": "keepassxc>card", "result": "platform"}
   preventSilentAccess=TypeError: navigator.credentials.preventSilentAccess is not a function  instanceof=False
US -> keeper
   create {"trace": "card>keeper", "result": "platform"}
   get    {"trace": "card>keeper", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> nordpass
   create {"trace": "card>nordpass", "result": "platform"}
   get    {"trace": "card>nordpass", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> onepassword
   create {"trace": "card>1password", "result": "platform"}
   get    {"trace": "card>1password", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> roboform
   create {"trace": "roboform>card", "result": "platform"}
   get    {"trace": "roboform>card", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
onepassword -> US -> bitwarden
   create {"trace": "card>1password", "result": "platform"}
   get    {"trace": "card>1password", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> onepassword -> bitwarden
   create {"trace": "card>1password", "result": "platform"}
   get    {"trace": "card>1password", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
dashlane -> US -> bitwarden
   create {"trace": "card>bitwarden>dashlane", "result": "platform"}
   get    {"trace": "card>bitwarden>dashlane", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
US -> keeper -> dashlane
   create {"trace": "card>keeper", "result": "platform"}
   get    {"trace": "card>keeper", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
roboform -> US -> keepassxc
   create {"trace": "keepassxc>card>roboform", "result": "platform"}
   get    {"trace": "keepassxc>card>roboform", "result": "platform"}
   preventSilentAccess=TypeError: navigator.credentials.preventSilentAccess is not a function  instanceof=False
US -> enpass -> nordpass
   create {"trace": "card>nordpass>enpass", "result": "platform"}
   get    {"trace": "card>nordpass>enpass", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
proto-call US
   create {"trace": "", "result": "platform"}
   get    {"trace": "", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
proto-call US -> dashlane
   create {"trace": "dashlane", "result": "platform"}
   get    {"trace": "dashlane", "result": "platform"}
   preventSilentAccess=NotSupportedError: Error connecting to Credential Management service.  instanceof=True
```

## Sources

* Shipped extension code, downloaded 2026-11-09 from
  `clients2.google.com/service/update2/crx` into `/tmp/pm-crx/<name>/x/`:
  1Password `aeblfdkhhhdcdjpifhhbdiojplfjncoa`, Bitwarden `nngceckbapebfimnlniiiahkandclblb`,
  Dashlane `fdjamakpfbbddfjaooikfcpapjohcfmg`, Proton Pass `ghmbeldphafepmbegfdlkpapadhbakde`,
  NordPass `eiaeiblijfjekdanodkjadfinkhbfgcd`, Keeper `bfogiafebfohielmmehodmfbbebbbpei`,
  LastPass `hdokiejnpimakedhajhdlcegeplioahd`, RoboForm `pnlccmojcmeohlpggmfnbbiapkmbliob`,
  Enpass `kmcfomidfpdkfieipokbalgegidffkal`, iCloud Passwords `pejdijmoenmkgeppbflobdenhhabjlaj`,
  KeePassXC-Browser `oboonakemofpalcgghocfoadofidjkkk`, Strongbox `mnilpkfepdibngheginihjpknnopchbn`,
  Zoho Vault `igkpcodhieompeloncfnbekccinhapdb`, Sticky Password `bnfdmghkeppfadphbnkjcicejfepnbfe`,
  Norton `admmjipmmciaobhojoghlmleefbicajg`, Avira `caljgklbbfbcjjanaijlacgncafpegll`,
  Kaspersky `dbfmnekepjoapopniengjbcpnbljalfg`.
* Open-source upstreams for the open ones: github.com/bitwarden/clients,
  github.com/ProtonMail/WebClients, github.com/keepassxreboot/keepassxc-browser.
  The shipped files above were what we read.
* Microsoft Autofill retirement: https://en.wikipedia.org/wiki/Microsoft_Autofill
* Strongbox AutoFill: https://github.com/strongbox-password-safe/browser-autofill,
  https://strongbox.reamaze.com/kb/autofill

## Status after applying the changes (2026-11-09)

The proposed `inject.js` is applied, with one addition. The view binds the
browser's own container methods to the real container. Without that, RoboForm
loading first still raised Illegal invocation on `preventSilentAccess`,
because RoboForm copies the unbound method onto its own object; the
simulation run reproduced that error. `tests/pm_compat/harness.py` now
reports the card offered first in every scenario except KeePassXC-first,
which is unfixable because its property is non-configurable. The only errors
left are KeePassXC's own object lacking `preventSilentAccess`, which fails
without us too.
