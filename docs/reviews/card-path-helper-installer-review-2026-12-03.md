# Security review: the FIDO2 card path, its macOS helper and installer

Pull request #1 of the extension repository, branch `swift-helper`, commit `cbf05f2`.
Reviewed 2026-12-03 by an independent adversarial critic. Nothing in the repository was changed.
Scratch work, proofs of concept and logs are under `/tmp/hhsec-pr1`.

## How to read this

Each finding says how it was established:

- **Verified (browser PoC)**: run in headless Chromium (Chrome for Testing 159) with the extension
  at `cbf05f2` loaded unpacked and a stand-in native host that logs what it is sent and touches no
  reader (`/tmp/hhsec-pr1/poc/poc.py`, `poc2.py`, `poc3.py`, output in `run.log`, `run2.log`).
- **Verified (this Mac)**: read from the installed package's files on the review Mac (modes, owners,
  the helper's log). The installed helper was not run.
- **Verified (read)**: the exact line was read and the behaviour follows from it with no assumption.
- **Checked by transcription**: the Swift logic was transcribed line for line into Python and run
  against the bundled suffix list (`/tmp/hhsec-pr1/psl_check.py`). Not the Swift code itself.
- **Reasoned**: follows from the code plus an assumption about Chrome, macOS or the card that was
  not tested.

**The Swift unit tests did not run.** `tools/team/team build swift test` was started in the scratch
copy and accepted by the build cap, but it stayed queued for the whole review because the Mac's load
stayed above the cap's ceiling (about 100 against 60). The cap was not bypassed. Extra tests were
written (`/tmp/hhsec-pr1/helper-swift/Tests/HIDHopHostKitTests/CriticTests.swift`: the RP ID rule,
a card that returns damaged replies, CBOR fuzzing, message framing, PIN retries, attestation); they
are ready to run with the same command. The queued job was left in the build cap's queue when the
review ended; if it gets a slot, its last 150 lines of output land in `/tmp/hhsec-pr1/test-run1.log`
(the lines starting `CRITIC` are the review's own). Nobody has read that output. Everything below about the Swift helper is therefore
"read", "transcription" or "reasoned", never "test".

No physical reader or card was touched.

## Status set by the security lane (2026-12-03)

- The RP ID rule (F1) was re-read at `WebAuthnClient.swift:42-46` and confirmed: the check only
  asks that the RP ID is not itself a public suffix, not that it lies at or below the page's own
  registrable domain. The iPhone app has no copy of this rule.
- F1, F2 and F3 must be fixed or, for F3, the claim corrected, before the helper or the extension
  is offered in the Web Store or as a release. F4, F7 and F9 must be fixed before this pull request
  merges. The rest are tracked in the security lane's register.
- The per-site switch (F7 and the section on the posted-message claim) is not posing as a platform
  authenticator, because the response honestly says `cross-platform`. It does override a request
  the site made, so it may exist only as an explicit per-site choice by the user, and whether it
  belongs in the product is the owner's decision.

## Re-check of the fixes (2026-12-03, at `789913e`)

The same reviewer re-checked the extension lane's fixes: a headless Chromium with the extension
from `789913e` and a stand-in native host, driven by real mouse and key events; the new RP ID rule
transcribed and run against the bundled public suffix list; and the code read. No card or reader
was used, and the helper's own Swift tests were not seen running. Of the reviewer's tests, run on the
helper at `cbf05f2`: 300,000 fuzzed inputs to the CBOR reader and 8,000 requests against a simulated
card returning damaged replies caused no crash, and a card that never stops answering "more data" or
"still working" is given up on.

| Id | Status at `789913e` | Basis |
|---|---|---|
| F1 | Fixed (`WebAuthnClient.swift:46-59`): for every host under every rule in the list, with each parent tried as the RP ID (24,471 pairs), the helper and the browser's rule agreed; wildcard and exception rules, case, IDN, trailing dots and IP literals behave | Transcription, read |
| F2 | Fixed: an immediate click and Tab then Enter send nothing; only a click after the one-second arm, or a deliberate move to the button, approves; no window from a background tab; one window per request | Browser PoC |
| F3 | Closed as a disclosed limit, not a fix: the caller argument is checked and the README says any program running as the user can use a card left on the reader | Read |
| F4, F6, F7, F12, F13, F16, F18, F21, F23, F24 | Fixed | Browser PoC or read |
| F9 | Fixed: the names are gone; the public suffix list is credited in the README and carries its MPL 2.0 notice | Read |
| F10, F14, F17, F20, F22 | Partly fixed | Read, browser PoC |
| F5, F8, F11, F15, F19 | Not done (F11 now disclosed) | Read |

New, all Low: R-1, a page that keeps the user clicking one spot can still catch a click if the
window opens there (limited to that page's own site now that F1 is fixed); R-2, the page still
learns "no credential for this site on the card" on fallback; R-3, one open window blocks the
card for every site, with no time limit; R-4, an IP host is accepted as its own RP ID, which
browsers refuse; R-5, a status SELECT still goes to the card before any click; R-6, the hints
`security-key` plus `client-device` are read as platform-only, which errs safe.

Release view: F1 is cleared on the condition that the helper's own Swift tests are seen passing
at the released commit. F2 is cleared for "a web page cannot get the card used by accident or from
the background"; one desktop check is still owed (a click on a window behind another arrives after
its focus event, and where the window appears). F3 is cleared as a disclosed limit: the release
notes and product text for a tap-only, no-PIN card must say that any program running as the user
can use a card left on the reader and that the window protects against web pages only. Remaining
work, in order: F5, F8, F15, the Python helper's origin log.

Later the same day: the helper's Swift tests were seen passing on the helper sources at `789913e`
(19 tests, no failures, including the nested-registry, IP-address and exact-name RP ID tests; `789913e`
differs from the tested commit only in the README), which meets the F1 condition. The F3 sentence is in
the install page and the release text. The F2 desktop check is still owed before release.

## Findings

| Id | Severity | Finding | Basis |
|---|---|---|---|
| F1 | High | The helper accepts an RP ID that browsers refuse: the parent of a nested public suffix (a page on `x.members.linode.com` may sign in as `linode.com`) | Read; transcription |
| F2 | High | The confirm window is a weak presence check: no user gesture needed, background tabs and cross-origin frames can raise it, Tab then Enter approves, no click delay, unlimited windows | Browser PoC |
| F3 | High | Any program of the same macOS user can start the helper, name any origin, and get a signature with no window; with no PIN and "inserted is present", that is a silent sign-in | Read; browser PoC for the caller argument |
| F4 | Medium | A per-user helper registration overrides the signed system helper; it receives the PIN in plain JSON. The old Python helper stays installed and the extension still tells people to install it | Browser PoC; this Mac; read |
| F5 | Medium | Card access is not serialised: every page request and every open confirm window sends SELECT from a new process with no transaction, which can land inside a PIN exchange | Read; effect on the card reasoned |
| F6 | Medium | A cross-origin iframe gets the card without the embedding page's permission, and the signed client data always says `crossOrigin:false` | Browser PoC; read |
| F7 | Medium | A site's "platform authenticator only" request is ignored by the card path on every site, with the per-site switch off | Browser PoC |
| F8 | Medium | The card's attestation statement and model identifier go to every site, whatever the site asked for and without asking the user | Read |
| F9 | Medium | Publishing: a personal name, a first name, real business host names and a personal commit identity are in the PR | Read |
| F10 | Low | The helper's log: sign-in history in a world-readable-mode file, never trimmed, 98% noise | This Mac; read |
| F11 | Low | Every https page can tell the extension is installed (`navigator.credentials.__cryptnox`) and learn whether a reader is attached | Browser PoC |
| F12 | Low | The confirm page shows what its URL says and does what storage says; the operation type comes from the URL; the RP ID is never shown | Browser PoC |
| F13 | Low | If the service worker stops while the window is open, the page falls back to the browser but the window still drives the card and the result is thrown away | Browser PoC (forced stop); idle stop reasoned |
| F14 | Low | Card state reaches the page as error text ("PIN is blocked", "storage is full", reader error codes) | Browser PoC |
| F15 | Low | Several readers or cards: the first FIDO card found is used, and the reader named in the window is the first reader, not necessarily that one | Read |
| F16 | Low | IP-address hosts: a page on `192.168.1.1` may use RP ID `1.1` | Transcription |
| F17 | Low | The per-site setting is keyed by a two-label guess, so `a.github.io` and `b.github.io` share it; a page can put its own text in the popup | Read |
| F18 | Low | Content scripts (so a compromised renderer of any site) can write the extension's `storage.local`: the switch list, the card on/off flag, and the phone path's counter reservation | Reasoned (Chrome default) |
| F19 | Low | Requests the site made are silently changed: extensions dropped (`credProtect`), transports always `nfc`, only the first of several passkeys returned | Read |
| F20 | Low | Installer: root deletes a fixed-name file through a user-controlled path; other accounts are not cleaned; uninstall leaves the log and the old helper | Read; this Mac |
| F21 | Low | The Python helper's test mode unpickles a file in `/tmp`, and the test card ships with the installed copy | Read |
| F22 | Low | PIN handling: no retry count shown, PIN left in the field after an error, a browser window that asks for a PIN is easy to imitate | Read |
| F23 | Low | Any page can keep the card path busy or unusable: windows without limit, session storage filled, a 30 second card wait | Browser PoC; read |
| F24 | Low | `navigator.credentials` calls hang in sandboxed frames | Browser PoC; read |

No finding lets a page obtain a signature for an unrelated site (one that is not a parent of its own
host name). The origin is taken from the browser at every hop (see "Found sound").

---

### F1 (High) RP ID rule accepts the parent of a nested public suffix

`helper-swift/Sources/HIDHopHostKit/WebAuthnClient.swift:42-46`

```swift
if rpID == host { return true }
guard !rpID.isEmpty, host.hasSuffix("." + rpID), !list.isEmpty else { return false }
return list.registrableDomain(of: rpID) != nil
```

The check asks only whether the RP ID is itself a registrable name. Browsers also refuse an RP ID
that lies at or above the *page's own* public suffix (HTML's "is a registrable domain suffix of or
is equal to", step "hostSuffix, prefixed by a dot, matches the end of originalHost's public
suffix"). The suffix list has many rules below ordinary registrable names. `PublicSuffix.swift:72-76`
even has `hasRulesBelow` for exactly this case, but `allows` does not use it.

Attack. The attacker controls a page on a host under such a rule, which is what those rules exist
for: `members.linode.com` (every customer's server), `app.render.com`, `pro.typeform.com`,
`git-pages.rit.edu` (student pages under a university's name), `s3.amazonaws.com`,
`blob.core.windows.net`, `auth.<region>.amazoncognito.com`, `*.sch.uk`. The page calls
`navigator.credentials.get` with `rpId: "linode.com"` (or `rit.edu`, and so on). Chrome itself would
throw `SecurityError`. The extension shows its window naming the attacker's host
(`li1234-56.members.linode.com`, which looks like the real site), the user clicks, and the helper
has the card sign for the parent's RP ID. If the user has a credential for that RP on the card, the
attacker holds a valid assertion for the user's account there; with a discoverable credential no
credential ID is needed. `create` works the same way and plants a credential under the parent's name.

Basis: the lines above, read; and the transcription run against the bundled list
(version 2026-11-13): the helper's rule accepts and the browser's rule refuses for 462 registrable
names, among them `linode.com`, `render.com`, `typeform.com`, `salesforce.com`, `amazonaws.com`,
`windows.net`, `fastly.net`, `ovh.net`, `railway.app`, `rit.edu`. `github.io` and `co.uk` are
correctly refused. Whether a given real service uses the parent name as its RP ID was not checked.

Fix. Compute the page host's own registrable domain and require the RP ID to be that name or a
name below it (still at or above the host): `rpID == reg(host) || rpID.hasSuffix("." + reg(host))`,
together with the existing suffix test. Refuse any RP ID other than the exact host when the host is
an IP address (F16). Add the cases above to the tests. `PublicSuffix.swift` is shared with the phone
app, so the same rule should be checked there.

### F2 (High) The confirm window is the only presence check, and it is easy to answer by accident

`extension/background.js:24-50`, `extension/confirm.html:17-21`, `extension/confirm.js:23,48-51`

What the PoC showed:

- A page that was never clicked or typed in (`navigator.userActivation` false, false) raised the
  window from a timer (`run.log`, A2). Chrome's own WebAuthn asks for focus and, in frames, a gesture.
- Six calls from one page raised six windows, each focused (`run.log`, C). There is no limit and no
  "one at a time".
- The window opens with nothing focused. One Tab moves to "Use Cryptnox card" and Enter presses it;
  the helper then received the `get` (`run.log`, B). Tab then Enter is how people submit forms.
- A click 890 ms after the page's call was accepted; there is no delay before the buttons work
  (`run.log`, C2).
- After the requesting tab was closed, the window stayed and still drove the card (`run.log`, J).
- `background.js` never looks at `sender.tab.active`, the window's focus or `sender.frameId`.

Attack. The attacker is any https page open in any tab, including a background tab or an
advertisement frame. It waits until the user is typing or clicking elsewhere and calls
`navigator.credentials.get` or `create`. The focused window takes the user's next keys or the second
click of a double click. In the tap-only deployment (no PIN, card left in a contact reader) that
keystroke is the whole of the user's consent. What the attacker gets is bounded by the RP ID check:
a signature or a new credential for its own site (or, through F1, a parent name). That still means:
proof that this card visited, a discoverable credential written to the card without intent (the
card has 64 or 81 slots; filling them blocks real registrations), and signature counters moved. The
window position was (0,0) in headless mode; where it lands on a real desktop was not tested, so the
double-click variant is reasoned.

Fix (none weakens anything):

- Refuse a request unless its tab is the active tab of the focused window and the frame is the top
  frame or is allowed by F6's rule; answer others with `fallback` and no window.
- One request at a time; further requests from the same tab are refused until it is answered.
- Buttons inert for about a second after the window appears and after it regains focus; do not let
  Enter or Space reach "Use" from the keyboard without a deliberate focus step; make "Cancel" the
  default.
- Close the window when the requesting tab closes or navigates.
- For the tap-only deployment, say plainly in the product that a card left in a contact reader is
  "present" for every request and that the window is the only check; prefer tap-and-remove, or a
  card PIN with the card's "always verify" setting, where that matters.

### F3 (High) The helper believes whatever origin its caller states

`helper-swift/Sources/hidhop-host/main.swift:88-108`, `helper-swift/Sources/HIDHopHostKit/Host.swift:52-55`

The helper reads `origin` from the message and uses it for the RP check and the signed client data.
It does not look at who started it. Chrome passes the calling extension's origin as the first
argument (`chrome-extension://<id>/`, seen in the PoC's host log); the helper ignores its arguments
other than `--version` and `--status`. The installed file is mode 755 under `/Library`
(verified on this Mac), so any account can run it.

Attack. The attacker is any program running as the same macOS user (or as another user of the same
Mac while the card is in the reader). It writes one length-prefixed JSON message to the helper's
standard input: `{"op":"get","origin":"https://bank.example","publicKey":{...}}`. No window appears.
With no PIN on the card and a card that counts "in the reader" as presence, the reply is a valid
assertion for any site the card has a key for. The same program could also speak to the card through
PC/SC directly, or load an unpacked copy of the extension (the `key` in `manifest.json` is public, so
the copy gets the pinned ID). So the pinned extension ID keeps out *other installed extensions and
web pages*, and nothing else.

This contradicts the README ("a card left on the reader can't be used silently"). It is true only
against web pages.

Basis: read. A unit test for it is written but did not run. Whether the card demands anything per
request is a hardware question; `docs/javacard-fido2.md` says the applet treats being in the field
as presence.

Fix. The helper cannot make itself a boundary against the user's own programs, and it should not
pretend to. What can be done without loosening anything: (a) refuse to serve unless the first
argument is exactly the pinned extension origin and the parent process is a browser whose code
signature checks out (this raises the bar; it is not a guarantee, and must be described as such);
(b) correct the README and the product text; (c) for deployments that need resistance to local
programs, require a card PIN and turn on the card's own "always verify" option, so the card, not
the helper, enforces it; (d) recommend removing the card after use.

Related: the extension ID's key. The `key` in the manifest is the public half; loading unpacked
needs no private half. If the extension is later published through a store, the store assigns its
own ID unless the same key is used, and the installed manifest would then pin an ID the store build
does not have. That needs settling before a store release (open question 6).

### F4 (Medium) A per-user registration overrides the signed helper, and receives the PIN

`packaging/scripts/postinstall:5-9`, `extension/confirm.js:28-29`, `extension/popup.js:10`,
`extension/status.js:17`, `scripts/install_native_host.sh`, `README.md:90,123`

Chrome looks for a native host in the user's folder before `/Library`; the postinstall script's own
comment says so. Consequences:

- Any program of the user can write `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.hidhop.cryptnox.json`
  pointing at its own program. No privacy permission is needed for that folder. From then on that
  program answers the extension. It can answer `{"need":"pin"}` to make the real window ask for the
  card PIN, and receives it: the PoC's stand-in host (registered exactly this way) logged
  `"pin": "246810"` in plain JSON (`run.log`, I2). It can then forward everything to the real helper
  so nothing looks wrong.
- The postinstall removes the old registration only for the account at the console, and only the
  registration. On this Mac the old Python helper's folder
  (`~/Library/Application Support/Cryptnox/native-host`) is still there after the package was
  installed. Other accounts on the Mac keep both.
- The extension still tells people to bring the old helper back: the popup and the pairing status say
  "run scripts/install_native_host.sh" (`popup.js:10`, `status.js:17`), and the Swift helper answers
  `dongle.send` with "no dongle" (`Host.swift:56-61`), so anyone who wants the phone relay must
  reinstall the Python helper. That reinstalls a per-user registration with the *same host name*,
  and the Python helper then takes the card requests again, with its own RP rule, its test mode
  (F21) and no signature.

Fix. Give the Swift helper a new host name, so no old registration can shadow it, and keep the
phone relay under the old name until it is ported. For managed deployments, set Chrome's policy
`NativeMessagingUserLevelHosts` to false, which closes the override; document that as a
requirement for the tap-only deployment. Remove the "run scripts/install_native_host.sh" texts.
Have the postinstall list (not delete as root) other accounts that still have the old helper, or
ship a per-user cleanup the user runs. State the remaining limit honestly: on an unmanaged Mac a
program of the user can stand between the extension and the helper.

### F5 (Medium) Card access is not serialised

`helper-swift/Sources/hidhop-host/main.swift:44-59` (shared connect, SELECT, no transaction;
`Sources/CPCSC/include/cpcsc.h` does not even declare `SCardBeginTransaction`),
`extension/background.js:39`, `extension/confirm.js:20`, `extension/popup.js:9`

Every `status` is a new helper process that connects in shared mode and sends SELECT for the FIDO
application. `status` is sent for every WebAuthn call of every page while a reader is attached
(no click needed, F2), every 1.5 seconds by every open confirm window, and on every popup open. On
this Mac's log, 532 of 544 lines are `status`. A real operation is several commands (key agreement,
PIN token, the request, possibly chained blocks and GET RESPONSE), with nothing stopping another
process's SELECT from landing in between. A confirm window stops its own polling when "Use" is
clicked (`confirm.js:24`), but not the other windows', the popup's or the background's.

Why it may matter. Many FIDO2 applets regenerate their key-agreement key or drop PIN state on
SELECT. If SELECT lands between "get key agreement" and "get PIN token", the card decrypts the PIN
with a different key, sees a wrong PIN and takes one retry off. Three in a row need the card
removed; eight block the PIN for good, and the only cure is a reset that deletes every passkey. A
page that fires requests in a loop keeps SELECTs coming while the user is typing the PIN. At the
least, operations fail at random when two windows are open. Basis: the lines are read; the card's
reaction is reasoned and is open question 1.

Fix. Hold a PC/SC transaction (or an exclusive connection) for the whole of one operation. Make
`status` not touch the card's applications: reader list and card-present state only, and SELECT
once inside the real operation. Send no `status` for a page request until the user has clicked in
the window. One helper process per request window, not one per poll.

### F6 (Medium) Cross-origin frames, and `crossOrigin:false` always

`helper-swift/Sources/HIDHopHostKit/WebAuthnClient.swift:102`, `extension/background.js:26-45`

The PoC embedded `http://framed.localhost` in a page from `http://localhost` with no `allow`
attribute. `document.featurePolicy.allowsFeature('publickey-credentials-get')` was false in the
frame, so Chrome itself would refuse. The extension raised the window, which named only the frame's
host and not the page around it, and the helper received the `get` (`run.log`, D). The client data
the helper builds always says `"crossOrigin":false` and never has `topOrigin`.

Attack. A hostile page frames a real site's sign-in or "add a key" page, which runs its own script
and calls WebAuthn (some do so on load). The window names the real site. The real site's server sees
`crossOrigin:false` and cannot tell it was framed. The embedding page gets no credential, but it has
caused a sign-in or a key enrolment inside a frame it controls the look of, which is what the
permission policy exists to prevent.

Fix. Pass the frame's position from `sender` (`frameId`, and compare `sender.origin` with the
tab's top origin). For a frame that is cross-origin to its top page: refuse unless the document's
permission policy allows the feature, set `crossOrigin:true` and `topOrigin`, and show both hosts in
the window. Simplest safe first step: card path for top-level frames only.

### F7 (Medium) "Platform only" is ignored by the card path with the switch off

`extension/background.js:38-45`, `helper-swift/Sources/HIDHopHostKit/WebAuthnClient.swift:203-211`,
`extension/inject.js:85-103`, `extension/popup.js:15-27`

PoC: with no site in the switch list, a `create` that asked for
`authenticatorAttachment: "platform"`, hint `client-device` and `userVerification: "required"` was
offered the card, and the helper received the request with those fields in it and nothing acting on
them (`run2.log`, L). So the switch does not govern the card at all. It governs only what is handed
to the browser's own flow after "Use another method" (`inject.js:146`).

View on the switch itself (asked by the extension's author):

- It is not posing. The credential says `authenticatorAttachment: "cross-platform"` and transport
  `nfc`, the AAGUID and attestation are the card's own, and nothing claims to be an Apple or Google
  passkey. A site that checks what it received can still refuse. Found sound on that point
  (`inject.js:64,71`, `WebAuthnClient.swift:263-264`).
- It is the client declining to apply a filter the site asked for. WebAuthn defines
  `authenticatorAttachment` as a filter the client applies. For most sites that is a preference
  about convenience; for some it is policy (a bank that wants a device-bound key with the device's
  own verification). Verification is not lost: `userVerification` is passed on and the "verified"
  flag is checked (`WebAuthnClient.swift:238,317`). What is lost is the site's choice of key type,
  for a site that asked and does not check the answer.
- Under the project's rule (never route around a protection to make a feature work), this is
  defensible only as an explicit, per-site decision by the user, honestly reported to the site, and
  never on by default. The card path fails that today: it overrides the limit everywhere, by
  default, with no word to the user. The popup's sentence "This lifts that limit here, nothing else"
  is also not the whole truth while the card ignores the limit everywhere.
- Who can turn the switch on: the user in the popup; any page of the extension; any content script,
  so a compromised renderer of any site (F18); any program of the user that edits the extension's
  storage files. A page cannot, though it can put text in the popup (F17) and it can read whether
  the switch is on for its site (`allowKeys` arrives in the page world, `inject.js:126,146`).

Fix. Make the card path obey the same rule: when a request is platform-only (attachment `platform`,
hint `client-device`, or only `internal`/`hybrid` transports) and the site is not in the list,
answer `fallback` without a window. When the switch is on, say so in the confirm window ("this site
asked for a built-in passkey; it may refuse this card"). Keep the response honest as it is. The
owner should decide whether the switch belongs in the product at all; the rule's wording allows it,
its spirit is arguable.

### F8 (Medium, privacy) Attestation is passed through to every site

`helper-swift/Sources/HIDHopHostKit/WebAuthnClient.swift:245-249`

The attestation object is built from whatever the card returned (`fmt`, `attStmt`, and the AAGUID
inside `authData`). The site's `attestation` preference is forwarded by `inject.js:32` and never
read by the helper. A site that asks for `"none"` (most do) still receives the card's attestation
statement. Browsers replace it with `none` unless the site asked for it, and Chrome asks the user
before releasing it.

Attack. Any site the user registers with learns the card's model, and, on cards whose applet makes
its own attestation key or certificate per card, a value that is the same at every site: the user
can be linked across sites that compare notes. `docs/card-capabilities.md` records "packed
attestation" for the commercial card; what the Java Card applet sends is open question 3.

Fix. When `attestation` is absent or `"none"`: return `fmt: "none"`, an empty statement, and a
zeroed AAGUID, as browsers do. When the site asks for `direct`, `indirect` or `enterprise`: say so in
the confirm window and let the user decide. This narrows what is disclosed; it weakens nothing.

### F9 (Medium) Not fit to publish as it stands

In the PR's diff:

- `packaging/build_pkg.sh:16` has a personal name as the default of `SIGN_NAME`. Use a required
  variable or a git-ignored local file with an example beside it.
- `helper-swift/Sources/HIDHopHostKit/PublicSuffix.swift:7` uses a first name in an example host.
- `helper-swift/Tests/HIDHopHostKitTests/HostTests.swift:41-71,96,176` and
  `WebAuthnClient.swift:39-40` use a real business's host names, including what reads as one named
  customer's host, and a product name as the RP name. Use `example.com` names.
- Both commits carry a personal author name and a personal-domain email address, which become
  public with the branch. This needs the owner's decision (rewrite before merge, or accept).
- `public_suffix_list.dat` (MPL 2.0) keeps its header, but the repository has no licence file and
  no credit for it in the README.

Outside the diff, already on the base branch, noted for whoever owns it: `docs/card-capabilities.md:13`
prints a card's fixed 7-byte UID (a device serial, and that file itself says the UID lets the card
be tracked), and `tests/allowkeys_browser_test.py:26` uses a first name.

No keys, tokens or signing material were found in the diff or in either commit (searched for key
blocks, key IDs, UUIDs and personal mail domains). The notarization key is taken from the
environment and a path under the home folder at build time, not from the repository.

### F10 (Low) The helper's log

`helper-swift/Sources/hidhop-host/main.swift:73-86`, `helper-swift/Sources/HIDHopHostKit/Host.swift:40,99-106`

What is written, one line per message: time, operation, the origin, and from the reply: reader name,
card yes/no, fallback and its reason, error text and name, PIN needed/wrong, hint, and the first 12
characters of the credential ID. What is not written: the PIN, the challenge, client data, user
names, the user handle (read; `record` copies a fixed list of keys). One exception to "nothing from
the page": the error text can contain the page's RP ID string ("This page may not sign in as ...",
`WebAuthnClient.swift:89`), of any length and with line breaks, so a page can write lines of its own
choosing into the log.

On this Mac: the file is mode 644 and its folder 755, inside `~/Library/Logs`, which is 700. So
other accounts cannot reach it, and every program of the same user can. It had 544 lines, 532 of
them `status` (F5); 12 were `create`/`get`, 9 with a credential prefix. It is never trimmed, and
`uninstall.sh` leaves it.

View. It is a privacy leak at rest, not a tracking channel for sites: a plain-text list of where the
card was used and when, which outlives clearing the browser's history, is copied by backups, and is
readable by any program of the user. The credential prefix ties a line to one account's key. The
project wants an audit trail of key use; this file is not that (anyone can edit it) and should not
be mistaken for one.

What it should keep: by default, nothing about sites. For support: time, operation, outcome class,
helper version; no origin, no credential prefix, no reader name, no `status` lines, no text from the
page. Mode 600 in a 700 folder, capped (for example 256 KB, one old file kept). If a visible history
of sign-ins is wanted, build it as a feature the user can see and clear in the extension, and say
what it holds.

### F11 (Low) Every page can detect the extension and probe for a reader

`extension/manifest.json:13-16`, `extension/inject.js:15,161`, `extension/background.js:39-40`

PoC: `navigator.credentials.__cryptnox` was `true` in a plain page and in a sandboxed frame.
`inject.js` runs in every https frame, so any page and any third-party script in it reads one bit:
this user has HID-HOP. Removing the flag would not hide it: `navigator.credentials` is a proxy and
its `get` is not native code. A page can also learn whether a reader is attached: with none, the
call goes to the browser's own flow at once; with one, a focused window appears (noisy, but it
works). Whether a *card* is present is not sent to the page (`background.js:42`, only to the window).

On the proposed card-only default (phone relay and field labels off): matching every https page in
the page's own world is not justified by that mode. What it exposes on every site is the
fingerprint above, the reader probe and status SELECTs (F5), the window anyone can raise (F2), and a
changed `navigator.credentials` that password managers and sites must live with
(`docs/password-manager-compat.md` is 995 lines of that). `fieldguard.js` matches every http and
https frame as well, and in card-only mode it would still put a content script with extension
privileges in every renderer for a feature that is off (F18).

Fix. In card-only mode register no content scripts in the manifest. Register `inject.js` and
`bridge.js` at run time (`chrome.scripting.registerContentScripts`, world MAIN) only for sites the
user or the deployment's policy has listed, and register `fieldguard.js` only when the phone
features are turned on. The deployment's feature flag keeps working on its own sites and exists
nowhere else. "All sites" can remain a choice the user makes knowingly.

### F12 (Low) The confirm page trusts its URL for what it shows

`extension/confirm.js:2,9-10,29`

The title and the host shown come from the URL's `op` and `origin`; the request sent to the helper
takes `origin` and `publicKey` from session storage but `op` from the URL. PoC: a second window
opened with the same request id and `origin=https://bank.example&op=create` showed "Save a passkey
on your card? bank.example", and "Use" sent `create` for the real requester (`run2`/`run.log`, F).
Web pages cannot open or frame the page (PoC: fetch refused, frame blank; there are no
`web_accessible_resources`). Another installed extension with the `tabs` permission can read the
window's URL, so it learns the id, and may be able to open such a window; that last step was not
tested. The gain is small (the signature is still for the real requester), but the page that asks
for consent should not be steerable.

Also: the window shows the page's host and never the RP ID being signed for, which is what F1
needs to go unnoticed; and a long host name wraps with nothing marking the registrable part
(`ui.css:4`), so `accounts.bank.example.attacker.example` reads as the bank at a glance.

Fix. Put only the id in the URL; read op, origin and RP ID from session storage. Show the RP ID
when it differs from the host. Show the registrable domain in bold and the rest dimmed.

### F13 (Low) A stopped service worker leaves a live window

`extension/background.js:7,43-49,55-59`

The pending request lives in a `Map` in the service worker. PoC with a forced stop
(`ServiceWorker.stopAllWorkers`): the page's call fell back to the browser's own flow at once, the
window stayed, "Use" still made the helper run the `get`, and the result went nowhere (`run.log`, G).
Chrome stops an idle worker after about 30 seconds; that the idle stop does the same was not
waited for (reasoned). A user who takes half a minute to find the card or type a PIN is in this
state: the site is already showing the browser's sheet while the card signs for nobody, and a
`create` leaves an unused passkey on the card.

Fix. Keep the request in session storage and re-attach on worker start, or hold a port open from
the confirm window to the worker while it is up. In `confirm.js`, ask the worker "is this request
still wanted" before touching the card, and close if not.

### F14 (Low) Card state in error text

`extension/inject.js:127`, `extension/confirm.js:38-46`, `WebAuthnClient.swift:156-170`

PoC: the page received `NotAllowedError: This card's PIN is blocked after too many wrong tries.`
(`run.log`, I). The same path carries "key storage is full", "No FIDO2 card on the reader", reader
error numbers and CTAP error codes, and Chrome's own "native messaging host not found". Browsers
give one opaque `NotAllowedError`. These only arrive after the user clicked "Use".

Fix. Show the text in the window, as now; give the page the name and a fixed message.

### F15 (Low) Several readers or cards

`helper-swift/Sources/hidhop-host/main.swift:49-64`

The first reader whose card answers SELECT is used. `status` reports `readers.first`, which need
not be that reader. With one card left in a contact reader and another tapped on an NFC reader, the
operation goes to whichever PC/SC lists first, and the window names the first reader either way. A
registration can land on the card the user did not mean.

Fix. Report the reader that holds the FIDO card; when more than one FIDO card answers, ask which.

### F16 (Low) IP-address hosts

By transcription: `allows(rpID: "1.1", host: "192.168.1.1")` and `("2.3", "10.1.2.3")` are true,
because the list's default rule treats the last octet as a suffix. Two devices on different
addresses ending the same way share an RP ID. Fixed by F1's fix (exact match only for IP hosts).
IPv6 literals were not evaluated.

### F17 (Low) The per-site key, and page text in the popup

`extension/background.js:17-22,32-36`, `extension/popup.js:28-35`

`siteOf` takes the last two labels (three for a short list of country patterns). It ignores scheme
and port and does not know `github.io`, `pages.dev`, `ne.jp` and the like, so turning the switch on
for one tenant turns it on for all of them, and "last request" notes are shared the same way. The
helper already has the real list; the extension should use one too. Separately, the popup prints
`asked.userVerification` as text; it comes from the page with no length or value check
(`background.js:35`). It is set with `textContent`, so no script runs, but a page can make the popup
read "... verification required. Turn on the switch above to continue." Allow only the three known
values.

### F18 (Low) `storage.local` is open to content scripts

Chrome gives content scripts `chrome.storage.local` unless the extension calls `setAccessLevel`; no
call exists in the extension (searched). `bridge.js` and `fieldguard.js` run in every renderer. A
compromised renderer of any site can therefore set `keySites` and `enabled` (the card path) and
`ctxReserved` and `fieldGuard` (the phone path). `ctxReserved` is the phone relay's counter
reservation (`context-bg.js:92-104`); lowering it makes the worker hand out counters it already
used after its next restart, which is the one place where the two paths share state and the card
path's settings sit beside a value the phone path's replay protection depends on. `storage.session`
(the pending requests) is closed to content scripts by default, which is why F12 needs another
extension and not a page. Basis: reasoned from Chrome's documented default; not run.

Fix. `chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })` at start-up, and
give `fieldguard.js` its settings by message.

### F19 (Low) Quiet changes to what the site asked

`WebAuthnClient.swift:191-268,276-333`, `extension/inject.js:52,67`

- `extensions` is never read. A site that asks for `credProtect` with
  `enforceCredentialProtectionPolicy` gets a credential without it and no error; `prf`, `credProps`,
  `largeBlob`, `appid` are dropped.
- Transports are always `["nfc"]`, also for a contact reader. Not a pose as another product, but not
  true either.
- With several passkeys for one site, only the first is returned; the card's "number of
  credentials" is ignored, so the user cannot choose an account.
- `user.id` longer than 64 bytes and a 1-byte challenge are passed to the card; browsers refuse the
  first.
- The window and the helper are named for one card maker ("Use Cryptnox card",
  `com.hidhop.cryptnox`) whatever card is in the reader. The project's own Java Card is not that
  maker's product. Use a neutral name.

Fix. Refuse (`NotSupportedError`) a request whose enforced extension cannot be honoured; report
`smart-card` for contact readers; implement "next assertion" with a chooser; apply the limits
browsers apply.

### F20 (Low) The installer

`packaging/scripts/postinstall:5-9`, `packaging/uninstall.sh:6-10`, `packaging/build_pkg.sh`

- As root it removes `<home>/Library/Application Support/<browser>/NativeMessagingHosts/com.hidhop.cryptnox.json`
  for the account that owns the console. Every folder on that path belongs to that user, who can
  make `NativeMessagingHosts` a link to any folder; root then deletes a file of that one fixed name
  there. Because the name is fixed, the worst outcome found is deleting the package's own
  registration under `/Library` (the browser then finds no helper). Run the removal as the user
  (`launchctl asuser <uid> sudo -u <user> rm -f ...`) and the question disappears.
- The console owner need not be the person installing (remote install, another session in front).
  At the login window it is root, and the script does nothing. A home path with a space is cut
  short by `awk '{print $2}'` and skipped. Other accounts keep the old registration, which keeps
  overriding the new helper for them (F4).
- Installed files on this Mac: `/Library/Application Support/HID-HOP` 755 root:wheel, the helper
  755, the registration 644, parent folders unchanged. Sound. The resource bundle is not signed, but
  it is in a root-owned folder and holds only the suffix list; if it is missing the helper fails
  closed to exact-host matching (`PublicSuffix.swift:11-16`, `WebAuthnClient.swift:44`).
- `uninstall.sh` must be run with sudo, removes only fixed paths under `/Library`, and forgets the
  receipt. It leaves each user's log and the old Python helper.
- `build_pkg.sh` signs only the staged helper and the package; nothing from the repository other
  than the helper, the bundle and `uninstall.sh` is staged, and the stage is a fresh temporary
  folder. It does not check the result (`codesign --verify --strict`, `pkgutil --check-signature`,
  `spctl --assess --type install`) before printing "built"; add that. Whether SwiftPM's resource
  lookup leaves the build machine's folder path inside the binary was not checked (open question 5).
- Brave's system-wide folder (`/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts`)
  was not confirmed against Brave.

### F21 (Low) The Python helper's test mode

`helper/native_host.py:136-150`, `scripts/install_native_host.sh:45`

With `CRYPTNOX_HOST_FAKE=1` in the browser's environment the Python helper swaps the card for a
software one and loads its state with `pickle.loads` from `/tmp/cryptnox-fake-card.pickle`, a path
any account can write: code execution as the user for whoever gets there first. The installer copies
`tests/fake_card.py` next to the installed helper. It needs the environment variable, so it is not
reachable in a normal session, but test doubles should not ship. Nothing in the PR's Swift helper
reaches the Python code; it is reached only through a per-user registration (F4).

### F22 (Low) PIN handling

`extension/confirm.html:12-15`, `extension/confirm.js:28-35`, `WebAuthnClient.swift:132-152`

Found sound: the PIN is typed in the extension's own window, goes to the helper over the browser's
pipe (not on a command line), is hashed and encrypted under a fresh key agreement before it reaches
the reader, and is not logged or stored. Protocol 2 is preferred; the fallback to protocol 1
happens only on "not supported" errors, so one wrong PIN costs one retry (read; test written, not
run). Tokens are asked with a permission and the RP ID when the card offers that
(`WebAuthnClient.swift:144-146`), and die with the helper process.

Weak points: the window never shows how many tries are left, so a user can walk into a blocked card
without warning; after an error the PIN stays in the field until the window is closed
(`confirm.js:38-44`); and a small browser window that asks for a card PIN is easy for any site to
imitate with `window.open`. A page cannot make the real window ask for a PIN it will see, and cannot
burn retries by itself (a person must type). A program of the user can burn retries through the
helper (F3) and capture the PIN (F4).

Fix. Show retries left before asking (CTAP "get retries"); clear the field on every reply; say in
the window that the card's PIN is only ever asked in this window, and consider asking for it in the
toolbar popup, which a page cannot draw.

### F23 (Low) Denial of service from any page

Unlimited focused windows (F2). Each pending request stores the page's whole options object in
session storage (`background.js:44`); the area holds about 10 MB, so a page that leaves large
requests pending makes every other site's request fall back. The helper waits up to 30 seconds for
a card (`Host.swift:31,68-92`) with the window's buttons disabled. A long `allowCredentials` list is
tried one entry at a time, each a full card operation (`WebAuthnClient.swift:303-312`). Fix with
F2's limits, a size cap on the request, and a cap on the list.

### F24 (Low) Sandboxed frames

`extension/inject.js:115`, `extension/bridge.js:7`

Both test `location.origin === 'null'`, but in a sandboxed frame `location.origin` is the URL's
origin and only `self.origin` is `"null"`. The message is posted to an origin the frame does not
have and is never delivered: the PoC's call in a sandboxed frame was still pending after 3 seconds
with no message to the helper. No security loss (it fails closed), but WebAuthn never answers there.
Test `self.origin`, and answer such frames with `fallback` straight away.

---

## The posted-message claim (asked by the extension's author)

Claim: any page can post the bridge's `__cryptnox` request, but only to the same effect as calling
`navigator.credentials`.

Tested (`run2.log`, K1 to K7, and `poc3.py`):

- A posted message with its own `origin`, `pin`, `frameId` and `sender` fields, top level and inside
  `publicKey`: the window named the real page, the helper received the browser's origin, and no
  top-level `pin`. The bridge forwards only `op` and `publicKey` (`bridge.js:6,9`), and the helper
  reads `pin` only at the top level (`Host.swift:55`). Sound.
- `op: "status"` and `op: "dongle.send"`: refused in the background, nothing reached the helper
  (`background.js:38`). A posted `type: "confirm-result"` was ignored; the bridge sets the type
  itself. Sound.
- From a sandboxed frame: no window, nothing to the helper (`background.js:13,38`). Sound.
- The window cannot be skipped: every path to the helper's `create`/`get` goes through `confirm.js`.

So the claim holds against the extension's own wrapper, which adds no checks of its own. It does
not hold against the browser's `navigator.credentials`, which is the comparison that matters. Either
way in, the request escapes these browser rules: a user gesture and a focused, visible document
(F2); the permission policy for frames (F6); the RP ID rule (F1, F16); argument checks (a `publicKey`
that is a string or missing still raised the window, K6 and K7; a 300-byte user id and a 1-byte
challenge reached the helper, K5); platform-only filtering (F7); attestation stripping (F8). The
fix is to apply those rules in the background and the helper, not to hide the message.

## Found sound

- **Origin at each hop.** Background takes `sender.origin`, which the browser sets
  (`background.js:26`); stores it in session storage, which content scripts cannot read by default
  (`background.js:44`); the confirm page sends the stored origin, not the URL's
  (`confirm.js:27-29`). Nothing from the page can state an origin (PoC K1).
- **Result channel.** `confirm-result` is accepted only for a live random id and only from a sender
  whose URL is the extension's `confirm.html` (`background.js:55`). Web pages cannot load that page
  (PoC N; no `web_accessible_resources`). There is no `externally_connectable` and no
  `onMessageExternal` or `onConnectExternal` listener, so other extensions and pages cannot message
  the worker (PoC E).
- **Opaque origins.** Sandboxed frames report origin `null`, which is not https, so they get
  `fallback` (`background.js:13,38`). `data:` and `blob:` documents get no card scripts
  (`manifest.json:13-16` has no `match_origin_as_fallback` for them).
- **Prototype tampering.** `inject.js` runs in the page's world with no privilege. A page that
  replaces prototypes before or after it can change only what its own calls send; origin and consent
  are decided outside the page.
- **Client data.** Built from fixed strings, the re-encoded challenge and the origin, JSON-quoted
  (`WebAuthnClient.swift:94-103`); the exact bytes hashed are the bytes returned. Its one fault is
  the fixed `crossOrigin` (F6).
- **Reply binding.** The helper refuses a reply whose RP ID hash is not the one it asked for
  (`WebAuthnClient.swift:237,316`) and refuses a "verified required" request when the card's flag is
  not set (`:238,317`). It never sets a flag itself.
- **No posing.** `authenticatorAttachment` is `cross-platform`, the AAGUID and attestation are the
  card's own, no other vendor's identifiers appear, and nothing claims to be a platform passkey
  (`inject.js:64,71`; `WebAuthnClient.swift:263`).
- **Registry names.** `github.io`, `co.uk`, wildcard rules and their exceptions are refused or
  allowed correctly by the transcription; an empty or missing list fails closed to exact host
  (`WebAuthnClient.swift:44`). Unicode RP IDs do not match punycode hosts (fail closed).
- **CBOR reader.** Every length is checked against what remains before use
  (`CBOR.swift:124-128,165,168`), depth is capped at 16 (`:142`), indefinite lengths, tags and
  floats are refused (`:137,150,170`), negative values cannot overflow (`:157-158`). Read only; the
  fuzz test is written and did not run.
- **APDU layer.** Reply loops are bounded (64 GET RESPONSE rounds, 200 "still working" rounds,
  `Card.swift:77-83,103-107`); status bytes are required (`:54`); the reader buffer is larger than
  any short reply (`main.swift:18`).
- **Framing.** A message over 1 MiB, of zero length, cut short, or not a JSON object ends the
  helper without a reply (`Host.swift:115-125`). Read only.
- **PIN transport.** See F22's first paragraph.
- **Installed modes and owners**, and the package's contents: see F20.
- **Secrets.** None in the diff or the two commits.

## Open questions (need hardware, a real browser, or a decision)

1. Does the card's applet regenerate its key-agreement key or drop PIN state on SELECT, and does a
   mismatched PIN decryption take a retry off? This decides whether F5 can block a card.
2. Does the applet require anything per request on a contact reader, or is a card left in the reader
   present for every request (F2, F3)? Does it sign `get` without a PIN when a PIN is set and the
   site says "discouraged"?
3. What does the Java Card applet return as attestation: none, self, or a per-card certificate (F8)?
4. Where does Chrome place the confirm window on a real desktop, and can a page predict it well
   enough for a double-click to land on "Use" (F2)? Does an idle service worker stop while the
   window is open on current Chrome (F13)?
5. Does the shipped binary contain the build machine's folder path (SwiftPM's resource accessor)?
   Run `strings` on the built helper and look for a home-folder path before the package is published.
6. Which extension ID will a store build have, and who holds the private half of the manifest
   `key`? The installed registration pins one ID.
7. Can another installed extension open this extension's `confirm.html` in a window (F12)?
8. Brave's system-wide native host folder (F20).
9. The Swift unit tests and the review's extra tests: run
   `tools/team/team build swift test` in `/tmp/hhsec-pr1/helper-swift` when the build cap is free,
   and read the lines starting `CRITIC`.
