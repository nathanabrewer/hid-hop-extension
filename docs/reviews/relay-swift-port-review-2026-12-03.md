# Adversarial review: the phone relay in the Swift helper (design, nothing built)

Date: 2026-12-03. Reviewed: the relay-port design note (one page, kept outside the repository; its content is summarised in the findings below).

Read, never built or changed:

- helper repository at `cbf05f2`: `helper/dongle_link.py`, `helper/native_host.py`,
  `tests/dongle_link_test.py`, `helper-swift/Sources/hidhop-host/main.swift`,
  `helper-swift/Sources/HIDHopHostKit/Host.swift`, `extension/context-bg.js`, `hopctx.js`,
  `background.js`, `manifest.json`, `packaging/build_pkg.sh`;
- phone app repository at `9f4643e`: `docs/browser-context.md` and both reviews of 2026-11-14;
- firmware at `stick-a-board` (`ab76f07`), `origin/master` (`dcd2630`) and `6d9b862`, the commit
  the published image names as its source (`origin/master:docs/firmware/build-info.json`).

No dongle, phone, reader or card was touched. Two things were run, both on invented strings in
`/tmp/hhsec-relay/`: the Python regular expression, and a Swift program testing string and
regular-expression behaviour. Every finding is marked **verified** (read in the code named, or
run as just described) or **reasoned** (follows from the code, not run).

## 1. Answers to the three questions

**1. Port as-is? No.** The line filter is sound and should be kept. Four things stand in the way
of "as-is":

- The far end is not what the design says. The lines are authenticated, not sealed: field kind,
  flags, time, counter and tab token travel in clear (R2). The firmware image published for the
  original product forwards them to the most recent Bluetooth connection, and an unpaired device
  in radio range can become that connection and subscribe (R1). The earlier review said an
  unbonded device cannot subscribe; that is true of the firmware it read, not of the published
  one.
- "A product name containing HID-HOP" also selects a unit in update mode and the secure-element
  provisioning image, so relay lines would be written into those serial channels (R3).
- The identity the helper would hard-code in a signed program is another organisation's USB
  vendor and product ID, with an either/or rule a look-alike satisfies by name alone (R4, R5).
- The helper is the only boundary a compromised extension cannot change, and it has no rate
  limit and a looser shape than any real message needs (R6).

Port it with R3 to R9 fixed in the helper, the wording of R2 corrected, and the relay off in the
helper until the person turns it on outside the browser (question 3). R1 needs a firmware change;
until then the relay should not be described as private from nearby devices.

**2. Per batch with a 3-second idle close, or per message? Per message.** Open, check the
device, write, wait for the output queue to empty (bounded), close, all on one thread. The idle
timer buys nothing: while a login field has focus the extension sends every second
(`context-bg.js:22`), so the port is held open the whole time anyway, and other tools are not
locked out only because nothing asks for exclusive access. The timer adds a second thread that
can close the descriptor during a write (R8) and a descriptor held across an unplug. One
condition, for the bench run: confirm that closing right after the write does not lose the line
and that opening up to four times a second does not disturb the dongle (each open raises DTR and
the firmware answers with a `connected` event, `jsonl_serial.c:247-251` on `stick-a-board`). If
that fails, keep the idle close, but with every use of the descriptor on one serial queue and
the device identity checked again for each batch.

**3. Refuse `dongle.send` in card-only mode? Yes, but only if the helper learns the mode from
somewhere the browser cannot write.** The mode as proposed lives in the extension's storage. A
helper told "card-only is off" in a message, or told nothing, is trusting the party the filter
exists to distrust; a check like that must not be called a protection. The version that is one:
a relay switch owned by the helper (a file under `/Library/Application Support/HID-HOP/`
writable only by an administrator, set by an installer choice or `hidhop-host --relay on|off`),
default off. While it is off the helper answers `dongle.send` with a fixed refusal and
`dongle.status` with "relay off" without looking at USB devices at all. The extension's own
card-only setting stays as the user-facing default; the helper's switch is the part a
compromised extension cannot flip. This also matches what the installer says the helper is: its
manifest describes it as "FIDO2 cards in a USB reader" (`packaging/build_pkg.sh`, R15).

## 2. Findings

| Id | Severity | Finding | Basis |
|---|---|---|---|
| R1 | High | Published firmware forwards relay lines to the latest Bluetooth connection; an unpaired nearby device can take that place, subscribe and read them, and the phone hears nothing | Verified by reading; not run |
| R2 | Medium | "Sealed" is not true: lines are authenticated, not encrypted; kind, flags, time, counter and tab token are readable | Verified |
| R3 | Medium | The name rule also matches update mode and the provisioning image; relay lines would be written into those serial channels | Names verified; effect reasoned |
| R4 | Medium | The dongle's identity is Nordic's vendor/product ID or a name; a look-alike needs only one of the two | Verified (rule); effect reasoned |
| R5 | Medium | With several matching devices the choice is undefined, and `ok: true` is reported for the wrong one | Verified (Python); reasoned (Swift) |
| R6 | Medium | No rate limit and a looser shape than real messages: a compromised extension gets an unmetered data channel to the radio and can stall the phone's view | Verified |
| R7 | Medium | Card-only mode cannot be enforced by the helper on the page's word | Reasoned |
| R8 | Medium | The idle-close timer can close the descriptor during a write; the number is reused and the bytes go elsewhere | Reasoned |
| R9 | Medium | Swift string and regular-expression defaults let non-ASCII and line terminators through a filter that looks strict | Verified (run) |
| R10 | High (when the setting is on) | With "Start sign-ins without a tap", a browser message alone is permission to type; the helper cannot help | Setting verified; behaviour from the design text |
| R11 | Low | Python `re.match` with `$` accepts one trailing newline; effect is one blank line | Verified (run) |
| R12 | Low | A partly written line stays in the dongle's line buffer and joins the next writer's line | Verified (firmware); reasoned (effect) |
| R13 | Low | `dongle.status` returns the device path (it contains the unit's serial number) and exception text | Verified |
| R14 | Low | A refused request leaves no trace | Verified |
| R15 | Low | The installer and the helper describe a card helper; the relay is a capability they do not state | Verified |

### R1. High. The far end on published firmware

Where: `6d9b862:src/ble_hid_service.c:76,85` (command and subscribe writes need no encryption),
`:208` (`current_conn` is overwritten by every new connection), `:132` (one subscription flag for
all connections), `:548-565` (`ble_hid_service_send_jsonl` notifies `current_conn`);
`prj.conf:40` (`CONFIG_BT_MAX_CONN=2`). The same permissions are on `origin/master`
(`src/ble_hid_service.c:64,73,132`).

Attack, original product on the published image:

1. The owner's phone is connected to the dongle. The attacker, in radio range and never paired,
   connects as the second connection. `connected_cb` makes it `current_conn`.
2. It writes the subscribe descriptor. No encryption or pairing is asked for.
3. Every relay line the helper writes is now notified to the attacker. The phone receives none,
   and after 2.5 seconds treats it as "no field has focus".
4. The attacker reads, per message: that a username, password or code field took focus, when,
   the flags (R2), a counter that counts the owner's focus events, and a tab token that links
   messages from one tab on one site. Not the site.
5. When the attacker disconnects, the shared flag is cleared (`:241` onward) and the phone stays
   deaf until it reconnects or subscribes again.

On `stick-a-board` the subscribe write needs an authenticated link
(`src/ble_hid_service.c:94`) and the build enforces subscription
(`CONFIG_BT_GATT_ENFORCE_SUBSCRIPTION=y` in the local build configuration), so the unpaired
device reads nothing; but it still replaces `current_conn` (`:227`) and silences the relay. That
fails safe: nothing is typed.

Not run: whether the dongle still advertises with one phone connected. The earlier review
expected it with these settings and did not test it either.

Fix, weakening nothing: in firmware, forward only to connections that are authenticated at the
level commands need and subscribed, never to "the latest"; keep the flag per connection. In the
helper and extension: relay off by default (question 3), and no claim that nearby devices learn
nothing until hardware shows it. If the helper is to refuse older firmware it needs a way to
tell without reading the port; a USB device release number set by the firmware is one. Not
settled here.

### R2. Medium. The lines are not sealed

Where: `extension/hopctx.js:72-89`. The body is version, time, counter, kind, flags, state,
element, tab, then keyed fingerprints and an 8-byte MAC. Nothing is encrypted. The relay
design's own limits say so ("what an observer of the line sees"), and its section 8 lists
sealing as not taken. The port's design says "the payload is sealed" and "a device that claims
the same USB IDs receives only sealed lines".

Effect: anyone who receives the lines (R1, R3, R4, a second phone) reads the fields above. The
two sizes also differ: one line for "focus left" and hello (25 bytes), two for a focused field
(57 bytes).

Fix: say "authenticated, with the site hidden" wherever "sealed" is written, in the design, the
code comments (`dongle_link.py:5`, `context-bg.js:17`) and anything customer-facing. Encrypting
the body is the real fix and needs the larger notify size the relay design already asks of the
firmware.

### R3. Medium. The name rule selects units that are not running the relay

Where: `dongle_link.py:39-40` (manufacturer plus product, upper-cased, contains "HID-HOP"); the
design keeps "a USB product name containing HID-HOP". Firmware names on `stick-a-board`:
`child_image/mcuboot.conf:51-52` ("HID-HOP Pro update mode", the boot loader's serial update
channel), `profiles/stick-a-provision.conf:11` ("HID-HOP PROVISIONING", an image that can write
and permanently lock a secure element), `profiles/fido2-lab.conf:13`, `profiles/stick-a-dev.conf:5`.
Every build sets the manufacturer to "HID-HOP" (`prj.conf:116`), which the Python rule also
matches.

Attack (an accident, no attacker needed): a unit is in update mode while the web flasher uploads
an image through the same browser, or a bench unit runs the provisioning image. A login field
has focus in any window. The helper finds the unit by name and writes a relay line every second
into the channel the update or provisioning tool is using. Two writers on one port are not
kept apart (R12), so a line can land inside a frame.

Effect, reasoned: a damaged update frame or provisioning line. Images are signed and
provisioning lines carry a hash, so the expected result is a refused step, not a wrong write;
that has not been tested and an irreversible step should not depend on it.

Fix: an exact allow-list of product strings that run the relay (today "HID-HOP"), compared as
bytes, never "contains", never the manufacturer string alone. Update, provisioning and lab
builds are then never written to.

### R4. Medium. Another organisation's USB identity, and an either/or rule

Where: `dongle_link.py:28-29,40`; design, "match vendor 0x1915 / product 0x520F, or a USB
product name"; firmware `prj.conf:117-118`.

0x1915 is Nordic Semiconductor's vendor ID. The project's rule is no other vendor's USB IDs as
its own identity. The firmware already breaks it; the port would write the same pair into a
signed, notarized program as "this is a HID-HOP". Any board running other firmware under that
pair is taken for one, and when the firmware moves to its own ID the shipped helpers stop
finding it.

Look-alike: any USB device that reports that pair, or only a product name containing
"HID-HOP", is written to. It receives the lines (R2), and if it is chosen ahead of the real
dongle (R5) the phone hears nothing while the toolbar shows a dongle plugged in. It cannot
answer the helper, which never reads. If it stops reading, each write waits out its one-second
limit and messages queue behind it.

Fix: require all of the ID pair, the exact product string and the exact manufacturer string, on
the nearest USB device above the serial service (not any ancestor, so a hub or a non-USB port
never matches). Keep the pair in one table so it changes with the firmware. Raise the vendor ID
with the firmware lane as its own item; whether Nordic's terms allow this pair in a product was
not settled here.

### R5. Medium. Several matching devices

Where: `dongle_link.py:38-41` returns the first of an unordered list; the design says nothing.

Two units plugged in (a bench unit and the owner's, or a look-alike): which one gets the lines
is up to enumeration order. The phone only accepts messages through the dongle it paired
through, so the feature fails silently while `dongle.sent` says `ok: true`.

Fix: when more than one device matches, write to none and return a fixed error ("several
dongles"). Do not write to all of them: that widens R4.

### R6. Medium. The helper trusts the extension for rate and shape

Where: `dongle_link.py:26,60-63` (1 to 8 lines, 3 to 41 characters, no rate limit); the only
limits are in the extension (`context-bg.js:22-23,176-179`).

A real message is exactly one line of 3+34 characters (25 bytes) or two lines of 3+38
characters (57 bytes), with one tag, indexes 0 and 1, and a count equal to the number of lines
(`hopctx.js:103-107`).

Attack, compromised extension: send `dongle.send` in a loop, 8 lines each, 41 free characters
per line. (a) The phone's reassembler and the dongle's notify queue are flooded; genuine
messages, including "focus left", are lost. This fails safe but it is the extension, not local
malware, doing it through the helper. (b) The same path is a data channel out of the browser
that no network monitor sees: about 30 bytes per line to whoever receives the notifications
(R1) or to a look-alike device (R4).

No web page can do this: lines are built only in the background script, external messaging is
not enabled, and a page controls only the kind and flag numbers of a message for its own origin
(`context-bg.js:188-211,234-235`; `manifest.json`).

Fix: in the helper, accept only the two real shapes (line count 1 or 2, equal tags, index and
count digits consistent, exact payload lengths), and a rate limit above the extension's own
(for example 8 messages a second, short burst), answering a fixed "rate" error without touching
the port. A new message format then needs a new helper, which is right for a boundary.

### R7. Medium. Card-only mode

See answer 3. The helper cannot know the extension's setting without trusting the extension.
A flag in the request, or the absence of requests, enforces nothing. Fix as in answer 3. If the
helper-owned switch is not built, the helper should make no claim about card-only mode.

### R8. Medium. The idle-close timer

Where: design, "the 3 s idle close runs on a timer"; `main.swift:105-108` handles requests on
one task; `Host` is a struct with no shared state today.

Python holds a lock around every use of the port (`dongle_link.py:64,105`). The design does not
say what replaces it. If the timer closes the descriptor while a write is in progress on another
thread, the number is free; the next `open` in the process (the log file in `writeLog`, a smart
card connection) can receive it, and the rest of the write goes there. A descriptor held for
three seconds also outlives an unplug; a path remembered instead of a descriptor can name a
different device after re-enumeration.

Fix: answer 2 (no timer). Either way: one owner for the descriptor; find, open, verify (a
character device whose device number matches the service just matched) and write in one
operation; never keep a path.

### R9. Medium. Swift's string defaults

Run in `/tmp/hhsec-relay/sw/t.swift`:

- `"\u{212A}" == "K"` is true (Kelvin sign), also as `Character`, and a `Set<Character>` of the
  64 allowed characters contains it. A filter written with `Character` or `String` equality
  passes a line that is three bytes longer than it looks and not ASCII.
- `NSRegularExpression` with `^…$` accepts the line followed by `\n`, `\r`, `\r\n`, U+000B,
  U+0085 or U+2028: the Python slip (R11), wider.
- `"\r\n"` is one `Character` and `isASCII`; so is NUL.
- `NSString.hasPrefix` ignores a leading U+FEFF.

The design says full-string, `\z`, ASCII only, which is the right intent. The risk is in how it
is written.

Fix: no regular expression and no `String` comparison. Take the UTF-8 bytes; check them one by
one against the fixed prefix, the allowed 64 bytes and the fixed suffix; then write bytes the
helper builds itself from its own constants and the checked payload, not the string it was
given.

### R10. High when the setting is on. A browser message that is permission to type

Where: phone app `BLEHIDBridge/BLEHIDBridge/Vault/VaultSetupViews.swift:254` ("Start sign-ins
without a tap"), `VaultItemViews.swift:305`; `docs/browser-context.md` section 5.3 and 7. Off
by default and per login. The phone's code was not read for this review.

The extension's keys cannot be exported but can be used. A compromised extension can produce a
valid message for any origin and send it through the helper as perfectly shaped lines. With the
setting on, for a login marked for it, the phone types with no one asked. The helper's filter is
no defence, and the design's sentence "a compromised extension can't type through the helper" is
true only of typing commands.

This is not new and the app warns about it. It is listed because the rule is that a message
from the browser must never by itself be permission to type, and the port puts the relay back
on every Mac that installs the package.

Fix: the owner's call, outside the helper: remove the setting, or tie it to something the
computer cannot forge. In the port's design, narrow the sentence to what it means.

### R11. Low. The trailing newline (the author's finding: confirmed)

Run with Python 3: `RELAY_LINE.match` accepts the line plus one `\n`; `fullmatch` does not. It
refuses `\n\n`, `\r`, `\r\n`, a leading newline, an embedded newline, NUL, U+2028, the Kelvin
sign and full-width letters. The write is then the line and two newlines
(`dongle_link.py:72`). The firmware skips empty lines (`jsonl_serial.c:268` on `stick-a-board`,
`:160` on `origin/master`). Effect: nothing. Fix with `fullmatch` as proposed, and add the case
to the test.

### R12. Low. Half lines and two writers

Where: `stick-a-board:src/jsonl_serial.c:257-285`: the line buffer persists across opens;
`:300-315`: any line containing `"to":"phone"` goes to Bluetooth, before local commands are
looked at. `dongle_link.py:87` opens without exclusive access, as will the port.

If a write times out part-way, the half line stays in the dongle and the next writer's line is
joined to it. Whatever is joined to a relay line is sent to the Bluetooth side, not run. So the
failure direction is safe for typing, but another tool's command (which can carry a mesh PIN,
`jsonl_serial.c:1205`) can be diverted to the phone, or to the device in R1.

Fix: write each line with one call and treat a short write as an error to finish, not abandon
(keep the port open and complete that line within a bound). Do not send a leading newline to
"clear" the buffer: it would run someone else's half-written command. After a timeout, refuse
further sends for a few seconds without touching the port, so a stalled device does not build a
queue of stale messages.

### R13. Low. What the answers reveal

`dongle_link.py:54,56`: `dongle.status` returns the device path and, on error, the exception
text. On macOS the path contains the unit's serial number. The extension uses only whether it is
set (`context-bg.js:61`). Fix: return a boolean and a fixed list of error words for both
operations.

### R14. Low. Refusals are silent

`Host.swift:40` skips the log for every `dongle.` operation, as Python does. Not logging traffic
is right. A refused line is the one sign that something asked the helper for a line it should
never be asked for. Fix: count refusals and write at most one line a minute with the count and
the reason word, never the content.

### R15. Low. What the installed program says it is

`packaging/build_pkg.sh` writes "FIDO2 cards in a USB reader, for sign-in on web pages" into
the browser manifest; `Host.swift:57-58` says the relay is not part of the program. A helper
that writes to the dongle must say so there, on the install page and in the privacy text, and
only after the hardware run.

## 3. What is sound

- The line shape. No byte the helper can emit forms a local command: the fixed text has no
  `"cmd"`, the payload alphabet has no quote, and the firmware routes any line containing
  `"to":"phone"` away from local handling. Maximum line is 62 bytes, the notify limit.
- Validation of the whole batch before the port is opened; nothing is written on refusal
  (`dongle_link.py:60-63`, tested).
- The helper never reads the port and holds no key.
- Dropping the `HIDHOP_DONGLE_PORT` override from the shipped program: a strengthening. Nothing
  else the Python version had is lost, provided the lock (R8) is replaced.
- Web pages cannot reach `dongle.send`; pairing messages are accepted only from the extension's
  own pages; the site comes from the browser's origin for the frame.
- Relay traffic is not logged.
- Stated limits (same-user programs can open the port and use the stored keys) are stated
  honestly and are not made worse by the port.

## 4. Tests to add

Helper unit tests (fake port; assert nothing written on every refusal):

1. Line followed by `\n`, `\r`, `\r\n`, `\n\n`, U+000B, U+000C, U+0085, U+2028, U+2029, NUL;
   the same in front; NUL in the payload.
2. Kelvin sign, full-width letters, a combining mark after a letter and after `}`, a leading
   U+FEFF, a zero-width space, a character outside the basic plane, JSON `\u0000` and `\u000a`
   escapes inside the string.
3. Payload of 2 and 42; `=`, `+`, `/`, space, quote, backslash in the payload.
4. Key order swapped, extra key, duplicate `"to"`, `"to":"local"`, upper-case keys, spaces
   after colons.
5. `lines` as a string, number, object, null, nested array, mixed types, 0 lines, 3 lines and 9
   lines; two lines with different tags, wrong index, wrong count, wrong lengths.
6. Two `lines` keys in one request: what is checked is what is written.
7. One good line with one bad line: nothing written.
8. More than the rate limit in a second: refused, port untouched.
9. Bytes written equal the constants plus the payload plus one `\n`, exactly.
10. Finder (fake registry): ID pair with wrong name; right name with wrong ID; "HID-HOP Pro
    update mode"; "HID-HOP PROVISIONING"; manufacturer only; two matching units; a non-USB
    serial port: none selected.
11. Write that never completes: returns within the bound, port closed, next sends refused for
    the cool-down, no descriptor left open.
12. Relay switch off: `dongle.send` refused and no USB lookup made; `dongle.status` says so.
13. A message arriving during a close (if a timer survives): no write to a closed descriptor.
14. Python: `fullmatch`, with test 1's newline case added to `tests/dongle_link_test.py`.

Bench (the bench lane's units only):

15. Published image: with the phone connected, does the dongle still advertise; can a second,
    unpaired central connect, subscribe and receive relay lines; does the phone stop receiving.
16. The same on `stick-a-board`: the second central receives nothing; note whether the phone's
    relay stops.
17. Per-message open and close at four a second for ten minutes: no lost lines, no effect on
    typing, the signing console still usable beside it.
18. A unit in update mode during a flasher upload, with a login field focused: the helper
    writes nothing to it.

## 5. Not settled

- Whether the published dongle keeps advertising with one phone connected (R1 depends on it).
- `origin/master` calls `ble_hid_service_send_jsonl` (`src/main.c:220`) but no file on that
  branch defines it. R1 for the published product rests on `6d9b862`, which
  `docs/firmware/build-info.json` names and which is not an ancestor of `origin/master`. Which
  source the image people actually flash was built from should be confirmed by the firmware
  lane.
- Whether the phone's link to a published dongle is encrypted at all (nothing in that firmware
  requires it); if not, a passive listener reads the lines without connecting.
- Whether the phone can be made to accept a dongle impersonator on published firmware, and so
  receive held-back lines; the phone's binding of a pairing to a dongle was not read.
- USB IDs the boot loader reports in update mode (not set in `child_image/mcuboot.conf`).
- Whether closing a macOS serial port straight after a write can drop or block on unsent bytes.
- Whether Nordic's terms allow 0x1915/0x520F in a product.
