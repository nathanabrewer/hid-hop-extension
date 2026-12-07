# LMS signer on a Java Card (bench test)

A capability test: can a JCOP 4 card hold a stateful hash-based signature key (RFC 8554 HSS/LMS),
make it from its own random generator, keep the private part to itself and sign, without ever
using a one-time key twice? The design, the state rules and what is not claimed are in
[DESIGN.md](DESIGN.md); read it first.

- Test keys only, on a bench card. No SP 800-208, FIPS 140 or other conformance claim.
- Nothing in this repository loads it onto a card. A bench card gets it only through the project's
  bench process, with loading and deleting approved by the owner, and the card is left blank.
- It is not part of the extension, the helper or the FIDO2 card path.

Every safety property in DESIGN.md is designed, and checked in the simulator below; none has been
seen on a card yet.

## What's here

| Path | What |
|---|---|
| `src/` | the applet (`LmsApplet`): the only code in the card build |
| `desk/` | desk-only subclasses for jCardSim: `LmsKatApplet` (RFC 8554 Test Case 2's parameters and values), `LmsDeskApplet` (the card's parameters, a repeatable generator, tear and fault points), `CanaryApplet` and `DeskCard` (the card's reset and rollback, which the simulator lacks), `SimTransport` (the card runner's way to the desk applet, with emulated card pulls) |
| `host/` | `LmsVerify`, an HSS/LMS verifier written from RFC 8554, independent of the applet's code; `LmsCardRun`, the card sitting's runner, and its PC/SC transport |
| `test/` | `LmsVerifyTest` (the verifier on the RFC's cases), `LmsDeskTest` (the applet in jCardSim), `LmsCardRunTest` (the runner's command guard) |
| `test-bc/` | `BcCrossCheck`: Bouncy Castle's verifier beside this project's (compiled only when given the jar) |
| `rfc8554-vectors.py` | reads RFC 8554's test cases from the RFC's text |
| `run-desk-tests.sh` | runs all of the above, and the runner against the desk applet |
| `build-cap.sh`, `check-listing.sh` | the card build (`src/` only) and its listing checks |
| `run-card.sh`, `SITTING.md` | the runner on a card on a PC/SC reader, and the sitting's plan |

## Commands

CLA 0x80. Full rules in DESIGN.md section 2; status words: no key 6A88, out of order or a tree
owed 6985, used up 6984, a failed on-card check 6F00, no generator or no P-256 6A81.

| INS | What | Answer |
|---|---|---|
| 70 | key generation (P1 = 01 to replace a key) | |
| 71 | one step of the tree owed, up to P1 leaves | the tree owed after the step: kind (0 none, 1 top, 2 bottom), number, progress, leaves (7 bytes) |
| 72 | public keys | HSS public key (60 bytes), then the P-256 point (65 bytes) |
| 73 | sign, begin (P1 = 01: also P-256) | leaf index, signatures left (2 + 2 bytes) |
| 74 | sign, message: up to 240 bytes | |
| 75 | sign, finish | the HSS signature's length (2 bytes) |
| 76 | read the signature from offset P1-P2, up to 240 bytes | |
| 77 | read the P-256 signature (DER) | |
| 78 | status | key state, next, left, the tree owed (7 bytes), free transient and persistent memory, the generator (06 key generation, 03 true random), P-256 present, session state, the four type codes, signatures per key, current and bottom tree (29 bytes) |

## Running the desk tests

```sh
JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar RFC8554_TXT=/path/to/rfc8554.txt \
  BC_JAR=/path/to/bcprov-jdk18on-1.87.jar ./run-desk-tests.sh
```

jCardSim (Apache-2.0) and Bouncy Castle (an MIT-style licence) aren't kept here; download them from
their projects. The RFC's text is at https://www.rfc-editor.org/rfc/rfc8554.txt.

What the desk run covers (DESIGN.md section 6):

- RFC 8554 Test Case 2, byte for byte: the applet, given the test case's parameters and random
  values, makes the RFC's public key and signature, reaching the RFC's leaf by burning 100 leaves
  through its own commands.
- Tears (an exception at a named point, then a reset) in 0x70, 0x71, 0x73 and 0x75; injected
  faults in 0x75; sessions across deselects; 0x76's bounds; and one key signed to the end (all
  1,024 leaves, every signature checked).
- Over every run: no (tree, leaf) pair is released twice, each top leaf signs one bottom public key,
  `next` never goes down, and both verifiers accept every signature the applet released (and refuse
  tampered copies of each).
- The card sitting's runner, against the desk applet: its command guard, a whole session (key,
  signatures of six message lengths, the refusals, a pull after a draw step), and 15 emulated card
  pulls in each of its five phases.

What the simulator can't show, left to the card sitting:

- jCardSim 2.2.2 has no ECDSA with SHA-256, so the P-256 signature (P1 = 01, 0x77) runs only on the
  card; at the desk only its refusal is checked.
- It doesn't clear transient memory on a reset or a deselect, and doesn't roll back a transaction a
  tear left open. `DeskCard` does what a card does there (the applet saves its persistent state at
  a named point just before each transaction; a reset with one open puts it back), and the canary
  checks that model before any test relies on it. A card does this itself, by the JCRE
  specification. Card pulls by hand at a sitting land almost always in hashing, not inside a write
  or a commit: they show that no session survives a pull and no leaf repeats, not that a write is
  atomic or a transaction rolls back.
- It has no second logical channel.

## On a card

`build-cap.sh` compiles `src/` only, converts it without the optional `int` type, checks the CAP
with Oracle's off-card verifier, then checks the listing (`check-listing.sh`): the package holds
`LmsApplet` and nothing else, no desk class; `next` is written only in key generation and in
0x73, and `currentTree`, `bottomTree` and `keyState` only where DESIGN.md says; the tear and fault
points are empty and the draw is the generator's. It writes the CAP's SHA-256 to
`hidhop-lms-card.cap.sha256` beside the CAP; the sitting records it, and the owner-run load dialog
must show the same hash.

```sh
JCDK_HOME=/path/to/java_card_devkit_tools ./build-cap.sh <output directory>
```

Package AID F0 48 49 44 48 4F 50 4C 4D ("HIDHOPLM" after F0), applet AID the same with 01.

The applet assumes an APDU buffer of at least 245 bytes: 0x74 takes up to 240 bytes of message at
a time and 0x76 answers up to 240. It has no extended length. On a smaller buffer 0x74 is refused
(and its leaf stays used) and 0x76 fails, so nothing unsafe follows, but the sitting checks the
size on the card and reader used.

A card sitting follows [SITTING.md](SITTING.md): key generation and signing times, every
signature checked by both verifiers, card pulls by hand during each kind of command, the
refusals, and the applet deleted afterwards so the card is left blank. `run-card.sh` drives it;
it sends the applet's own commands and nothing that installs, deletes or locks anything.

## Credits

RFC 8554 (Leighton-Micali Hash-Based Signatures) and NIST SP 800-208 define the scheme and the
parameter sets. The test vectors are RFC 8554's Appendix F.
