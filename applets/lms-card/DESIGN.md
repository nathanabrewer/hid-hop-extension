# LMS signer on a Java Card: design note

Status: revision 3, 2026-12-06: security review of revision 1 (findings F1 to F12) folded in, and
the bottom-tree index asked for in the review of revision 2. Built 2026-12-06 (`src/`, with the
desk tests in `desk/` and `test/`; see README.md); the desk tests pass in jCardSim. Nothing has run
on a card yet. What the build added or settled is marked "(built)".

A capability test: can a JCOP 4 card (P71D321, Java Card 3.0.5) hold a stateful hash-based
signature key, make it from its own random generator, keep the private part to itself and sign
messages it is given, without ever using a one-time key twice? It implements RFC 8554 LMS/HSS
with parameter sets that NIST SP 800-208 also lists. Like `pq-desk`, it is a test applet on a
bench card, not a product path. It holds test keys only and makes no SP 800-208, FIPS 140 or
other conformance claim. Where it departs from SP 800-208:

- SP 800-208 section 8.1 allows key and signature generation only in hardware modules validated
  to FIPS 140-2 or 140-3 level 3 or higher. This applet runs on a card, but nothing about it is
  validated.
- Section 6.1 requires I, SEED and every randomizer C from an approved random bit generator
  (SP 800-90 series) with enough security strength. The applet takes them from the card's
  key-generation generator (section 3.6); there is no evidence here that it is such a generator.
- The keys are test keys on a bench card.

Until the card runs in section 6 pass, every safety property below is **designed** (by RFC 8554,
SP 800-208 and the Java Card Runtime Environment specification), not observed.

## 1. Parameters

**HSS with two levels, both `LMS_SHA256_M32_H5` with `LMOTS_SHA256_N32_W4`** (type codes 5 and 3).

| What | Value | Arithmetic |
|---|---|---|
| Signatures per key | 1,024 | 2^5 top leaves x 2^5 bottom leaves |
| LM-OTS signature | 2,180 bytes | 4 (type) + 32 (C) + 67 x 32 (p = 67 for n = 32, w = 4) |
| LMS signature | 2,348 bytes | 4 (q) + 2,180 + 4 (type) + 5 x 32 (path) |
| LMS public key | 56 bytes | 4 + 4 + 16 (I) + 32 (root) |
| HSS signature | 4,756 bytes | 4 (Nspk = 1) + 2,348 (top signature) + 56 (bottom public key) + 2,348 |
| HSS public key | 60 bytes | 4 (L = 2) + 56 |
| Tree storage | 4,032 bytes | 2 trees x 63 nodes x 32 bytes |

Why these:

- **SHA-256** is the card's own hash (1.94 ms per 64-byte block on a blank card of this kind,
  contactless, in `pq-desk`'s first card run of 2026-12-06: `applets/pq-desk/README.md`); it has no SHA-3 or SHAKE, so the SHAKE parameter sets would run in applet code,
  as Keccak does in `pq-desk` at about 190 ms a permutation.
- **n = 32** rather than the 192-bit SHA-256 sets: RFC 8554's test vectors and the common
  verifiers use n = 32. n = 24 would cut the signature by about a quarter; a later option.
- **W4**: every chain hash is one SHA-256 block (55 bytes of input). W8 would halve the signature
  but multiply key generation by about 8 (34 chains of 255 steps against 67 of 15); W2 would
  halve key generation and nearly double the signature, to 8,980 bytes (p = 133).
- **Two levels of H5** instead of one H10 tree: an H10 tree is 1,024 leaves to make at key
  generation (46 to 65 minutes at the estimate below) and 2,047 nodes (64 KB) to keep. Two H5
  trees make 64 leaves at key generation and store 4 KB; every 32 signatures a new bottom tree is
  made. Three levels (32,768 signatures of 7,160 bytes) are possible later.

**Time estimate** (to be measured): one leaf takes 67 private-element hashes + 67 x 15 chain
hashes + one 34-block public-key hash, about 1,110 blocks, 2.2 s at 1.94 ms a block, and 2.7 to
3.8 s with an assumed 0.5 to 1.5 ms of call overhead per hash (not measured yet). Key generation
(64 leaves, the tree nodes, the top signature and its check) is then about 3 to 4 minutes; a
signature (about 570 hashes to sign plus about 570 to check it, section 3.4) about 2.5 to 4 s;
a new bottom tree every 32 signatures about 1.5 to 2 minutes.

## 2. Commands

CLA 0x80; none of these INS codes is a GlobalPlatform command the card manager answers.

| INS | What | Refused unless |
|---|---|---|
| 0x70 | Start key generation (section 3.5). P1 = 0x01 is needed to replace an existing key. | the generator is available |
| 0x71 | Tree step: up to P1 leaves of the tree being built (the host picks P1 to stay under the reader's limit: about 2 leaves for 5 to 8 s; the Cryptnox reader carried 16 s, the ACR122U drops anything over 5 s). Ends any open signing session. | a tree is owed (section 3.3) |
| 0x72 | Public keys: the 60-byte HSS public key, then the P-256 point (65 bytes). | the key is ready |
| 0x73 | Sign, begin: reserves the next leaf (section 3.1) and answers its index and how many remain. P1 = 0x01 also makes a P-256 signature. | ready, not used up, tree in place |
| 0x74 | Sign, message: up to 240 bytes of message; any number of these. | session begun |
| 0x75 | Sign, finish: computes and checks the signature; answers its length. | session begun |
| 0x76 | Read the signature: P1-P2 = offset, up to 240 bytes. | session finished and checked |
| 0x77 | Read the P-256 signature (DER). | as 0x76, and P-256 asked for |
| 0x78 | Status: key state, next index, signatures left, tree progress, free memory, the generator in use. | |

Nothing reads SEED, I's inputs, a private element x, a chain value or anything from which they
follow. What leaves the card is the public keys, the signatures and the status.

Status words: no key 0x6A88; a tree is owed first, or a command is out of order 0x6985; the key
is used up 0x6984 ("reference data not usable"); a failed on-card check 0x6F00; (built) no
generator at 0x70, or no P-256 at 0x73 with P1 = 0x01, 0x6A81. The applet ignores its install
parameters, implements no Shareable interface and is not multiselectable. (Built) 0x71 ends an open
signing session even when it then refuses (no tree owed): the leaf reserved in it is lost.

## 3. State safety

The rule (RFC 8554 section 9.2 and SP 800-208 section 8.1): a leaf may be lost, never used
twice.

### 3.1 The leaf is committed before it is used

- Persistent: a short `next` (0 to 1,024), the leaf the next signature will use, counted over the
  whole HSS key (top leaf = next / 32, bottom leaf = next mod 32). It has exactly two write
  sites: the reset to 0 inside the key-generation transaction (3.5), and the increment in 0x73.
  The card build's conversion listing is checked for that.
- **0x73**, in this order: refuses unless the key is ready; treats `next` outside 0 to 1,023 as
  used up (0x6984); refuses unless `bottomTree == currentTree == next / 32`; refuses if a
  transaction is open
  (`getTransactionDepth() != 0`); writes `next + 1`; reads it back and refuses on a mismatch;
  only then writes the session record in transient memory (the leaf, state BEGUN), draws the
  randomizer C from the generator (3.6), starts Q's hash with I, q, D_MESG and C, and answers. A
  write to one persistent field is atomic by the JCRE specification, so a tear leaves either the
  old or the new value: either the leaf was not taken and nothing was done with it, or it was
  taken and is never offered again. This is SP 800-208's rule: the incremented index is stored
  before a signature is exported or another request is accepted.
- **The session** is transient (clear-on-deselect, so a reset or a deselect ends it; `select()`
  and `deselect()` also end it). The transient arrays are made at install: a card that refused
  clear-on-deselect arrays there would refuse the install, so the applet never runs without them
  (there is no clear-on-reset fallback). Its state byte is 0 for "no
  session", because transient memory reads 0 after a reset and leaf 0 is a real leaf. States:
  NONE, BEGUN, CONSUMED, READABLE.
- **0x74** adds message bytes to Q's hash (and to the P-256 signature when asked). Any exception
  in it sets the session to NONE before it leaves: the leaf is lost.
- **0x75**, first, before it touches the digest: requires BEGUN and sets CONSUMED. Then requires
  the persistent `next > q` and `bottomTree == currentTree == q / 32` (3.3), finishes Q, signs,
  checks the
  signature (3.4), makes the P-256 signature if asked, and only after all of that sets READABLE.
  Any exception, and any failed check, sets the session to NONE and wipes the signature buffer:
  the leaf is lost, with no retry. A second 0x75 for the same leaf finds CONSUMED, READABLE or
  NONE and is refused; a new message needs a new 0x73, which takes a new leaf.
- **0x76 and 0x77** answer only in READABLE (section 3.7 for the bounds).
- At 1,024 the card refuses to sign for good: `next` is compared, never wrapped. A new key needs
  0x70 with P1 = 0x01 or a new install.
- No transaction is held open across commands, and none covers the increment, so nothing can
  roll `next` back.

### 3.2 The message is streamed after the leaf is fixed

LMS hashes the message as Q = H(I || u32str(q) || u16str(D_MESG) || C || message): the leaf and
the randomizer come before the message. So 0x73 fixes q and draws C before the first message byte,
and the message streams through 0x74 into a running SHA-256. The P-256 signature, when asked
for, takes the same message bytes.

### 3.3 Bottom trees; each root signed once

SP 800-208 section 6.1 asks for a separate I and SEED for every LMS instance in an HSS key, and
for every randomizer C, from the random generator; footnote 9 to section 8.1 asks that each tree's
root be signed once, the signature stored. So:

- A tree is **owed** when the state is SEEDED (the top tree, then bottom tree 0, at key
  generation), or when the state is READY, `next < 1,024` and `next / 32 == currentTree + 1`.
  0x71 is refused otherwise: never at 1,024 (there is no top leaf 32), and never for a tree
  whose root is already signed. `currentTree` only ever goes up by one.
- **0x71 ends any open signing session first** (the leaf reserved in it is lost), so a build can't
  overwrite nodes a pending signature needs.
- A persistent short **`bottomTree`** names the tree that the stored SEED_j, I_j and C_j, the
  bottom node store and the bottom progress count belong to. It is -1 when they belong to no tree
  (the key-generation transaction sets it so). For owed tree j, 0x71 does exactly one of:
  - `bottomTree != j`: draws SEED_j, I_j and C_j (the randomizer of the top key's signature over
    tree j's root) from the generator into transient memory, then in one transaction stores them,
    sets the progress to 0 and sets `bottomTree = j`. A tear before or inside that transaction
    loses values nothing was computed from, and the next step draws again.
  - `bottomTree == j` and the progress is under 32: builds leaves from the stored values, so the
    tree is the same tree however often a step is redone.
  - `bottomTree == j` and the progress is 32: signs the root (below).
  A finished tree j-1 therefore never passes for tree j: its `bottomTree` is j-1, so the next
  step for tree j draws new values; it never signs.
- Leaves and nodes are written one 32-byte node at a time with `Util.arrayCopy` (atomic), then the
  progress count.
- When the tree is complete: the card signs tree j's public key with top leaf j and C_j, checks
  that signature (3.4), stores it with tree j's public key, and only then writes
  `currentTree = j` (one atomic field). A top signature computed before a tear was never
  released (release needs the commit) and is computed again from the same stored values, so it
  comes out the same and is released once. After the commit it is never computed again.
- 0x73 and 0x75 require `bottomTree == currentTree == q / 32` before they reserve or sign.

### 3.4 Every signature is checked on the card before it leaves

A fault while signing could release chain values below where they belong, which would let
someone forge for that leaf. So before release the card verifies its own one-time signature: it
computes the candidate one-time public key from Q and the signature, hashes the leaf, and
compares it with the leaf node stored at tree time. At the top level it does the same against the
stored top leaf. A mismatch releases nothing, wipes the signature buffer and leaves the leaf used.
(Built) At the top level the buffer is cleared at the end of every 0x71 step, the refused one
included; the desk checks it is all zero after each kind of step and after a refused root
signature.
(Built) Q with its checksum is kept twice: the signing reads one copy, the check reads the other
and first requires the two to be equal, so a change to either between the hash and the check is
caught. A fault inside the message hash itself is not.
This roughly doubles the signing time. It narrows the fault risk; it is not a claim of fault
resistance, and no power, electromagnetic or fault-injection testing is in scope.

### 3.5 Key generation and replacement

0x70, in order:

1. Sets the state to GENERATING (one atomic field): from here every signature, every public-key
   read and every tree step is refused.
2. Makes the P-256 key pair (explicit secp256r1 parameters, as in `pq-desk`).
3. Draws the top SEED (32 bytes) and I (16 bytes) from the generator into transient memory.
4. In one transaction: copies SEED and I in with `Util.arrayCopy` (never the non-atomic copy, never
   the generator straight into persistent memory), sets `next = 0`, `currentTree = -1`,
   `bottomTree = -1`, both tree-progress counts to 0, and the state to SEEDED. About 60 bytes; the build checks the card's
   commit capacity (`getUnusedCommitCapacity`) first.

Then 0x71 steps build the top tree and bottom tree 0 (3.3). The state turns READY only when both
trees and the top signature over tree 0 are stored and `currentTree = 0` is written. A tear before
step 4 commits leaves GENERATING: everything is refused until 0x70 runs again, which draws a new
SEED. A tear after leaves SEEDED with all counts at 0. No path pairs a new seed with old trees or
an old seed with a reset `next`.

### 3.6 The random generator

`RandomData.ALG_KEYGENERATION` (a blank card of this kind accepted it in `pq-desk`'s algorithm
sweep, 2026-12-06: `applets/pq-desk/README.md`), or
`ALG_TRNG` if that is missing. If neither is there, key generation is refused: no fall back to a
pseudo-random or fast generator, and `setSeed` is never called. 0x78 names the one in use.

### 3.7 Where the signature is held

The one-time signature of the leaf being used (type, C and the 67 chain ends: 2,180 bytes) is
built in a transient buffer, the one 0x76 reads; for a tree's root signature it first holds the
bottom tree's public key that the signature covers, which is public. Newly drawn SEED, I and C
(at 0x70 and at a tree's draw step) go into a separate 80-byte transient buffer that 0x76 never
reads, wiped once they are stored, whatever happens (a `finally`). Every 0x71 step ends by
clearing the signature buffer. Everything else in an HSS signature is public and persistent: the
stored top signature and tree public key, and the path nodes from the node store. 0x76 serves
bytes 0 to 4,755 of the HSS signature assembled from those parts: it refuses an offset at or past
4,756 and cuts the length at the end (in arithmetic that can't overflow a signed short). Private
elements, chain values and Q live in transient memory only and are wiped after use.

RAM budget: 2,585 bytes in ten clear-on-deselect arrays (the 2,180-byte buffer; 80 for drawn
seeds; 55 and 56 of hash inputs; 32 of hash output and 32 for the stored leaf read back; 34 and 34
for the two copies of Q with its checksum; 10 for the session; 72 for the P-256 signature), plus
what the card's own digest, signature and key objects take. A blank card of this kind had 3,984
bytes of clear-on-deselect memory free (`pq-desk`'s first card run); 0x78 reports what is free
once the applet is installed.

## 4. Known-answer tests stay off the card

- The applet's source for the card is `src/`. No method in it takes a seed, I, C or index from
  the caller or writes them from command data; the overridable hooks return generated or
  constant values only: the random draw, and the parameter set of each level. (Built) The hooks
  are package-private, so only a class in the applet's own package can override them, and the
  card's package holds `LmsApplet` alone. The draw hook comes with the generator's choice
  (`generatorReady`, `generatorId`). A third hook marks named test points (`tear`, `fault`):
  it does nothing in the card build; the desk subclass throws at an armed point (a card pull),
  changes one byte at an armed fault point, and saves the persistent state at the points just
  before each transaction to model the card's rollback, which jCardSim 2.2.2 lacks.
- The known-answer test is a subclass in `desk/` (`LmsKatApplet`), compiled only into the desk
  tests in jCardSim. Its random hook replays RFC 8554 Test Case 2's values in the order the
  applet asks for random bytes (the top SEED and I; then for each bottom tree its SEED, I and C;
  then each signature's C), and its parameter hooks give Test Case 2's sets (top H10 with W4,
  bottom H5 with W8). It reaches the RFC's leaves (top 3, bottom 4) by burning leaves through
  0x73, not by setting `next`. The desk build's top tree is H10, so its index runs past what a
  short holds: the desk build stops its key at 32,767 signatures, far beyond the 101 the test
  needs.
- `build-cap.sh` compiles `src/` only, then checks the converter's listing: the expected class
  list, no class from `desk/`, the two write sites of `next`; (built) the write sites of
  `currentTree`, `bottomTree` and `keyState`; and the hook bodies (tear and fault points empty,
  the draw the generator's only, H5 and W4 constant). The CAP's SHA-256 is written to a file
  beside the CAP at build, kept in the sitting record, and must equal the hash the owner-run
  load dialog shows.
- The card build has only H5 and W4 at both levels. The code is generic in h and w.

## 5. Two independent signatures over one message (P-256 and LMS)

With P1 = 0x01 at 0x73 the same message bytes also feed an ECDSA-with-SHA-256 signature from
the card's P-256 key. These are two independent signatures over one message, not a hybrid
scheme: either can be stripped, and how a verifier combines them is firmware's design for
RFC 9421, not this test's. If the LMS check fails, 0x77 gives nothing.

## 6. Tests

At the desk (jCardSim), with a desk-only tear hook that throws at a named point; the test then
resets the simulator. (Built) jCardSim 2.2.2 neither clears transient memory on a reset or
deselect nor rolls back an open transaction, so the desk models both (`DeskCard`) and the canary
(test 11) checks the model; it has no ECDSA with SHA-256 (the P-256 path is tested on the card
only) and no second logical channel (test 8's last case is left to the card).

1. **RFC 8554 Test Case 2, byte for byte:** the public key and the signature of the RFC's message.
2. **Verifiers:** this project's verifier and Bouncy Castle's both accept Test Cases 1 and 2 and
   every signature the applet makes, and both refuse tampered messages, signatures and keys.
3. **Tear points in 0x73:** before the write, after it, after the session record, after C.
4. **Tear points in 0x75:** at entry, mid-chains, after the check, after READABLE; then 0x75
   again without 0x73, refused every time; the same with an injected exception and no reset.
5. **Tear points in 0x70:** after GENERATING, inside the transaction, after the commit, after
   P-256 (that one on the card only: the simulator has no P-256, so at the desk it is the same
   point as after GENERATING); after each, 0x71, 0x72 and 0x73 behave as section 3.5 says, and no old seed ever pairs
   with a lower `next`.
6. **Tear points in 0x71:** mid-node, between a node and the progress count, before and after
   the top signature, mid-store of it, before and after `currentTree`; the result is
   byte-identical to an uninterrupted build. Also: right after the `currentTree = j-1` commit,
   then 0x71 (it must draw new values for tree j, never sign); inside the draw transaction;
   between the stored root signature and the `currentTree` commit (the same bytes again).
7. **Boundaries:** reserve leaf 31, then 0x71, then 0x75 (refused: the session ended); 0x71 when
   no tree is owed; 0x71 at 1,024; all 1,024 signatures, then the 1,025th and later refused.
8. **Sessions:** deselect and re-select, a second 0x73, and a select on a second logical channel,
   each mid-session.
9. **Injected faults:** one chain value, one digit, Q, one stored leaf changed: nothing released,
   the buffer wiped, the leaf not reused.
10. **0x76 bounds:** offset 4,756, 4,757, 0x7FFF and 0xFFFF.
11. **The simulator itself:** a canary that shows jCardSim really clears the transient session on
    reset and deselect, and really rolls back an aborted transaction, before any test relies on it.
12. **Over every run:** no (tree, leaf) pair repeats in released signatures; `next` never goes
    down; each top leaf signs one bottom public key.
13. **Card build:** the listing checks of section 4; the converter and the off-card verifier pass.

On the card, at a bench sitting (the Cryptnox reader; loading, installing and deleting the applet
through owner-run dialogs; the card left blank):

- Key generation time in total and per command; signing time (min, median, p95, max) on a short
  and a long message; the signature size; the memory free; the generator named by 0x78.
- Every signature verified on the host by both verifiers.
- **Card pulls by hand**, at least 20 each, during a burst of 0x73, during 0x75, during 0x71 and
  during 0x70; afterwards no leaf repeats across every signature collected, both verifiers accept
  each one, `next` never went down, and every signature from a tree built across a pull verifies
  under the one public key.
- Refusals: a second 0x75, 0x71 when no tree is owed, 0x73 during a build. The 1,025th signature
  needs a full run (31 tree builds, roughly an hour and a half by the estimate): a later sitting
  if wanted.
- (Built) The runner for this, and the sitting's plan against the security review's checklist,
  are in `SITTING.md`; the runner itself is tested at the desk against the desk applet.

## 7. Not in scope, and limits

- The applet is a test: no PIN, no user presence, no attestation. It has no authentication, so
  any program that can reach the card can burn all 1,024 leaves or replace the key; that is
  accepted for a bench test.
- SEED passes through the card's SHA-256 about 67 times per signature, after a public prefix that
  changes each time. The card's digest is not claimed to be hardened against side channels for
  secret input; the number of chain steps depends only on Q, which is public. No side-channel
  claim is made.
- It isn't part of the extension, the helper or the FIDO2 card path. Its keys are test keys on a
  bench card.
