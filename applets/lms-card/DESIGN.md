# LMS signer on a Java Card: design note

Status: draft for security review, 2026-12-06. Nothing below is built yet.

A capability test: can a JCOP 4 card (P71D321, Java Card 3.0.5) hold a stateful hash-based
signature key (LMS/HSS, RFC 8554, as profiled by NIST SP 800-208), make it from its own random
generator, keep the private part to itself and sign messages it is given, without ever using a
one-time key twice? Like `pq-desk`, it is a test applet on a bench card, not a product path. It
holds test keys only and makes no FIPS or SP 800-208 conformance claim.

## 1. Parameters

**HSS with two levels, both `LMS_SHA256_M32_H5` with `LMOTS_SHA256_N32_W4`** (type codes 5 and 3,
in RFC 8554 and SP 800-208).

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

- **SHA-256** is the card's own hash (measured 1.94 ms per 64-byte block on this card,
  2026-12-06); it has no SHA-3 or SHAKE, so the SHAKE parameter sets would run in applet code,
  as Keccak does in `pq-desk` at about 190 ms a permutation.
- **n = 32** rather than SP 800-208's SHA-256/192 (n = 24): RFC 8554's test vectors and the
  common verifiers use n = 32. n = 24 would cut the signature by about a quarter; a later option.
- **W4**: every chain hash is one SHA-256 block (55 bytes of input). W8 would halve the signature
  but multiply key generation by about 8 (34 chains of 255 steps against 67 of 15); W2 would
  halve key generation and nearly double the signature, to 8,980 bytes (p = 133).
- **Two levels of H5** instead of one H10 tree: an H10 tree is 1,024 leaves to make at key
  generation (46 to 65 minutes at the estimate below) and 2,047 nodes (64 KB) to keep.
  Two H5 trees make 64 leaves at key generation and store 4 KB; every 32 signatures a new bottom
  tree is made (about 32 leaves). Three levels (32,768 signatures of 7,160 bytes) are possible
  later; 1,024 is plenty for a test.

**Time estimate** (to be measured): one leaf takes 67 private-element hashes + 67 x 15 chain
hashes + one 34-block public-key hash, about 1,110 blocks, 2.2 s at 1.94 ms a block, and 2.7 to
3.8 s with an assumed 0.5 to 1.5 ms of call overhead per hash (not measured yet). Key generation
(64 leaves, the tree nodes, the top signature and its check) is then about 3 to 4 minutes; a
signature (about 570 hashes to sign plus about 570 to check it, see 3.4) about 2.5 to 4 s; a new
bottom tree every 32 signatures about 1.5 to 2 minutes.

## 2. Commands

CLA 0x80; none of these INS codes is a GlobalPlatform command the card manager answers.

| INS | What |
|---|---|
| 0x70 | Start key generation: draws the top SEED (32 bytes) and I (16 bytes) from the card's random generator, and a P-256 key pair for the hybrid (section 5). P1 = 0x01 is needed to replace an existing key. |
| 0x71 | Tree step: computes up to P1 leaves (the host picks P1 so a command stays under the reader's limit: 2 leaves is about 5 to 8 s; the Cryptnox reader carried 16 s, the ACR122U drops anything over 5 s). Answers the progress. Used for key generation and for every new bottom tree. |
| 0x72 | Public keys: the 60-byte HSS public key, then the P-256 point (65 bytes). |
| 0x73 | Sign, begin: reserves the next leaf (section 3) and answers its index and how many remain. P1 = 0x01 also signs with P-256. |
| 0x74 | Sign, message: up to 240 bytes of message; any number of these. |
| 0x75 | Sign, finish: computes, checks and holds the signature; answers its length. |
| 0x76 | Read the signature: P1-P2 = offset, up to 240 bytes. |
| 0x77 | Read the P-256 signature (DER), when asked for at 0x73. |
| 0x78 | Status: key state, next index, signatures left, bottom-tree progress, free memory, the random generator in use. |

There is no command that reads SEED, I's derivation inputs, a private element x, or anything
from which they follow. The only things that leave the card are the public keys, the signatures
and the status.

Refusals: no key 0x6A88; a new bottom tree is needed first 0x6985; the key is used up 0x6984
("reference data not usable"); a command out of order (finish without begin, a message after
finish, a read before finish) 0x6985.

## 3. State safety

The rule: a leaf may be lost, never used twice. Everything below serves it.

### 3.1 The index is committed before it is used

- The persistent state is a short `next` (0 to 1,024), the leaf the next signature will use,
  counted over the whole HSS key (top leaf = next / 32, bottom leaf = next mod 32).
- **0x73 reserves:** it reads `next`; refuses if `next` is 1,024; refuses if the bottom tree for
  `next / 32` isn't ready; writes `next + 1` to the persistent field; and only then records the
  reserved leaf in transient (clear-on-deselect) session memory and answers. A write to a single
  persistent field is atomic on Java Card (the Java Card Runtime Environment specification's
  chapter on transactions and atomicity), so a tear leaves either the old or the new value.
- **0x75 is the only command that uses the leaf**, and it runs in a later command than the
  commit. Its input is the session's leaf, which exists only in transient memory: a reset or a
  deselect clears it, and the leaf is lost.
- So a card pulled at any point leaves one of two states: the leaf was not committed and nothing
  was computed with it, or it was committed and is never handed out again.
- A session signs once: after 0x75 the session accepts only reads; a new message needs a new
  0x73, which takes a new leaf. 0x75 can't run twice for one leaf.
- The counter is compared, never wrapped: at 1,024 the card refuses to sign for good. A new key
  needs 0x70 with P1 = 0x01 (or a new install).
- The applet is not multiselectable, so a second logical channel can't open a second session
  beside the first.
- No transaction is held open across commands, and none covers the commit, so nothing can roll
  `next` back.

### 3.2 The message is streamed after the index is fixed

LMS hashes the message as Q = H(I || u32str(q) || u16str(D_MESG) || C || message): the leaf q and
the randomizer C come before the message. So 0x73 fixes q and draws C before the first message
byte, and the message streams through 0x74 into a running SHA-256. The P-256 signature, when
asked for, takes the same bytes.

### 3.3 Bottom trees, and the top key signs each one once

Each bottom tree j (0 to 31) is derived from the top key, in the style of RFC 8554 Appendix A,
with index values that can't collide with any other hash in LMS (private elements use i < 265 and
chains use j up to 254; these use i = 0xFFFD to 0xFFFF with the 0xFF byte):

    SEED_j = H(I_top || u32str(j) || u16str(0xFFFE) || u8str(0xFF) || SEED_top)
    I_j    = first 16 bytes of H(I_top || u32str(j) || u16str(0xFFFF) || u8str(0xFF) || SEED_top)
    C_j    = H(I_top || u32str(j) || u16str(0xFFFD) || u8str(0xFF) || SEED_top)

C_j is the randomizer of the top key's signature over bottom tree j's public key. It is
pseudorandom rather than drawn from the generator because that message is the card's own, not
an outsider's, and because it makes the whole tree and its signature reproducible: computing them
again after a tear gives the same bytes, so the top leaf j signs one message, once.

- When `next` reaches a multiple of 32, 0x73 answers "new bottom tree first". 0x71 steps build
  tree j = next / 32 into the bottom-tree node store, leaf by leaf; the progress is persistent and
  a torn step is simply redone (the leaves are deterministic).
- When the tree is complete, the card signs its public key with top leaf j, checks that signature
  (3.4), stores it, and only then writes `currentTree = j` (one atomic field). Signing is allowed
  only when `currentTree == next / 32`.
- The top signature leaves the card only inside bottom signatures, which are possible only after
  that commit; after the commit it is never computed again. A top signature computed before a
  tear was never released, so computing it again releases it once.

### 3.4 Every signature is checked on the card before it leaves

A fault while signing could release chain values below where they belong, which would let
someone forge for that leaf. So before release the card runs the verification of its own
signature: it computes the candidate one-time public key from Q and the signature, hashes the
leaf, and compares it with the leaf node it stored at tree time. A mismatch refuses the release
(the leaf stays used). This roughly doubles the signing time; it is on for both levels. Power,
electromagnetic and fault-injection testing are out of scope for this bench test: the check
narrows the fault risk, it doesn't claim fault resistance.

### 3.5 Key generation and replacement

0x70 first sets the key state to "generating" (one atomic field), which refuses every signature
from then on; then, in one transaction, writes the new SEED and I and resets `next` and
`currentTree`; then the 0x71 steps build the top tree and bottom tree 0. The state turns "ready"
only when both trees and the top signature are complete. A tear anywhere before "ready" leaves a
card that refuses to sign until key generation is started again, which draws a new SEED. No path
pairs an old seed with a reset counter.

## 4. Known-answer tests stay off the card

- The applet's source for the card is `src/`. The known-answer tests need to set SEED, I, the
  leaf indexes and the randomizers to RFC 8554's values; that code is a subclass in `desk/`
  (`LmsKatApplet`), compiled only into the desk tests in jCardSim.
- `build-cap.sh` compiles `src/` only, and after conversion checks the CAP's class list (from the
  converter's JCA output) against the expected list, and that no INS value of the desk build
  appears in the dispatch: a CAP with the import path fails the build.
- The card build has only H5 and W4. The code is generic in h and w (the desk build also runs
  H10 and W8, which RFC 8554's Test Case 2 uses).

## 5. Hybrid with P-256 (optional, cheap)

At 0x70 the card also makes a P-256 key pair (explicit secp256r1 parameters, as in `pq-desk`).
With P1 = 0x01 at 0x73, the same message bytes also feed an ECDSA-with-SHA-256 signature, read
with 0x77. This shows the card can produce both over one message, as firmware plans for RFC 9421;
how a verifier combines them is firmware's design, not this test's.

## 6. Tests

At the desk (jCardSim), before any card:

1. **RFC 8554 Test Case 2, byte for byte:** the desk build imports both levels' SEED and I, the
   leaves (top 3, bottom 4) and the randomizers from the RFC, signs the RFC's message, and must
   give the RFC's public key and signature exactly (covers H5, H10, W4, W8, the private-element
   derivation, the chains, the trees and the HSS assembly).
2. **Verifiers:** a host verifier of our own (Java, RFC 8554 Algorithm 6 for HSS) and Bouncy
   Castle's LMS verifier (Bouncy Castle licence, MIT-style; credited; a test dependency, not kept
   in the repository) both accept RFC Test Cases 1 and 2 and every signature the applet makes,
   and both refuse a tampered message, a tampered signature and a wrong public key.
3. **Tears:** a reset after 0x73, after 0x74, and after 0x75 before the reads finish; each time
   the next signature uses a new leaf, and no two released signatures share a leaf (collected
   over the run). A reset in the middle of a bottom-tree build, then the build completed: the
   tree's public key and the top signature are byte-identical to an uninterrupted build.
4. **Exhaustion:** all 1,024 signatures in jCardSim (31 bottom-tree builds); the 1,025th is
   refused with 0x6984, and so is every later one; leaves 0 to 1,023 each used once.
5. **Order and refusals:** finish without begin, a message after finish, a read before finish,
   signing during a build, replacing a key without P1 = 0x01: all refused.
6. **Card build:** the CAP's class list and INS check (section 4); the converter and the
   off-card verifier pass.

On the card, at a bench sitting (the same as the first: the Cryptnox reader, load and delete by
owner-run, the card left blank): key generation time in total and per command; signing time
(min, median, p95, max) on a short and a long message; the signature size; the memory used; and
every signature verified on the host by both verifiers.

## 7. Not in scope

The applet is a test: no PIN, no user presence, no attestation, and it signs whatever the host
sends. It isn't part of the extension, the helper or the FIDO2 card path. Its keys are test keys
on a bench card.
