# LMS signer: the card sitting

How the applet is tried on a card, item by item against the security review's checklist. Nothing
here has been run on a card yet. The runner (`run-card.sh`, `host/.../LmsCardRun.java`) has been
run at the desk only, against the applet in jCardSim (`run-desk-tests.sh`).

## Before

- The desk tests pass on the commit to be loaded.
- The CAP is built by `build-cap.sh` from a clean export of that commit. Its
  `hidhop-lms-card.cap.sha256`, the off-card verifier's result and the listing checks go in the
  sitting record.
- The card is a fresh, blank JCOP 4, on the bench reader.
- Loading and installing go through an owner-run dialog. It shows the SHA-256 of the file it
  loads, which must equal the recorded one.
- Nothing permanent: no key change, no lock, no SECURED state.
- **Who touches the card.** The card and the reader belong to the project's bench process. Either
  the bench runs the four lines below, or it lends the card and reader for this sitting and gets
  them back with the card blank. The record says which.
- **Where things are kept.** The ledger and the sitting record (test keys and test signatures
  only) are kept outside the repository, not in Git. Only a summary goes into the repository.
  Nothing about this applet is described as seen on a card until that record exists.

## The run

One ledger file for the whole sitting, kept with the record, and `BC_JAR` set so Bouncy Castle
checks every signature in it after each run:

```sh
run-card.sh <reader> ledger.txt status + keygen --leaves 1 + status + sign 30 --p256 + refusals
run-card.sh <reader> ledger.txt keygen --replace --leaves 2 + sign 32 + refusals + pulls tree 20 + sign 32 + check
run-card.sh <reader> ledger.txt pulls begin 20 + pulls finish 20 + pulls root 20 + drawpull + check
run-card.sh <reader> ledger.txt pulls keygen 20 + check
```

During a `pulls` step, take the card off the reader at random moments and put it back. The `root`
phase prints a line just before each root-signing step: pull then. `drawpull` asks for one pull
right after a draw step.

## The checklist, and what covers each item

1. **Install and first status.** The owner-run dialog shows the install. `status` before the first
   key shows key state 0 and generator 0. After `keygen` it shows the generator byte (06 or 03),
   the P-256 flag, and free transient (deselect) and persistent memory.
2. **Buffer size.** `sign` sends messages of 32, 2,000, 0, 1, 240 and 241 bytes in turn, in
   240-byte chunks, and reads the signature 240 bytes at a time. If this reader can't take 240,
   rerun with `--chunk <n>` and record the size that works. The applet assumes a buffer of 245
   bytes and has no extended length.
3. **Times.**
   - `keygen --leaves 1` and `--leaves 2` time 0x70 and each kind of 0x71 step: top leaves, draw,
     bottom leaves, root signature.
   - `sign` times 0x75 and the whole signature, by message length.
   - Compare the longest command with the reader's limit.
4. **Every signature checked.**
   - The runner checks each signature it collects with this project's verifier, and checks that
     its index is the one 0x73 answered.
   - Bouncy Castle checks the whole ledger.
   - After every pull, the public key must be unchanged (except in the keygen phase).
5. **P-256.**
   - `sign 30 --p256` checks every 0x77 DER signature with the JDK, under 0x72's point, over the
     same message.
   - `refusals` checks that 0x77 is refused after a session without P-256, and after a P-256
     session abandoned for another.
6. **Pulls, 20 in each phase:**
   - `begin`: bursts of 0x73.
   - `finish`: whole signatures; the time goes to 0x75.
   - `tree`: 0x71 leaf steps.
   - `root`: root-signing steps. A pull there leaves the step owed, so it is tried again without
     rebuilding.
   - `keygen`: 0x70 with P1 = 01 over a key.

   Each pull's line records 0x78 before and after it. After each pull:
   - the session byte is 0;
   - 0x75 and 0x76 answer 6985;
   - `next` is not lower, and at most one higher for each 0x73 sent since the last status;
   - the key is ready with the same public key.

   In the keygen phase, the key must be GENERATING with 0x71, 0x72 and 0x73 refused, or SEEDED at
   leaf 0. It must never be READY with a key that wasn't made to the end. The old key still READY
   is counted as a note: the run can't tell a pull before the command reached the card from a
   fault.

   At the end of the phase, the key is made once more without pulls. It must be new, and its
   first signature must verify.
7. **Across a tree boundary.**
   - `refusals` ends by taking leaves up to a boundary: 0x73 is refused while the tree is owed.
   - `pulls tree` builds the owed trees across pulls.
   - `sign 32` signs a whole tree.
   - `check` finds every signature valid, no (tree, leaf) twice, and one top signature over one
     bottom public key for each top leaf, over the whole ledger.
8. **Refusals** (`refusals`):
   - a second 0x75;
   - 0x76 at offsets 4,756, 4,757, 0x7FFF and 0xFFFF, which must answer 6B00;
   - 0x71 with no tree owed;
   - a re-select mid-session, after which 0x74 and 0x75 are refused;
   - a SELECT of the applet on a second logical channel mid-session, which must be refused.
     Whether the session on the basic channel then goes on is recorded; a signature it releases is
     checked and kept like any other.

   For that last one, the runner opens and closes the channel with MANAGE CHANNEL. These are the
   only commands it sends that are not the applet's own.
9. **Not shown, written in the record.**
   - Pulls by hand land in hashing or between commands. Write atomicity and the rollback of a
     transaction rest on the JCRE specification, not on this sitting.
   - The draw step is too short to pull during: `drawpull` pulls right after it. The drawn values
     must still be there, and the tree builds from them.
   - 0x70 on a blank key can be pulled at most once per install. The keygen phase pulls 0x70 with
     P1 = 01 over a key, the same code after its first check.
10. **Afterwards.** The applet is deleted through an owner-run dialog, and the card is left
    blank.
