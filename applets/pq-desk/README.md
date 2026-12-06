# Post-quantum building blocks on a Java Card (desk prototype)

This folder measures whether post-quantum algorithms (ML-KEM, FIPS 203; ML-DSA, FIPS 204) can run
as applet code on the JCOP 4 cards the card path uses. It is a desk prototype:

- the only keys it holds are test keys from published or freshly made test vectors;
- nothing in this repository loads it onto a card; a test card gets it only through the project's
  bench process (see "On a card" below);
- it is not part of the extension, the helper or the FIDO2 card path, which stays ES256.

## Why applet code

Java Card 3.0.5 has no ML-KEM, ML-DSA or SHAKE. The JCOP 4 cards in public test data offer no
SHA-3 either (JCAlgTest results, `crocs-muni/jcalgtest_results`). So everything, Keccak included,
has to be written in the Java Card subset. The code uses the optional `int` type, but not the
optional `javacardx.framework.util.intx` package: JCAlgTest's package scans of three JCOP 4 cards
found it missing, so the code has no int arrays.

These cards have only a few kilobytes of transient RAM free. Every array that changes during an
operation is therefore transient, and its size is counted. Object fields are kept out of hot loops,
because on a card they live in persistent memory, where writes are slow and wear the chip.

## What's here

| File | What |
|---|---|
| `src/org/hidhop/pq/Keccak.java` | Keccak-f[1600] with SHA3-256, SHA3-512, SHAKE128 and SHAKE256. The state is 200 transient bytes; a permutation runs on 50 int local variables. It counts its permutations. |
| `src/org/hidhop/pq/MlKem512.java` | ML-KEM-512 decapsulation (FIPS 203), streamed to fit the RAM: see below |
| `src/org/hidhop/pq/PqDeskApplet.java` | A desk applet that exposes the hashes and ML-KEM-512 decapsulation over APDUs, runs permutations for timing, and reports the cost of the last operation and the card's free memory |
| `test/org/hidhop/pq/KeccakDeskTest.java` | Checks the applet in jCardSim against the JDK's SHA-3 and Python's hashlib SHAKE, across every rate boundary and over several commands |
| `test/org/hidhop/pq/MlKemDeskTest.java` | Checks decapsulation in jCardSim against vector files, and the arithmetic against exact formulas over every input |
| `make-mlkem-vectors.py` | Makes those vector files from NIST's published FIPS 203 vectors and from fresh OpenSSL keys |
| `host/org/hidhop/pq/host/` | `CardTiming`, the timing runner, with a jCardSim transport for desk runs and a PC/SC one for a card |
| `run-card-timing.sh` | Builds and runs `CardTiming` |
| `build-cap.sh` | Builds the CAP file with Oracle's Java Card Development Kit Tools (untested: see below) |

## ML-KEM-512 decapsulation

The decapsulation key (1,632 bytes) and the ciphertext (768 bytes) are kept in persistent memory;
the ciphertext is written there once per decapsulation. The transient memory is 1,592 bytes in all,
below the 1,652 bytes free on the smallest JCOP 4 profile in the JCAlgTest results:

| Transient | Bytes |
|---|---|
| Keccak state (200) and counters (10) | 210 |
| Work space: two polynomials of 256 16-bit coefficients during decryption; one polynomial and the two NTT(y) polynomials packed in 12 bits during re-encryption | 1,280 |
| m', K' and r, a squeeze buffer | 100 |
| The applet's receive counter | 2 |

The matrix A is never stored: each entry is sampled from SHAKE128 straight into the base
multiplication, one coefficient pair at a time. The noise is sampled from SHAKE256 as it is added,
and the re-encrypted ciphertext is compared with the received one as it is produced. A ciphertext
that does not re-encrypt to itself gets the implicit-rejection key J(z || c), chosen without a
branch. A key whose H(ek) does not match is refused when it is loaded (FIPS 203's hash check).

One decapsulation runs 26 or 27 Keccak-f permutations (27 when sampling A needs one more SHAKE128
block). The time on a card is still to be measured; jCardSim's time on a desktop says nothing about
it.

Not yet: key generation and encapsulation on the card, and a measurement of whether the card's
interpreter runs the branch-free code in constant time.

## Running the desk tests

You need Java 17 or newer, `python3`, the jCardSim 2.2.2 jar (Apache-2.0, from the jCardSim
project's releases; not kept here), and ML-KEM-512 vectors from at least one of:

- NIST's published FIPS 203 vectors: `internalProjection.json` from the ACVP-Server project's
  `gen-val/json-files/ML-KEM-encapDecap-FIPS203/` (public domain), named by `MLKEM_ACVP_JSON`.
  Its ML-KEM-512 cases are 25 encapsulations, 10 decapsulations (5 with a modified ciphertext) and
  10 decapsulation-key checks;
- OpenSSL 3.5 or newer on the PATH (or named by `OPENSSL`): 8 fresh keys, each with its
  encapsulation and the same ciphertext with one bit flipped.

```
JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar MLKEM_ACVP_JSON=/path/to/internalProjection.json \
  applets/pq-desk/run-desk-tests.sh
```

## On a card

The applet is ready for a first card run; none has happened yet.

- **Package AID** `F0484944484F505051`, **applet AID** `F0484944484F50505101` (`F0`, a proprietary
  unregistered RID, then "HIDHOPPQ").
- **Keccak** keeps its state in a transient byte array and runs each permutation on 50 int local
  variables: on a card's interpreter array accesses are slow and local variables fast. Whether
  the card runs int bytecode at all is the first thing a load shows; another project's Keccak with
  its state in int locals ran on a JCOP 4 J3R180.
- **Free memory.** The report command gives the free transient (clear on reset, clear on deselect)
  and persistent memory when the applet was installed, before it allocated anything, and now.
  It uses `JCSystem.getAvailableMemory`'s short form, which stops at 32,767 bytes: exact for the
  transient memory of these cards, a floor for persistent memory.
- **If ML-KEM doesn't fit.** ML-KEM-512's 1,380 bytes of transient work space are allocated only if
  the card has them free (and a failed allocation is caught). Otherwise the applet installs with the
  hashes only, says so in its report, and answers 6A81 to the key load and decapsulation. The desk
  test drives that form through the install option 0x01, because jCardSim neither limits nor
  reports transient memory (it answers 32,767 to everything).
- **Timing runner.** `run-card-timing.sh` selects the applet and sends only its own commands; it
  refuses everything else (checked at the start of each run), so it never talks to the card
  manager. It prints the free memory, checks SHA3-256 against the JDK, takes the time of one
  Keccak-f permutation as the slope of command time over 1, 16 and 64 permutations, loads one test
  key from a vector file and times decapsulation of a valid and of a one-bit-modified ciphertext,
  interleaved, checking both keys. The difference of the two medians is a first look at whether
  implicit rejection is constant-time on the card; it is not a proof.

```
JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar applets/pq-desk/run-card-timing.sh --sim vectors.txt --reps 20
JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar applets/pq-desk/run-card-timing.sh --list
JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar applets/pq-desk/run-card-timing.sh --reader <part of name> vectors.txt --reps 3
```

On macOS the runner points the JDK at the system's PC/SC library itself. The PC/SC transport has not
run against a reader yet.

- **CAP file.** `build-cap.sh` compiles for Java 8 against the Java Card 3.0.5 API and converts with
  Oracle's Java Card Development Kit Tools (26.1) for target 3.0.5 with int support, then runs the
  kit's off-card verifier and prints the CAP's SHA-256. It is **untested**: it was written before
  the kit was on this computer, and its TODO lines name what to confirm from the kit's user guide.
- The first card numbers will be taken contactless, on the bench's NFC reader, and are labelled so:
  a contactless card may run slower than on a contact reader.

## What comes next

1. The CAP file from the Java Card converter, for code size.
2. Then, on a test card, through the project's bench process (loading and deleting are the bench's
   and need the owner's approval each time): free memory, the time of one permutation, and of one
   decapsulation.

## Credits

The constants (rho offsets, the pi lane order and iota's round constants) are those of FIPS 202.
ML-KEM follows FIPS 203; its NTT twiddle factors are computed from FIPS 203's definition. The
arithmetic follows the structure of the CRYSTALS-Kyber reference implementation (pq-crystals,
public domain (CC0) or Apache-2.0): Montgomery multiplication, Barrett reduction and division-free
compression, written anew for Java Card's int subset. The test vectors are NIST's (ACVP-Server,
public domain) and OpenSSL's. The SHAKE checks use Python's hashlib, and the SHA-3 checks the JDK.
jCardSim is used for the desk runs. Package support on JCOP 4 cards is from JCAlgTest's results
(`crocs-muni/jcalgtest_results`). The CAP file is built with Oracle's Java Card Development Kit
Tools, under Oracle's licence; the kit is not part of this repository.
