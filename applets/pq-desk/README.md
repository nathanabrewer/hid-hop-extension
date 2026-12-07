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
| `src/org/hidhop/pq/Capabilities.java` | The card's own cryptography, as a capability test: P-256 ECDSA, AES-256, SHA-256 per block, RSA-2048 and an algorithm sweep (see below) |
| `test/org/hidhop/pq/KeccakDeskTest.java` | Checks the applet in jCardSim against the JDK's SHA-3 and Python's hashlib SHAKE, across every rate boundary and over several commands |
| `test/org/hidhop/pq/MlKemDeskTest.java` | Checks decapsulation in jCardSim against vector files, and the arithmetic against exact formulas over every input |
| `test/org/hidhop/pq/host/DecapsTimingDeskTest.java` | Checks the constant-time runner: its statistics against worked values, its classes, and that it sees a delay added on purpose to one class |
| `make-mlkem-vectors.py` | Makes those vector files from NIST's published FIPS 203 vectors and from fresh OpenSSL keys |
| `host/org/hidhop/pq/host/` | `CardTiming`, the timing runner, with a jCardSim transport for desk runs and a PC/SC one for a card; `CardCapabilities`, its checks of the card's own cryptography; `DecapsTiming`, the constant-time runs |
| `run-card-timing.sh` | Builds and runs `CardTiming` |
| `build-cap.sh` | Builds the CAP file with Oracle's Java Card Development Kit Tools and checks it with the kit's verifier |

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
block). On a JCOP 4 card a decapsulation takes about 16.3 s (see the card runs below); jCardSim's
time on a desktop says nothing about a card.

Not yet: key generation and encapsulation on the card. Whether the card's interpreter runs the
branch-free code in constant time has had a first timing test through the reader (below), which
can bound a difference but not prove there is none.

## The card's own cryptography (capability test)

What a card can do for signing besides FIDO2, with post-quantum signing in mind. This is a test on a
test card, not a product path: every key is made on the card or invented by the host, and only
public keys leave the card. Every object is made on first use, so the install never depends on an
algorithm the card may lack, and the applet's own transient memory stays at 1,592 bytes (the card's
crypto objects may use some of their own; the runner prints the free memory at the end).

| INS | What |
|---|---|
| 0x30 | Make a P-256 key pair on the card (the secp256r1 parameters are set on the keys first: Java Card 3.0.5 has no named curves); returns the public point W |
| 0x31 | ECDSA with SHA-256 over the data, hashed on the card, over several commands if needed; returns the DER signature. The runner verifies it with the JDK against W |
| 0x40 | Make an AES-256 key from the card's random generator; it never leaves the card |
| 0x41 | AES-256 ECB or CBC (zero IV) with that key, encrypt or decrypt; the runner checks the round trip |
| 0x42, 0x43 | Load an invented AES key (16 or 32 bytes), then ECB, CBC or AES-CMAC with it, checked against the JDK, a host AES-CMAC (RFC 4493) and RFC 4493's own example MACs |
| 0x44 | SHA-256 of one 64-byte block repeated N times: the time per block is the slope over N. It prices hash-based signatures (LMS and XMSS, NIST SP 800-208) on the card, the post-quantum signing route that needs no Keccak |
| 0x58, 0x59, 0x5A | RSA-2048 (CRT): make a key pair, sign with PKCS#1 v1.5 and SHA-256, read the modulus, exponent and signature (128 bytes at a time); the runner verifies with the JDK |
| 0x60 | Algorithm sweep: tries `getInstance` (or `buildKey`) for a list of MessageDigest, Signature, Cipher, KeyAgreement, KeyBuilder and RandomData ids and answers which the card accepts. It runs once per install, and each command ends with a request for object deletion |

An algorithm the card refuses is answered with its reason: 0x6F10 plus CryptoException's reason
(0x6F13 is NO_SUCH_ALGORITHM), 0x6F20 plus SystemException's. No INS that GlobalPlatform's card
manager uses (such as 0x50, INITIALIZE UPDATE) is used, so the runner's guard stays exact.

Ids newer than jCardSim 2.2.2's API (ECDSA with SHA-256 is 33, RSA PKCS#1 with SHA-256 is 40,
AES-CMAC is 49, the SHA-3 digests 8 to 11, and others in the sweep) are written as numbers, so the
same source builds for the desk and converts against the 3.0.5 API; the card answers for itself.
The values were checked against JCAlgTest's table of Java Card constants.

On the desk, jCardSim 2.2.2 has no 256-bit EC keys, no ECDSA with SHA-256, no RSA with SHA-256 and
no AES-CMAC, so those paths report "refused" there and are first exercised on a card; the host's
P-256 import and check are tested on a key the JDK makes, and its AES-CMAC on RFC 4493's examples.
jCardSim's list of supported ids says nothing about a card's.

## Running the desk tests

You need Java 17 or newer, `python3`, the jCardSim 2.2.2 jar (Apache-2.0, from the jCardSim
project's releases; not kept here), and ML-KEM-512 vectors from at least one of:

- NIST's published FIPS 203 vectors: `internalProjection.json` from the ACVP-Server project's
  `gen-val/json-files/ML-KEM-encapDecap-FIPS203/` (public domain), named by `MLKEM_ACVP_JSON`.
  Its ML-KEM-512 cases are 25 encapsulations, 10 decapsulations (5 with a modified ciphertext) and
  10 decapsulation-key checks;
- OpenSSL 3.5 or newer on the PATH (or named by `OPENSSL`): 8 fresh keys, each with its
  encapsulation and the same ciphertext with one bit flipped.

With OpenSSL the script also tests the constant-time runner (below) in jCardSim, on one fresh key
with 4 encapsulations and their one-bit changes.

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
  Keccak-f permutation as the slope of command time over 1, 16 and 64 permutations (and its spread
  per 64-permutation command), loads one test key from a vector file and times decapsulation of a
  valid and of a one-bit-modified ciphertext, interleaved, checking both keys. The difference of the
  two medians is a first look at whether implicit rejection is constant-time on the card; it is not
  a proof. Then it runs the capability test above, and prints the free memory again. Times are
  given as min, median, p95 and max. Commands carry at most 240 bytes of data and, when they carry
  data, Le = 00 (ISO 7816-4 case 4). `--skip-rsa` leaves out RSA-2048, whose key generation can
  take a card a long time.

```
JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar applets/pq-desk/run-card-timing.sh --sim vectors.txt --reps 5 --perm-reps 30
JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar applets/pq-desk/run-card-timing.sh --list
JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar applets/pq-desk/run-card-timing.sh --reader <part of name> vectors.txt --reps 3 --perm-reps 30 [--max-perm 16]
```

On macOS the runner points the JDK at the system's PC/SC library itself. The PC/SC transport ran
the first card run below.

- **Constant-time runs.** `--ct <runs per class>` runs only ML-KEM-512 decapsulation, many times,
  under one test key, in three classes: valid ciphertexts, ciphertexts with one bit flipped in the
  u part (bytes 0 to 639), and ciphertexts with one bit flipped in the v part (bytes 640 to 767).
  A modified ciphertext has to give the implicit-rejection key J(z || c), in the same time as a
  valid one. A comparison of the re-encrypted ciphertext that stopped at the first differing byte
  would make the u class faster than the v class; a branch on the comparison's result would set
  both apart from the valid class. The runs go in a shuffled order (its seed is printed), so a
  drift in the reader or the card's clock falls on all three classes alike. Each result is
  checked, and so is the number of Keccak-f permutations in each run. For each pair of classes
  the runner gives the difference of the means and of the medians of the last command, Welch's t,
  and either "a difference was seen" (|t| of 4.5 or more, the threshold dudect uses) or the
  smallest difference that would have shown at that run count. `--ct-csv <file>` writes every
  run's times. `make-mlkem-vectors.py openssl-ct [count]` makes the vectors: one fresh key,
  `count` encapsulations, and from each a copy with a bit of its first byte flipped and a copy with
  a bit of its last byte flipped.

  This is a timing test from the host, through the reader. It can show a difference; when none
  shows, that is not a proof of constant time, only a bound at the reader's resolution. Power and
  electromagnetic side channels are not measured. On the card timed on 2026-12-06 a decapsulation
  takes 16.3 s, so 20 runs a class take about 16 minutes.

```
python3 -I applets/pq-desk/make-mlkem-vectors.py openssl-ct 8 > ct-vectors.txt
JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar applets/pq-desk/run-card-timing.sh --reader <part of name> ct-vectors.txt --ct 20 --ct-csv ct-runs.csv
```

- **CAP file.** `build-cap.sh` compiles for Java 8 against the Java Card 3.0.5 API and converts with
  Oracle's Java Card Development Kit Tools (26.1) for target 3.0.5 with int support, then runs the
  kit's off-card verifier and prints the CAP's SHA-256. It calls the converter and the verifier
  with `java -cp` on the kit's jars and runs nothing from the kit's `bin/`. With Tools 26.1 the CAP
  converts and verifies with no errors; its components come to 12,672 bytes, 8,930 of them code
  (the Method component).
- Card numbers are taken contactless and labelled so: a contactless card may run slower than on a
  contact reader.

## First card run (2026-12-06)

A blank NXP JCOP 4 (P71D321, Java Card 3.0.5) on an NFC reader, contactless; the CAP built with
Tools 26.1 as above, loaded through the project's bench process and deleted after the run. The run took
about four minutes with `--reps 3 --perm-reps 30`; every check passed and the card refused none of
the tests. Times are measured on the computer, per command, so they include the contactless link.

| What | Result |
|---|---|
| Free transient memory before the applet allocated (reset / deselect) | 3,990 / 3,984 bytes |
| ... after it allocated its 1,592 bytes | 2,390 / 2,384 bytes |
| Free persistent memory | 32,767 bytes or more (the most the short form of the API reports) |
| One Keccak-f[1600] permutation | 190.6 ms (slope over 90 commands; per 16-permutation command: median 191.0, p95 191.9 ms) |
| ML-KEM-512 decapsulation, NIST's test key (26 permutations) | 16.26 s median for the computing command; all checks of the key and of implicit rejection passed |
| Modified minus valid ciphertext, medians | 10.4 ms (0.06%), within the spread of three runs: not a constant-time measurement |
| P-256 key generation on the card / ECDSA-SHA256 sign of 200 bytes | 46 / 50 ms median, signatures verified by the JDK |
| RSA-2048 key generation / sign | 2.90 s median (5.0 s max) / 116 ms median, verified by the JDK |
| AES-256 ECB or CBC, 240 bytes / AES-CMAC, 100 bytes | about 22 / 14.5 ms per command, mostly the link; known answers matched |
| SHA-256 on the card | 1.94 ms per 64-byte block (slope over 120 commands) |
| Random generators the card accepted (algorithm sweep) | `RandomData` KEYGENERATION, TRNG, SECURE_RANDOM, PRESEEDED_DRBG, FAST, PSEUDO_RANDOM |
| Not on the card | SHA-3 (so Keccak runs in applet code), HMAC, XDH key agreement |

In the algorithm sweep, run last, several types the earlier tests had already used (AES-CBC,
AES-CMAC) answered "no transient space": by then the card's own cryptography had taken about 450 more
bytes of RAM. Those answers mean the RAM ran out, not that the algorithm is missing.

## Constant-time run on the card (2026-12-06)

The same card, reader and CAP as the first card run, loaded again for this run and deleted after
it, with `--ct 20`: 60 decapsulations in a shuffled order, under one fresh OpenSSL test key, with 8 valid ciphertexts and their 16 one-bit
changes (`make-mlkem-vectors.py openssl-ct 8`). The run took 18 minutes. Every decapsulation gave
its key: the encapsulated key for a valid ciphertext, J(z || c) for a modified one. Every one ran
26 Keccak-f permutations. Times are of the decapsulation's last command, measured on the computer,
so they include the contactless link.

| Class (20 runs each) | Median | Min to max |
|---|---|---|
| Valid | 16,270.2 ms | 16,238.4 to 16,296.7 ms |
| One bit flipped in u (bytes 0 to 639) | 16,269.5 ms | 16,248.8 to 16,302.0 ms |
| One bit flipped in v (bytes 640 to 767) | 16,267.4 ms | 16,234.1 to 16,282.1 ms |

| Pair | Difference of means | Welch's t | Smallest difference that would have shown (\|t\| = 4.5) |
|---|---|---|---|
| u minus valid | 4.4 ms | 0.85 | 23.5 ms |
| v minus valid | -5.4 ms | -1.19 | 20.5 ms |
| v minus u | -9.8 ms | -2.13 | 20.8 ms |

No difference was seen between the classes. The bound is set by the run-to-run spread, about
15.5 ms (0.1 % of a decapsulation). That spread doesn't drift: over the 60 runs, in run order,
the times trend by 3.5 ms in all and that trend explains none of the variance, and one run's time
doesn't predict the next one's. A difference under about 20 ms, 0.13 % of a decapsulation, would
not show at this run count; four times as many runs would halve that bound. This is consistent
with the branch-free implicit rejection described above, at this resolution only: it is not a
proof of constant time, and power and electromagnetic side channels were not measured.

The run's output and the time of every run are kept with the project's bench records, not in this
repository. After both runs the card was left blank: no applet of this project on it, and its card
manager's keys unchanged.

## What comes next

ML-KEM-512 here is a feasibility test, not a product path: a decapsulation takes 16 s on this
card. Open questions, if the work goes on:

1. A tighter timing bound: about four times as many runs (an hour of card time) halves it.
2. Where the 11 s outside Keccak goes.

## Credits

The constants (rho offsets, the pi lane order and iota's round constants) are those of FIPS 202.
ML-KEM follows FIPS 203; its NTT twiddle factors are computed from FIPS 203's definition. The
arithmetic follows the structure of the CRYSTALS-Kyber reference implementation (pq-crystals,
public domain (CC0) or Apache-2.0): Montgomery multiplication, Barrett reduction and division-free
compression, written anew for Java Card's int subset. The test vectors are NIST's (ACVP-Server,
public domain) and OpenSSL's. The SHAKE checks use Python's hashlib, and the SHA-3 checks the JDK.
jCardSim is used for the desk runs. Package support on JCOP 4 cards is from JCAlgTest's results
(`crocs-muni/jcalgtest_results`), and the numeric algorithm ids were checked against JCAlgTest's
constants table (`crocs-muni/JCAlgTest`). The P-256 domain parameters are secp256r1's (SEC 2,
FIPS 186-4). The AES-CMAC checks use RFC 4493's example key, messages and MACs. The CAP file is built with Oracle's Java Card Development Kit
Tools, under Oracle's licence; the kit is not part of this repository.
