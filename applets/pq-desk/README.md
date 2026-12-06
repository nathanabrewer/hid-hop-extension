# Post-quantum building blocks on a Java Card (desk prototype)

This folder measures whether post-quantum algorithms (ML-KEM, FIPS 203; ML-DSA, FIPS 204) can run
as applet code on the JCOP 4 cards the card path uses. It is a desk prototype:

- the only keys it holds are test keys from published or freshly made test vectors;
- it is not loaded onto any card by this repository;
- it is not part of the extension, the helper or the FIDO2 card path, which stays ES256.

## Why applet code

Java Card 3.0.5 has no ML-KEM, ML-DSA or SHAKE. The JCOP 4 cards in public test data offer no
SHA-3 either (JCAlgTest results, `crocs-muni/jcalgtest_results`). So everything, Keccak included,
has to be written in the Java Card subset. The code uses the optional `int` type.

These cards have only a few kilobytes of transient RAM free. Every array that changes during an
operation is therefore transient, and its size is counted. Object fields are kept out of hot loops,
because on a card they live in persistent memory, where writes are slow and wear the chip.

## What's here

| File | What |
|---|---|
| `src/org/hidhop/pq/Keccak.java` | Keccak-f[1600] with SHA3-256, SHA3-512, SHAKE128 and SHAKE256. The state is 50 ints (200 bytes), and it counts its permutations. |
| `src/org/hidhop/pq/MlKem512.java` | ML-KEM-512 decapsulation (FIPS 203), streamed to fit the RAM: see below |
| `src/org/hidhop/pq/PqDeskApplet.java` | A desk applet that exposes the hashes and ML-KEM-512 decapsulation over APDUs and reports the cost of the last one |
| `test/org/hidhop/pq/KeccakDeskTest.java` | Checks the applet in jCardSim against the JDK's SHA-3 and Python's hashlib SHAKE, across every rate boundary and over several commands |
| `test/org/hidhop/pq/MlKemDeskTest.java` | Checks decapsulation in jCardSim against vector files, and the arithmetic against exact formulas over every input |
| `make-mlkem-vectors.py` | Makes those vector files from NIST's published FIPS 203 vectors and from fresh OpenSSL keys |
| `test-stubs/` | A test-only stand-in for `javacardx.framework.util.intx.JCint`, which jCardSim 2.2.2 lacks. A card uses its own. |

## ML-KEM-512 decapsulation

The decapsulation key (1,632 bytes) and the ciphertext (768 bytes) are kept in persistent memory;
the ciphertext is written there once per decapsulation. The transient memory is 1,592 bytes in all,
below the 1,652 bytes free on the smallest JCOP 4 profile in the JCAlgTest results:

| Transient | Bytes |
|---|---|
| Keccak state and counters | 210 |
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

## What comes next

1. A CAP file from the Java Card converter, for code size.
2. Then, on a test card, through the project's bench process: free memory, the time of one
   permutation, and of one decapsulation.

## Credits

The constants (rho offsets, the pi lane order and iota's round constants) are those of FIPS 202.
ML-KEM follows FIPS 203; its NTT twiddle factors are computed from FIPS 203's definition. The
arithmetic follows the structure of the CRYSTALS-Kyber reference implementation (pq-crystals,
public domain (CC0) or Apache-2.0): Montgomery multiplication, Barrett reduction and division-free
compression, written anew for Java Card's int subset. The test vectors are NIST's (ACVP-Server,
public domain) and OpenSSL's. The SHAKE checks use Python's hashlib, and the SHA-3 checks the JDK.
jCardSim is used for the desk runs.
