# Post-quantum building blocks on a Java Card (desk prototype)

This folder measures whether post-quantum algorithms (ML-KEM, FIPS 203; ML-DSA, FIPS 204) can run
as applet code on the JCOP 4 cards the card path uses. It is a desk prototype:

- it holds no keys;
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
| `src/org/hidhop/pq/PqDeskApplet.java` | A desk applet that exposes the hashes over APDUs and reports the cost of the last one |
| `test/org/hidhop/pq/KeccakDeskTest.java` | Checks the applet in jCardSim against the JDK's SHA-3 and Python's hashlib SHAKE, across every rate boundary and over several commands |
| `test-stubs/` | A test-only stand-in for `javacardx.framework.util.intx.JCint`, which jCardSim 2.2.2 lacks. A card uses its own. |

## Running the desk tests

You need Java 17 or newer, `python3`, and the jCardSim 2.2.2 jar (Apache-2.0, from the jCardSim
project's releases; not kept here).

    JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar applets/pq-desk/run-desk-tests.sh

## What comes next

1. ML-KEM-512 decapsulation, streamed to fit the RAM, checked against published FIPS 203 vectors.
2. A CAP file from the Java Card converter, for code size.
3. Then, on a test card, through the project's bench process: free memory, and the time of one
   permutation.

## Credits

The constants (rho offsets, the pi lane order and iota's round constants) are those of FIPS 202.
The SHAKE checks use Python's hashlib, and the SHA-3 checks the JDK. jCardSim is used for the desk
runs.
