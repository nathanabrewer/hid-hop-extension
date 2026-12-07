// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.ECKey;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.RandomData;
import javacard.security.Signature;

/**
 * An HSS/LMS signer (RFC 8554) for a bench test on a Java Card 3.0.5 card:
 * two levels of LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W4, 1,024
 * signatures per key, made from the card's own random generator. Test keys
 * only; see DESIGN.md beside this source for the commands, the state rules
 * and what is not claimed.
 *
 * The leaf a signature uses is committed to persistent memory before
 * anything is computed with it, and every signature is checked on the card
 * against the stored leaf before it can be read. No command takes a seed,
 * an identifier, a randomizer or an index from the caller.
 *
 * Three package-private hooks are overridden only by the desk tests' own
 * subclasses (desk/, never in the card build): the parameter set of each
 * level, the random draw, and named test points (tear and fault) that do
 * nothing here.
 */
public class LmsApplet extends Applet {
    // Commands (CLA 0x80).
    static final byte INS_KEYGEN = 0x70;
    static final byte INS_TREE = 0x71;
    static final byte INS_PUBLIC = 0x72;
    static final byte INS_BEGIN = 0x73;
    static final byte INS_MESSAGE = 0x74;
    static final byte INS_FINISH = 0x75;
    static final byte INS_READ = 0x76;
    static final byte INS_READ_P256 = 0x77;
    static final byte INS_STATUS = 0x78;

    static final short SW_NO_KEY = 0x6A88;
    static final short SW_ORDER = ISO7816.SW_CONDITIONS_NOT_SATISFIED;   // 0x6985
    static final short SW_USED_UP = 0x6984;
    static final short SW_CHECK_FAILED = 0x6F00;
    static final short SW_UNSUPPORTED = ISO7816.SW_FUNC_NOT_SUPPORTED;  // 0x6A81

    // Key states (persistent).
    static final byte KEY_NONE = 0;
    static final byte KEY_GENERATING = 1;
    static final byte KEY_SEEDED = 2;
    static final byte KEY_READY = 3;

    // Signing session states (transient; 0 is what a reset leaves).
    static final byte S_NONE = 0;
    static final byte S_BEGUN = 1;
    static final byte S_CONSUMED = 2;
    static final byte S_READABLE = 3;

    // What a random draw is for (the card ignores it; the known-answer
    // test's replay uses it to hand out the RFC's values).
    static final byte DRAW_TOP_SEED = 1;
    static final byte DRAW_TOP_I = 2;
    static final byte DRAW_TREE_SEED = 3;
    static final byte DRAW_TREE_I = 4;
    static final byte DRAW_TREE_C = 5;
    static final byte DRAW_SIG_C = 6;

    // Named test points (tear: the desk throws there, as a card pull would
    // stop the card; fault: the desk changes one byte there).
    static final byte T_KEYGEN_AFTER_GENERATING = 1;
    static final byte T_KEYGEN_AFTER_P256 = 2;
    static final byte T_KEYGEN_IN_TRANSACTION = 3;
    static final byte T_KEYGEN_AFTER_COMMIT = 4;
    static final byte T_KEYGEN_BEFORE_TRANSACTION = 5;
    static final byte T_TREE_BEFORE_DRAW_TRANSACTION = 9;
    static final byte T_TREE_BEFORE_COMMIT_TRANSACTION = 19;
    static final byte T_TREE_DRAWN = 10;
    static final byte T_TREE_IN_DRAW_TRANSACTION = 11;
    static final byte T_TREE_MID_LEAF = 12;
    static final byte T_TREE_BETWEEN_NODES = 13;
    static final byte T_TREE_BEFORE_PROGRESS = 14;
    static final byte T_TREE_BEFORE_ROOT_SIGNATURE = 15;
    static final byte T_TREE_MID_ROOT_STORE = 16;
    static final byte T_TREE_AFTER_ROOT_STORE = 17;
    static final byte T_TREE_AFTER_CURRENT = 18;
    static final byte T_BEGIN_BEFORE_WRITE = 20;
    static final byte T_BEGIN_AFTER_WRITE = 21;
    static final byte T_BEGIN_AFTER_RECORD = 22;
    static final byte T_BEGIN_AFTER_C = 23;
    static final byte T_FINISH_ENTRY = 30;
    static final byte T_FINISH_MID_CHAINS = 31;
    static final byte T_FINISH_AFTER_CHECK = 32;
    static final byte T_FINISH_AFTER_READABLE = 33;
    static final byte F_CHAIN = 40;
    static final byte F_DIGIT = 41;
    static final byte F_Q = 42;
    static final byte F_LEAF = 43;

    // RFC 8554 domain separators.
    private static final short D_PBLC = (short) 0x8080;
    private static final short D_MESG = (short) 0x8181;
    private static final short D_LEAF = (short) 0x8282;
    private static final short D_INTR = (short) 0x8383;

    private static final short N = 32;
    private static final short MAX_CHUNK = 240;            // message and read chunk
    private static final short CHUNK_SHIFT = 9;            // node store: 512 nodes per array
    private static final short CHUNK_MASK = 511;
    private static final short CAP = 32767;                // signatures per key at most (a short)
    private static final short COMMIT_NEEDED = 128;        // bytes the key-generation transaction needs

    // Java Card 3.0.5 constants, as numbers so the desk build compiles
    // against the older simulator's API.
    private static final byte RNG_TRNG = 3;
    private static final byte RNG_KEYGENERATION = 6;
    private static final byte SIG_ECDSA_SHA_256 = 33;
    private static final short LENGTH_EC_FP_256 = 256;

    // secp256r1 (FIPS 186-4 D.1.2.3; SEC 2), set on the keys before they are made.
    private static final byte[] P256_P = {
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
    private static final byte[] P256_A = {
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFC};
    private static final byte[] P256_B = {
        0x5A, (byte) 0xC6, 0x35, (byte) 0xD8, (byte) 0xAA, 0x3A, (byte) 0x93, (byte) 0xE7,
        (byte) 0xB3, (byte) 0xEB, (byte) 0xBD, 0x55, 0x76, (byte) 0x98, (byte) 0x86, (byte) 0xBC,
        0x65, 0x1D, 0x06, (byte) 0xB0, (byte) 0xCC, 0x53, (byte) 0xB0, (byte) 0xF6,
        0x3B, (byte) 0xCE, 0x3C, 0x3E, 0x27, (byte) 0xD2, 0x60, 0x4B};
    private static final byte[] P256_G = {
        0x04,
        0x6B, 0x17, (byte) 0xD1, (byte) 0xF2, (byte) 0xE1, 0x2C, 0x42, 0x47,
        (byte) 0xF8, (byte) 0xBC, (byte) 0xE6, (byte) 0xE5, 0x63, (byte) 0xA4, 0x40, (byte) 0xF2,
        0x77, 0x03, 0x7D, (byte) 0x81, 0x2D, (byte) 0xEB, 0x33, (byte) 0xA0,
        (byte) 0xF4, (byte) 0xA1, 0x39, 0x45, (byte) 0xD8, (byte) 0x98, (byte) 0xC2, (byte) 0x96,
        0x4F, (byte) 0xE3, 0x42, (byte) 0xE2, (byte) 0xFE, 0x1A, 0x7F, (byte) 0x9B,
        (byte) 0x8E, (byte) 0xE7, (byte) 0xEB, 0x4A, 0x7C, 0x0F, (byte) 0x9E, 0x16,
        0x2B, (byte) 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, (byte) 0xCE,
        (byte) 0xCB, (byte) 0xB6, 0x40, 0x68, 0x37, (byte) 0xBF, 0x51, (byte) 0xF5};
    private static final byte[] P256_N = {
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x00, 0x00, 0x00, 0x00,
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
        (byte) 0xBC, (byte) 0xE6, (byte) 0xFA, (byte) 0xAD, (byte) 0xA7, 0x17, (byte) 0x9E, (byte) 0x84,
        (byte) 0xF3, (byte) 0xB9, (byte) 0xCA, (byte) 0xC2, (byte) 0xFC, 0x63, 0x25, 0x51};

    // ---- parameters, fixed at install (index 0: top level, 1: bottom level)
    private final byte[] lmsType = new byte[2];
    private final byte[] otsType = new byte[2];
    private final short[] height = new short[2];
    private final short[] winternitz = new short[2];
    private final short[] chains = new short[2];          // p
    private final short[] leftShift = new short[2];       // ls
    private final short[] otsLen = new short[2];          // 4 + n + p * n
    private short total;                                  // signatures per key
    private short hssLen;

    // ---- persistent state
    private byte keyState;
    /** The leaf the next signature uses, over the whole key. Written in two places only. */
    private short next;
    private short currentTree;          // the bottom tree whose root the top key has signed, or -1
    private short bottomTree;           // the tree the stored bottom values belong to, or -1
    private short topProgress;          // top leaves built
    private short bottomProgress;       // bottom leaves built
    private final byte[] topSeed = new byte[N];
    private final byte[] topI = new byte[16];
    private final byte[] bottomSeed = new byte[N];
    private final byte[] bottomI = new byte[16];
    private final byte[] bottomC = new byte[N];          // the randomizer of the top signature over this tree
    private final Object[] topNodes;
    private final Object[] bottomNodes;
    private final byte[] topSignature;                  // the top LMS signature over the current tree's public key
    private final byte[] bottomHeader = new byte[8];     // u32str(LMS type) || u32str(LM-OTS type), bottom level
    private static final byte[] NSPK = {0, 0, 0, 1};

    // ---- the generator and the digests
    private RandomData rng;
    private byte rngAlg;
    private final MessageDigest chainDigest;            // private elements, chains, nodes
    private final MessageDigest keyDigest;              // a one-time public key, over its chain ends
    private final MessageDigest msgDigest;              // Q
    private KeyPair ec;
    private Signature ecdsa;

    // ---- transient
    private final byte[] session;       // [0] state [1] P-256 asked [2..4) leaf [4..8) u32str(bottom leaf) [8..10) P-256 length
    private final byte[] otsSig;        // type || C || y[0..p): the one-time signature being made (0x76 reads it); for a
                                        // tree's root signature, first the bottom tree's public key it signs
    private final byte[] seeds;         // SEED || I || C as drawn, until stored (80 bytes); 0x76 never reads it
    private final byte[] scratch;       // I || u32str(q) || u16str(i) || u8str(j) || tmp: one chain hash input (55 bytes)
    private final byte[] hashIn;        // other hash inputs (up to 54 bytes)
    private final byte[] tmp;           // a 32-byte hash output
    private final byte[] storedLeaf;    // the stored leaf, read for the check
    private final byte[] q1;            // Q || Cksm(Q), as signed
    private final byte[] q2;            // Q || Cksm(Q), the check's own copy
    private final byte[] p256Sig;

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new LmsApplet().register();
    }

    protected LmsApplet() {
        for (byte level = 0; level < 2; level++) {
            byte lt = lmsTypeOf(level), ot = otsTypeOf(level);
            lmsType[level] = lt;
            otsType[level] = ot;
            if (lt < 5 || lt > 6 || ot < 1 || ot > 4) {
                ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
            }
            height[level] = (short) (5 * (lt - 4));
            short w = ot == 1 ? 1 : ot == 2 ? 2 : ot == 3 ? (short) 4 : (short) 8;
            winternitz[level] = w;
            chains[level] = ot == 1 ? 265 : ot == 2 ? 133 : ot == 3 ? (short) 67 : (short) 34;
            leftShift[level] = ot == 1 ? 7 : ot == 2 ? 6 : ot == 3 ? (short) 4 : (short) 0;
            otsLen[level] = (short) (4 + N + chains[level] * N);
        }
        short hSum = (short) (height[0] + height[1]);
        total = hSum >= 15 ? CAP : (short) (1 << hSum);
        hssLen = (short) (4 + lmsLen((byte) 0) + 24 + N + lmsLen((byte) 1));
        bottomHeader[3] = lmsType[1];
        bottomHeader[7] = otsType[1];
        topNodes = nodeStore(height[0]);
        bottomNodes = nodeStore(height[1]);
        topSignature = new byte[lmsLen((byte) 0)];
        currentTree = -1;
        bottomTree = -1;

        chainDigest = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        keyDigest = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        msgDigest = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        try {
            ecdsa = Signature.getInstance(SIG_ECDSA_SHA_256, false);
            ECPublicKey pub = (ECPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC, LENGTH_EC_FP_256, false);
            ECPrivateKey priv = (ECPrivateKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE, LENGTH_EC_FP_256, false);
            setP256(pub);
            setP256(priv);
            ec = new KeyPair(pub, priv);
        } catch (CryptoException e) {
            ecdsa = null;   // no P-256 on this platform: signing with P1 = 0x01 is refused
            ec = null;
        }

        session = JCSystem.makeTransientByteArray((short) 10, JCSystem.CLEAR_ON_DESELECT);
        short big = otsLen[0] > otsLen[1] ? otsLen[0] : otsLen[1];
        otsSig = JCSystem.makeTransientByteArray(big, JCSystem.CLEAR_ON_DESELECT);
        seeds = JCSystem.makeTransientByteArray((short) (N + 16 + N), JCSystem.CLEAR_ON_DESELECT);
        scratch = JCSystem.makeTransientByteArray((short) 55, JCSystem.CLEAR_ON_DESELECT);
        hashIn = JCSystem.makeTransientByteArray((short) 56, JCSystem.CLEAR_ON_DESELECT);
        tmp = JCSystem.makeTransientByteArray(N, JCSystem.CLEAR_ON_DESELECT);
        storedLeaf = JCSystem.makeTransientByteArray(N, JCSystem.CLEAR_ON_DESELECT);
        q1 = JCSystem.makeTransientByteArray((short) (N + 2), JCSystem.CLEAR_ON_DESELECT);
        q2 = JCSystem.makeTransientByteArray((short) (N + 2), JCSystem.CLEAR_ON_DESELECT);
        p256Sig = JCSystem.makeTransientByteArray((short) 72, JCSystem.CLEAR_ON_DESELECT);
    }

    // ---------------------------------------------------------------- hooks

    /** The LMS type of a level (5: H5, 6: H10). The card: H5 at both. */
    byte lmsTypeOf(byte level) {
        return 5;
    }

    /** The LM-OTS type of a level (1 to 4: W1 to W8). The card: W4 at both. */
    byte otsTypeOf(byte level) {
        return 3;
    }

    /** Picks the generator: the key-generation one, else the true random one, else none. */
    boolean generatorReady() {
        if (rng == null) {
            try {
                rng = RandomData.getInstance(RNG_KEYGENERATION);
                rngAlg = RNG_KEYGENERATION;
            } catch (CryptoException e) {
                try {
                    rng = RandomData.getInstance(RNG_TRNG);
                    rngAlg = RNG_TRNG;
                } catch (CryptoException e2) {
                    return false;
                }
            }
        }
        return true;
    }

    byte generatorId() {
        return rngAlg;
    }

    /** Random bytes from the generator, into transient memory. `what` is ignored here. */
    void draw(byte[] buf, short off, short len, byte what) {
        rng.generateData(buf, off, len);
    }

    /**
     * A named test point. Nothing happens here. (The desk tests throw at an
     * armed point, as a card pull would stop the card, and save the
     * persistent state at the points just before each transaction, to model
     * the card's rollback.)
     */
    void tear(byte point) {
    }

    /** A named fault point over buf[off]. Nothing happens here. */
    void fault(byte point, byte[] buf, short off) {
    }

    // ---------------------------------------------------------------- APDUs

    public boolean select() {
        endSession();
        return true;
    }

    public void deselect() {
        endSession();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buf = apdu.getBuffer();
        if (buf[ISO7816.OFFSET_CLA] != (byte) 0x80) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        switch (buf[ISO7816.OFFSET_INS]) {
            case INS_KEYGEN:
                keygen(buf[ISO7816.OFFSET_P1]);
                return;
            case INS_TREE:
                tree(apdu, buf);
                return;
            case INS_PUBLIC:
                publicKeys(apdu, buf);
                return;
            case INS_BEGIN:
                begin(apdu, buf);
                return;
            case INS_MESSAGE:
                message(apdu, buf);
                return;
            case INS_FINISH:
                finish(apdu, buf);
                return;
            case INS_READ:
                read(apdu, buf);
                return;
            case INS_READ_P256:
                readP256(apdu, buf);
                return;
            case INS_STATUS:
                status(apdu, buf);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    /** 0x70: start key generation. P1 = 0x01 replaces a key that exists. */
    private void keygen(byte p1) {
        if (p1 != 0 && p1 != 1) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        if (keyState != KEY_NONE && p1 != 1) {
            ISOException.throwIt(SW_ORDER);
        }
        if (!generatorReady()) {
            ISOException.throwIt(SW_UNSUPPORTED);
        }
        if (JCSystem.getTransactionDepth() != 0 || JCSystem.getUnusedCommitCapacity() < COMMIT_NEEDED) {
            ISOException.throwIt(SW_CHECK_FAILED);
        }
        endSession();
        keyState = KEY_GENERATING;          // from here everything else is refused
        tear(T_KEYGEN_AFTER_GENERATING);
        if (ec != null) {
            ec.genKeyPair();
        }
        tear(T_KEYGEN_AFTER_P256);
        try {
            draw(seeds, (short) 0, N, DRAW_TOP_SEED);
            draw(seeds, N, (short) 16, DRAW_TOP_I);
            tear(T_KEYGEN_BEFORE_TRANSACTION);
            JCSystem.beginTransaction();
            Util.arrayCopy(seeds, (short) 0, topSeed, (short) 0, N);
            Util.arrayCopy(seeds, N, topI, (short) 0, (short) 16);
            next = 0;
            currentTree = -1;
            bottomTree = -1;
            topProgress = 0;
            bottomProgress = 0;
            tear(T_KEYGEN_IN_TRANSACTION);
            keyState = KEY_SEEDED;
            JCSystem.commitTransaction();
        } finally {
            Util.arrayFillNonAtomic(seeds, (short) 0, (short) seeds.length, (byte) 0);
        }
        tear(T_KEYGEN_AFTER_COMMIT);
    }

    /** 0x71: one step of the tree that is owed, building up to P1 leaves. */
    private void tree(APDU apdu, byte[] buf) {
        short most = (short) (buf[ISO7816.OFFSET_P1] & 0xFF);
        if (most == 0) {
            most = 1;
        }
        if (keyState == KEY_NONE) {
            ISOException.throwIt(SW_NO_KEY);
        }
        endSession();       // a build must not change nodes a pending signature needs
        short j = owedTree();
        if (j == -2) {
            ISOException.throwIt(SW_ORDER);
        }
        try {
            if (j == -1) {
                short leaves = (short) (1 << height[0]);
                for (short k = 0; k < most && topProgress < leaves; k++) {
                    short q = topProgress;
                    buildLeaf((byte) 0, topNodes, topSeed, topI, q);
                    tear(T_TREE_BEFORE_PROGRESS);
                    topProgress = (short) (q + 1);
                }
            } else if (bottomTree != j) {
                drawTree(j);
            } else if (bottomProgress < (short) (1 << height[1])) {
                short leaves = (short) (1 << height[1]);
                for (short k = 0; k < most && bottomProgress < leaves; k++) {
                    short q = bottomProgress;
                    buildLeaf((byte) 1, bottomNodes, bottomSeed, bottomI, q);
                    tear(T_TREE_BEFORE_PROGRESS);
                    bottomProgress = (short) (q + 1);
                }
            } else {
                signTree(j);
            }
        } finally {
            // A root signature (made, or refused by its check) is in otsSig: 0x76 reads that
            // buffer, so nothing a tree step put there stays.
            Util.arrayFillNonAtomic(otsSig, (short) 0, (short) otsSig.length, (byte) 0);
            wipeWork();
        }
        short len = progress(buf, (short) 0);
        apdu.setOutgoingAndSend((short) 0, len);
    }

    /**
     * The tree owed: -1 the top tree, j >= 0 bottom tree j, -2 none. A tree
     * is owed while the key is SEEDED (the top tree, then bottom tree 0),
     * or when the key is READY, not used up, and every leaf of the current
     * bottom tree has been taken.
     */
    private short owedTree() {
        if (keyState == KEY_SEEDED) {
            return topProgress < (short) (1 << height[0]) ? (short) -1 : 0;
        }
        if (keyState == KEY_READY && next >= 0 && next < total
                && (short) (next >> height[1]) == (short) (currentTree + 1)) {
            return (short) (currentTree + 1);
        }
        return -2;
    }

    /** New SEED, I and top randomizer for bottom tree j, stored in one transaction with the tree's number. */
    private void drawTree(short j) {
        try {
            draw(seeds, (short) 0, N, DRAW_TREE_SEED);
            draw(seeds, N, (short) 16, DRAW_TREE_I);
            draw(seeds, (short) (N + 16), N, DRAW_TREE_C);
            tear(T_TREE_DRAWN);
            tear(T_TREE_BEFORE_DRAW_TRANSACTION);
            JCSystem.beginTransaction();
            Util.arrayCopy(seeds, (short) 0, bottomSeed, (short) 0, N);
            Util.arrayCopy(seeds, N, bottomI, (short) 0, (short) 16);
            Util.arrayCopy(seeds, (short) (N + 16), bottomC, (short) 0, N);
            bottomProgress = 0;
            tear(T_TREE_IN_DRAW_TRANSACTION);
            bottomTree = j;
            JCSystem.commitTransaction();
        } finally {
            Util.arrayFillNonAtomic(seeds, (short) 0, (short) seeds.length, (byte) 0);
        }
    }

    /**
     * Signs bottom tree j's public key with top leaf j, checks it, stores it,
     * and only then makes j the current tree. Recomputed after a tear from
     * the same stored values, so it comes out the same.
     */
    private void signTree(short j) {
        // The message: the bottom tree's LMS public key.
        Util.arrayCopyNonAtomic(bottomHeader, (short) 0, otsSig, (short) 0, (short) 8);
        Util.arrayCopyNonAtomic(bottomI, (short) 0, otsSig, (short) 8, (short) 16);
        copyNode(bottomNodes, (short) 1, otsSig, (short) 24);
        startQ(topI, j, bottomC);
        msgDigest.doFinal(otsSig, (short) 0, (short) (24 + N), q1, (short) 0);
        Util.arrayCopyNonAtomic(q1, (short) 0, q2, (short) 0, N);
        Util.arrayFillNonAtomic(otsSig, (short) 0, (short) 56, (byte) 0);
        checksum((byte) 0, q1);
        checksum((byte) 0, q2);
        otsSig[3] = otsType[0];
        Util.arrayCopyNonAtomic(bottomC, (short) 0, otsSig, (short) 4, N);
        tear(T_TREE_BEFORE_ROOT_SIGNATURE);
        otsSign((byte) 0, j, topSeed, topI);
        if (!otsCheck((byte) 0, j, topI, topNodes)) {
            ISOException.throwIt(SW_CHECK_FAILED);
        }
        // Store: u32str(j) || one-time signature || u32str(LMS type) || path.
        short len = otsLen[0];
        Util.setShort(topSignature, (short) 0, (short) 0);
        Util.setShort(topSignature, (short) 2, j);
        short half = (short) (len / 2);
        Util.arrayCopyNonAtomic(otsSig, (short) 0, topSignature, (short) 4, half);
        tear(T_TREE_MID_ROOT_STORE);
        Util.arrayCopyNonAtomic(otsSig, half, topSignature, (short) (4 + half), (short) (len - half));
        short at = (short) (4 + len);
        Util.setShort(topSignature, at, (short) 0);
        Util.setShort(topSignature, (short) (at + 2), lmsType[0]);
        at += 4;
        short r = (short) ((1 << height[0]) + j);
        for (short i = 0; i < height[0]; i++, r >>= 1) {
            copyNode(topNodes, (short) (r ^ 1), topSignature, at);
            at += N;
        }
        tear(T_TREE_AFTER_ROOT_STORE);
        tear(T_TREE_BEFORE_COMMIT_TRANSACTION);
        JCSystem.beginTransaction();
        currentTree = j;
        if (keyState == KEY_SEEDED) {
            keyState = KEY_READY;
        }
        JCSystem.commitTransaction();
        tear(T_TREE_AFTER_CURRENT);
    }

    /** 0x72: the HSS public key (60 bytes), then the P-256 point (65 bytes) when there is one. */
    private void publicKeys(APDU apdu, byte[] buf) {
        requireReady();
        Util.setShort(buf, (short) 0, (short) 0);
        Util.setShort(buf, (short) 2, (short) 2);
        Util.setShort(buf, (short) 4, (short) 0);
        Util.setShort(buf, (short) 6, lmsType[0]);
        Util.setShort(buf, (short) 8, (short) 0);
        Util.setShort(buf, (short) 10, otsType[0]);
        Util.arrayCopyNonAtomic(topI, (short) 0, buf, (short) 12, (short) 16);
        copyNode(topNodes, (short) 1, buf, (short) 28);
        short len = 60;
        if (ec != null) {
            len += ((ECPublicKey) ec.getPublic()).getW(buf, len);
        }
        apdu.setOutgoingAndSend((short) 0, len);
    }

    /**
     * 0x73: reserve the next leaf. The incremented index is written and read
     * back before anything is done with the leaf; then the session record,
     * the randomizer and the start of Q. P1 = 0x01 also makes a P-256
     * signature over the same message.
     */
    private void begin(APDU apdu, byte[] buf) {
        byte p1 = buf[ISO7816.OFFSET_P1];
        if (p1 != 0 && p1 != 1) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        requireReady();
        endSession();       // a session still open loses its leaf
        short q = next;
        if (q < 0 || q >= total) {
            ISOException.throwIt(SW_USED_UP);
        }
        if (bottomTree != currentTree || currentTree != (short) (q >> height[1])) {
            ISOException.throwIt(SW_ORDER);
        }
        if (JCSystem.getTransactionDepth() != 0) {
            ISOException.throwIt(SW_ORDER);
        }
        if (p1 == 1 && ecdsa == null) {
            ISOException.throwIt(SW_UNSUPPORTED);
        }
        tear(T_BEGIN_BEFORE_WRITE);
        next = (short) (q + 1);
        if (next != (short) (q + 1)) {
            ISOException.throwIt(SW_CHECK_FAILED);
        }
        tear(T_BEGIN_AFTER_WRITE);
        boolean ok = false;
        try {
            short leaf = (short) (q & (short) ((1 << height[1]) - 1));
            Util.setShort(session, (short) 2, q);
            Util.setShort(session, (short) 4, (short) 0);
            Util.setShort(session, (short) 6, leaf);
            session[1] = p1;
            session[0] = S_BEGUN;
            tear(T_BEGIN_AFTER_RECORD);
            otsSig[3] = otsType[1];
            draw(otsSig, (short) 4, N, DRAW_SIG_C);
            tear(T_BEGIN_AFTER_C);
            startQ(bottomI, leaf, otsSig, (short) 4);
            if (p1 == 1) {
                ecdsa.init(ec.getPrivate(), Signature.MODE_SIGN);
            }
            ok = true;
        } finally {
            if (!ok) {
                endSession();
            }
        }
        Util.setShort(buf, (short) 0, q);
        Util.setShort(buf, (short) 2, (short) (total - next));
        apdu.setOutgoingAndSend((short) 0, (short) 4);
    }

    /** 0x74: up to 240 bytes of the message. Any failure ends the session. */
    private void message(APDU apdu, byte[] buf) {
        if (session[0] != S_BEGUN) {
            ISOException.throwIt(SW_ORDER);
        }
        boolean ok = false;
        try {
            short len = apdu.setIncomingAndReceive();
            if (len > MAX_CHUNK || len != (short) (buf[ISO7816.OFFSET_LC] & 0xFF)) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            msgDigest.update(buf, ISO7816.OFFSET_CDATA, len);
            if (session[1] == 1) {
                ecdsa.update(buf, ISO7816.OFFSET_CDATA, len);
            }
            ok = true;
        } finally {
            if (!ok) {
                endSession();
            }
        }
    }

    /**
     * 0x75: the session is consumed before anything else, so this runs once
     * per leaf. Signs, checks the signature against the stored leaf, makes
     * the P-256 signature if asked, and only then lets the signature be read.
     * Any failure loses the leaf and wipes the signature.
     */
    private void finish(APDU apdu, byte[] buf) {
        if (session[0] != S_BEGUN) {
            ISOException.throwIt(SW_ORDER);
        }
        session[0] = S_CONSUMED;
        boolean ok = false;
        try {
            tear(T_FINISH_ENTRY);
            short q = Util.getShort(session, (short) 2);
            short leaf = Util.getShort(session, (short) 6);
            if (keyState != KEY_READY || next <= q || bottomTree != currentTree
                    || currentTree != (short) (q >> height[1])) {
                ISOException.throwIt(SW_ORDER);
            }
            msgDigest.doFinal(q1, (short) 0, (short) 0, q1, (short) 0);
            Util.arrayCopyNonAtomic(q1, (short) 0, q2, (short) 0, N);
            checksum((byte) 1, q1);
            checksum((byte) 1, q2);
            fault(F_DIGIT, q1, (short) 0);
            otsSign((byte) 1, leaf, bottomSeed, bottomI);
            fault(F_Q, q2, (short) 0);
            if (!otsCheck((byte) 1, leaf, bottomI, bottomNodes)) {
                ISOException.throwIt(SW_CHECK_FAILED);
            }
            tear(T_FINISH_AFTER_CHECK);
            if (session[1] == 1) {
                Util.setShort(session, (short) 8, ecdsa.sign(q1, (short) 0, (short) 0, p256Sig, (short) 0));
            }
            session[0] = S_READABLE;
            ok = true;
            tear(T_FINISH_AFTER_READABLE);
        } finally {
            wipeWork();
            if (!ok) {
                endSession();
            }
        }
        Util.setShort(buf, (short) 0, hssLen);
        apdu.setOutgoingAndSend((short) 0, (short) 2);
    }

    /** 0x76: bytes of the HSS signature from offset P1-P2, up to 240. */
    private void read(APDU apdu, byte[] buf) {
        if (session[0] != S_READABLE) {
            ISOException.throwIt(SW_ORDER);
        }
        short off = Util.getShort(buf, ISO7816.OFFSET_P1);
        if (off < 0 || off >= hssLen) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        short n = (short) (hssLen - off);
        if (n > MAX_CHUNK) {
            n = MAX_CHUNK;
        }
        short le = apdu.setOutgoing();
        if (n > le) {
            n = le;
        }
        short end = (short) (off + n);
        short at = 0;
        at = part(NSPK, (short) 0, (short) 4, at, off, end, buf);
        at = part(topSignature, (short) 0, (short) topSignature.length, at, off, end, buf);
        at = part(bottomHeader, (short) 0, (short) 8, at, off, end, buf);
        at = part(bottomI, (short) 0, (short) 16, at, off, end, buf);
        at = partNode(bottomNodes, (short) 1, at, off, end, buf);
        at = part(session, (short) 4, (short) 4, at, off, end, buf);
        at = part(otsSig, (short) 0, otsLen[1], at, off, end, buf);
        at = part(bottomHeader, (short) 0, (short) 4, at, off, end, buf);
        short r = (short) ((1 << height[1]) + Util.getShort(session, (short) 6));
        for (short i = 0; i < height[1]; i++, r >>= 1) {
            at = partNode(bottomNodes, (short) (r ^ 1), at, off, end, buf);
        }
        apdu.setOutgoingLength(n);
        apdu.sendBytes((short) 0, n);
    }

    /** Copies the part of src[srcOff, srcOff + len), at signature offset `at`, that falls in [off, end). */
    private static short part(byte[] src, short srcOff, short len, short at, short off, short end, byte[] out) {
        short a = at > off ? at : off;
        short b = (short) (at + len) < end ? (short) (at + len) : end;
        if (a < b) {
            Util.arrayCopyNonAtomic(src, (short) (srcOff + (short) (a - at)), out, (short) (a - off), (short) (b - a));
        }
        return (short) (at + len);
    }

    private short partNode(Object[] store, short r, short at, short off, short end, byte[] out) {
        return part(chunk(store, r), nodeOffset(r), N, at, off, end, out);
    }

    /** 0x77: the P-256 signature (DER), when asked for and the LMS signature checked. */
    private void readP256(APDU apdu, byte[] buf) {
        if (session[0] != S_READABLE || session[1] != 1) {
            ISOException.throwIt(SW_ORDER);
        }
        short len = Util.getShort(session, (short) 8);
        Util.arrayCopyNonAtomic(p256Sig, (short) 0, buf, (short) 0, len);
        apdu.setOutgoingAndSend((short) 0, len);
    }

    /** 0x78: state, counts, the tree owed and its progress, memory, the generator, the parameters. */
    private void status(APDU apdu, byte[] buf) {
        buf[0] = keyState;
        Util.setShort(buf, (short) 1, next);
        Util.setShort(buf, (short) 3, keyState == KEY_READY && next >= 0 && next < total ? (short) (total - next) : 0);
        short len = progress(buf, (short) 5);
        short at = (short) (5 + len);
        Util.setShort(buf, at, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT));
        Util.setShort(buf, (short) (at + 2), JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT));
        buf[(short) (at + 4)] = generatorId();
        buf[(short) (at + 5)] = (byte) (ecdsa != null ? 1 : 0);
        buf[(short) (at + 6)] = session[0];
        buf[(short) (at + 7)] = lmsType[0];
        buf[(short) (at + 8)] = otsType[0];
        buf[(short) (at + 9)] = lmsType[1];
        buf[(short) (at + 10)] = otsType[1];
        Util.setShort(buf, (short) (at + 11), total);
        Util.setShort(buf, (short) (at + 13), currentTree);
        Util.setShort(buf, (short) (at + 15), bottomTree);
        apdu.setOutgoingAndSend((short) 0, (short) (at + 17));
    }

    /** The tree owed (0 none, 1 top, 2 bottom), its number, its progress and its leaf count: 7 bytes. */
    private short progress(byte[] buf, short at) {
        short j = owedTree();
        if (j == -2) {
            buf[at] = 0;
            Util.setShort(buf, (short) (at + 1), (short) -1);
            Util.setShort(buf, (short) (at + 3), (short) 0);
            Util.setShort(buf, (short) (at + 5), (short) 0);
        } else if (j == -1) {
            buf[at] = 1;
            Util.setShort(buf, (short) (at + 1), (short) 0);
            Util.setShort(buf, (short) (at + 3), topProgress);
            Util.setShort(buf, (short) (at + 5), (short) (1 << height[0]));
        } else {
            buf[at] = 2;
            Util.setShort(buf, (short) (at + 1), j);
            Util.setShort(buf, (short) (at + 3), bottomTree == j ? bottomProgress : 0);
            Util.setShort(buf, (short) (at + 5), (short) (1 << height[1]));
        }
        return 7;
    }

    // ---------------------------------------------------------------- LMS

    private short lmsLen(byte level) {
        return (short) (4 + otsLen[level] + 4 + height[level] * N);
    }

    private static Object[] nodeStore(short h) {
        short nodes = (short) ((1 << (h + 1)) - 1);
        short arrays = (short) ((short) (nodes + CHUNK_MASK) >> CHUNK_SHIFT);
        Object[] store = new Object[arrays];
        for (short k = 0; k < arrays; k++) {
            short left = (short) (nodes - (short) (k << CHUNK_SHIFT));
            store[k] = new byte[(short) ((left > (short) (CHUNK_MASK + 1) ? (short) (CHUNK_MASK + 1) : left) * N)];
        }
        return store;
    }

    private static byte[] chunk(Object[] store, short r) {
        return (byte[]) store[(short) ((short) (r - 1) >> CHUNK_SHIFT)];
    }

    private static short nodeOffset(short r) {
        return (short) ((short) ((short) (r - 1) & CHUNK_MASK) * N);
    }

    private static void copyNode(Object[] store, short r, byte[] out, short outOff) {
        Util.arrayCopyNonAtomic(chunk(store, r), nodeOffset(r), out, outOff, N);
    }

    /** One 32-byte node written with an atomic copy. */
    private static void writeNode(Object[] store, short r, byte[] node) {
        Util.arrayCopy(node, (short) 0, chunk(store, r), nodeOffset(r), N);
    }

    /** scratch = I || u32str(q) for the chain hashes of leaf q. */
    private void setIq(byte[] id, short q) {
        Util.arrayCopyNonAtomic(id, (short) 0, scratch, (short) 0, (short) 16);
        Util.setShort(scratch, (short) 16, (short) 0);
        Util.setShort(scratch, (short) 18, q);
    }

    /** scratch[23, 55) = x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED) (RFC 8554 appendix A). */
    private void privateElement(short i, byte[] seed) {
        Util.setShort(scratch, (short) 20, i);
        scratch[22] = (byte) 0xFF;
        Util.arrayCopyNonAtomic(seed, (short) 0, scratch, (short) 23, N);
        chainDigest.doFinal(scratch, (short) 0, (short) 55, tmp, (short) 0);
        Util.arrayCopyNonAtomic(tmp, (short) 0, scratch, (short) 23, N);
    }

    /** Chain steps j = from .. to - 1 on scratch[23, 55) for chain i. */
    private void chain(short i, short from, short to) {
        Util.setShort(scratch, (short) 20, i);
        for (short j = from; j < to; j++) {
            scratch[22] = (byte) j;
            chainDigest.doFinal(scratch, (short) 0, (short) 55, tmp, (short) 0);
            Util.arrayCopyNonAtomic(tmp, (short) 0, scratch, (short) 23, N);
        }
    }

    /** coef(S, i, w) of RFC 8554 section 3.1.3. */
    private static short coef(byte[] s, short i, short w) {
        short bit = (short) (i * w);
        short shift = (short) (8 - (short) ((short) (bit & 7) + w));
        return (short) ((short) ((s[(short) (bit >> 3)] & 0xFF) >> shift) & (short) ((1 << w) - 1));
    }

    /** s[32, 34) = Cksm(s[0, 32)) shifted left by ls (RFC 8554 section 4.4). */
    private void checksum(byte level, byte[] s) {
        short w = winternitz[level];
        short top = (short) ((1 << w) - 1);
        short digits = (short) (8 * N / w);
        short sum = 0;
        for (short i = 0; i < digits; i++) {
            sum += (short) (top - coef(s, i, w));
        }
        Util.setShort(s, N, (short) (sum << leftShift[level]));
    }

    /** Starts Q = H(I || u32str(q) || u16str(D_MESG) || C || message) with C from c[cOff, cOff + 32). */
    private void startQ(byte[] id, short q, byte[] c, short cOff) {
        Util.arrayCopyNonAtomic(id, (short) 0, hashIn, (short) 0, (short) 16);
        Util.setShort(hashIn, (short) 16, (short) 0);
        Util.setShort(hashIn, (short) 18, q);
        Util.setShort(hashIn, (short) 20, D_MESG);
        Util.arrayCopyNonAtomic(c, cOff, hashIn, (short) 22, N);
        msgDigest.reset();
        msgDigest.update(hashIn, (short) 0, (short) 54);
    }

    private void startQ(byte[] id, short q, byte[] c) {
        startQ(id, q, c, (short) 0);
    }

    /** The one-time public key of leaf q (RFC 8554 algorithm 1), hashed into its leaf node (into tmp). */
    private void leafNode(byte level, short q, byte[] seed, byte[] id) {
        short top = (short) ((1 << winternitz[level]) - 1);
        short p = chains[level];
        setIq(id, q);
        keyDigest.reset();
        keyDigest.update(scratch, (short) 0, (short) 20);
        Util.setShort(hashIn, (short) 0, D_PBLC);
        keyDigest.update(hashIn, (short) 0, (short) 2);
        for (short i = 0; i < p; i++) {
            privateElement(i, seed);
            chain(i, (short) 0, top);
            keyDigest.update(scratch, (short) 23, N);
            if (i == (short) (p / 2)) {
                tear(T_TREE_MID_LEAF);
            }
        }
        keyDigest.doFinal(hashIn, (short) 0, (short) 0, tmp, (short) 0);
        leafHash(level, id, q, tmp);
    }

    /** tmp = H(I || u32str(2^h + q) || u16str(D_LEAF) || k), with k in tmp. */
    private void leafHash(byte level, byte[] id, short q, byte[] k) {
        Util.arrayCopyNonAtomic(id, (short) 0, hashIn, (short) 0, (short) 16);
        Util.setShort(hashIn, (short) 16, (short) 0);
        Util.setShort(hashIn, (short) 18, (short) ((1 << height[level]) + q));
        Util.setShort(hashIn, (short) 20, D_LEAF);
        Util.arrayCopyNonAtomic(k, (short) 0, hashIn, (short) 22, N);
        chainDigest.doFinal(hashIn, (short) 0, (short) 54, tmp, (short) 0);
    }

    /** Builds leaf q, writes it, then the internal nodes it completes (leaves are built in order). */
    private void buildLeaf(byte level, Object[] store, byte[] seed, byte[] id, short q) {
        leafNode(level, q, seed, id);
        short r = (short) ((1 << height[level]) + q);
        writeNode(store, r, tmp);
        tear(T_TREE_BETWEEN_NODES);
        while (r > 1 && (r & 1) == 1) {
            r >>= 1;
            Util.arrayCopyNonAtomic(id, (short) 0, hashIn, (short) 0, (short) 16);
            Util.setShort(hashIn, (short) 16, (short) 0);
            Util.setShort(hashIn, (short) 18, r);
            Util.setShort(hashIn, (short) 20, D_INTR);
            chainDigest.update(hashIn, (short) 0, (short) 22);
            short left = (short) (r << 1);
            chainDigest.update(chunk(store, left), nodeOffset(left), N);
            short right = (short) (left + 1);
            chainDigest.doFinal(chunk(store, right), nodeOffset(right), N, tmp, (short) 0);
            writeNode(store, r, tmp);
        }
    }

    /** The one-time signature of leaf q over Q (q1) into otsSig[36, ...) (RFC 8554 algorithm 3). */
    private void otsSign(byte level, short q, byte[] seed, byte[] id) {
        short w = winternitz[level];
        short p = chains[level];
        setIq(id, q);
        for (short i = 0; i < p; i++) {
            privateElement(i, seed);
            chain(i, (short) 0, coef(q1, i, w));
            Util.arrayCopyNonAtomic(scratch, (short) 23, otsSig, (short) (4 + N + i * N), N);
            if (i == 1) {
                fault(F_CHAIN, otsSig, (short) (4 + N + i * N));
            }
            if (i == (short) (p / 2)) {
                tear(T_FINISH_MID_CHAINS);
            }
        }
    }

    /**
     * Checks the one-time signature in otsSig against the stored leaf q
     * (RFC 8554 algorithm 4b, then the leaf hash), with the check's own copy
     * of Q, which must equal the one signed.
     */
    private boolean otsCheck(byte level, short q, byte[] id, Object[] store) {
        if (Util.arrayCompare(q1, (short) 0, q2, (short) 0, (short) (N + 2)) != 0) {
            return false;
        }
        short w = winternitz[level];
        short top = (short) ((1 << w) - 1);
        short p = chains[level];
        if (otsSig[0] != 0 || otsSig[1] != 0 || otsSig[2] != 0 || otsSig[3] != otsType[level]) {
            return false;
        }
        setIq(id, q);
        keyDigest.reset();
        keyDigest.update(scratch, (short) 0, (short) 20);
        Util.setShort(hashIn, (short) 0, D_PBLC);
        keyDigest.update(hashIn, (short) 0, (short) 2);
        for (short i = 0; i < p; i++) {
            Util.arrayCopyNonAtomic(otsSig, (short) (4 + N + i * N), scratch, (short) 23, N);
            chain(i, coef(q2, i, w), top);
            keyDigest.update(scratch, (short) 23, N);
        }
        keyDigest.doFinal(hashIn, (short) 0, (short) 0, tmp, (short) 0);
        leafHash(level, id, q, tmp);
        copyNode(store, (short) ((1 << height[level]) + q), storedLeaf, (short) 0);
        fault(F_LEAF, storedLeaf, (short) 0);
        return Util.arrayCompare(tmp, (short) 0, storedLeaf, (short) 0, N) == 0;
    }

    // ---------------------------------------------------------------- housekeeping

    private void requireReady() {
        if (keyState == KEY_NONE) {
            ISOException.throwIt(SW_NO_KEY);
        }
        if (keyState != KEY_READY) {
            ISOException.throwIt(SW_ORDER);
        }
    }

    /** Ends the signing session: its leaf, if it had one, stays used. */
    private void endSession() {
        session[0] = S_NONE;
        Util.arrayFillNonAtomic(session, (short) 1, (short) (session.length - 1), (byte) 0);
        Util.arrayFillNonAtomic(otsSig, (short) 0, (short) otsSig.length, (byte) 0);
        Util.arrayFillNonAtomic(p256Sig, (short) 0, (short) p256Sig.length, (byte) 0);
        msgDigest.reset();
        wipeWork();
    }

    /** Wipes what held private elements, chain values, seeds and Q. */
    private void wipeWork() {
        Util.arrayFillNonAtomic(seeds, (short) 0, (short) seeds.length, (byte) 0);
        Util.arrayFillNonAtomic(scratch, (short) 0, (short) scratch.length, (byte) 0);
        Util.arrayFillNonAtomic(hashIn, (short) 0, (short) hashIn.length, (byte) 0);
        Util.arrayFillNonAtomic(tmp, (short) 0, N, (byte) 0);
        Util.arrayFillNonAtomic(storedLeaf, (short) 0, N, (byte) 0);
        Util.arrayFillNonAtomic(q1, (short) 0, (short) q1.length, (byte) 0);
        Util.arrayFillNonAtomic(q2, (short) 0, (short) q2.length, (byte) 0);
        chainDigest.reset();
        keyDigest.reset();
    }

    private static void setP256(ECKey k) {
        k.setFieldFP(P256_P, (short) 0, (short) P256_P.length);
        k.setA(P256_A, (short) 0, (short) P256_A.length);
        k.setB(P256_B, (short) 0, (short) P256_B.length);
        k.setG(P256_G, (short) 0, (short) P256_G.length);
        k.setR(P256_N, (short) 0, (short) P256_N.length);
        k.setK((short) 1);
    }
}
