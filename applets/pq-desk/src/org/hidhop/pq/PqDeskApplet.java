// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;

/**
 * Desk prototype: post-quantum building blocks in applet code, to measure
 * what they cost on a Java Card. It is not for use: the only key it holds is
 * a test key loaded from published or freshly made test vectors.
 *
 * Commands (CLA 0x80):
 *   INS 0x01 SHA3-256, 0x02 SHA3-512, 0x03 SHAKE128, 0x04 SHAKE256.
 *     P1 bit 0x01: more data follows in the next command (absorb only).
 *     P1 bit 0x02: this command continues the previous one (don't restart).
 *     P2: output length for SHAKE (0 means 32).
 *   INS 0x20 load an ML-KEM-512 decapsulation key (1,632 bytes, over several
 *     commands with P1 0x01/0x02 as above). The key is refused (6A80) unless
 *     H(ek) is the hash it carries (FIPS 203's hash check).
 *   INS 0x21 ML-KEM-512 decapsulation: the ciphertext (768 bytes, over
 *     several commands); the last command returns the 32-byte shared key.
 *   INS 0x10 run P1 Keccak-f permutations (1..255) on the current state, for
 *     timing: the time per permutation is the slope of time against P1.
 *   INS 0x0F report, 17 bytes:
 *     0  permutations run by the last hash, decapsulation or INS 0x10 (2)
 *     2  transient bytes this applet allocated (2)
 *     4  1 if ML-KEM-512 is available, 0 if its work space didn't fit (1)
 *     5  free memory when the applet was installed, before it allocated
 *        anything: transient CLEAR_ON_RESET, transient CLEAR_ON_DESELECT,
 *        persistent (2 each)
 *     11 the same three, now (2 each)
 *     Free memory is JCSystem.getAvailableMemory's short form, which stops
 *     at 32,767: exact for the transient kinds on these cards, a floor for
 *     persistent memory.
 *
 *   INS 0x30-0x31, 0x40-0x44, 0x58-0x5A, 0x60: the card's own cryptography
 *     (P-256 ECDSA, AES-256, SHA-256 per block, RSA-2048, an algorithm
 *     sweep), a capability test; see Capabilities. Its objects are made on
 *     first use and take no transient arrays of this applet's.
 *
 * ML-KEM-512 needs 1,380 bytes of transient work space. If the card has less
 * free, the applet still installs, with the hashes only, and answers 6A81 to
 * INS 0x20 and 0x21. Applet install data of one byte 0x01 asks for that
 * hashes-only form even when the space is there (the desk test uses it).
 * The applet never talks to the card manager and needs no card keys.
 */
public final class PqDeskApplet extends Applet {
    private static final byte INS_SHA3_256 = 0x01;
    private static final byte INS_SHA3_512 = 0x02;
    private static final byte INS_SHAKE128 = 0x03;
    private static final byte INS_SHAKE256 = 0x04;
    private static final byte INS_REPORT = 0x0F;
    private static final byte INS_PERMUTE = 0x10;
    private static final byte INS_MLKEM_LOAD = 0x20;
    private static final byte INS_MLKEM_DECAPS = 0x21;
    private static final byte P1_MORE = 0x01;
    private static final byte P1_CONTINUE = 0x02;

    private static final short REPORT_LEN = 17;
    private static final byte OPTION_HASHES_ONLY = 0x01;

    private final Keccak keccak;
    private final Capabilities caps = new Capabilities();
    private MlKem512 mlkem;             // null when its work space didn't fit
    // The key and the ciphertext are in persistent memory: the cards have too
    // little RAM for them. The ciphertext is written once per decapsulation.
    private final byte[] dk;
    private final byte[] ct;
    private boolean keyLoaded;
    private final short[] pos;          // bytes received so far of a key or ciphertext
    // Free memory before this applet allocated anything; written once, at install.
    private final short freeResetAtInstall;
    private final short freeDeselectAtInstall;
    private final short freePersistentAtInstall;

    private PqDeskApplet(boolean hashesOnly) {
        freeResetAtInstall = JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
        freeDeselectAtInstall = JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT);
        freePersistentAtInstall = JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT);
        keccak = new Keccak();
        pos = JCSystem.makeTransientShortArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
        dk = new byte[MlKem512.DK_LEN];
        ct = new byte[MlKem512.CT_LEN];
        // Asked for only when it fits; the catch covers a card whose count was optimistic.
        if (!hashesOnly && JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT)
                >= MlKem512.transientBytes()) {
            try {
                mlkem = new MlKem512(keccak);
            } catch (SystemException e) {
                if (e.getReason() != SystemException.NO_TRANSIENT_SPACE) {
                    throw e;
                }
                mlkem = null;
                if (JCSystem.isObjectDeletionSupported()) {
                    JCSystem.requestObjectDeletion();   // whatever part of the work space was allocated
                }
            }
        }
    }

    /**
     * Install data, in GlobalPlatform's layout: the instance AID, control
     * information and applet data, each with a length byte before it. Applet
     * data of the single byte 0x01 asks for the hashes-only form.
     */
    public static void install(byte[] bArray, short bOffset, byte bLength) {
        if (bLength == 0) {
            // A desk simulator's install, which passes no install data.
            new PqDeskApplet(false).register();
            return;
        }
        short end = (short) (bOffset + (bLength & 0xFF));
        short off = (short) (bOffset + 1 + (bArray[bOffset] & 0xFF));   // past the instance AID
        if (off < end) {
            off += (short) (1 + (bArray[off] & 0xFF));                    // past the control information
        }
        boolean hashesOnly = off < end && bArray[off] == 1 && (short) (off + 1) < end
                && bArray[(short) (off + 1)] == OPTION_HASHES_ONLY;
        new PqDeskApplet(hashesOnly).register(bArray, (short) (bOffset + 1), bArray[bOffset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buf = apdu.getBuffer();
        if (buf[ISO7816.OFFSET_CLA] != (byte) 0x80) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        byte ins = buf[ISO7816.OFFSET_INS];
        if (ins == INS_REPORT) {
            report(apdu, buf);
            return;
        }
        if (ins == INS_PERMUTE) {
            short n = (short) (buf[ISO7816.OFFSET_P1] & 0xFF);
            if (n == 0) {
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
            keccak.clearCount();
            for (short i = 0; i < n; i++) {
                keccak.permute();
            }
            return;
        }
        if (Capabilities.handles(ins)) {
            caps.process(apdu, buf, ins);
            return;
        }
        if (ins == INS_MLKEM_LOAD || ins == INS_MLKEM_DECAPS) {
            if (mlkem == null) {
                ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
            }
            mlkem(apdu, buf, ins);
            return;
        }
        short rate;
        byte pad;
        short outLen;
        if (ins == INS_SHA3_256) {
            rate = Keccak.RATE_SHAKE256; pad = Keccak.PAD_SHA3; outLen = 32;
        } else if (ins == INS_SHA3_512) {
            rate = Keccak.RATE_SHA3_512; pad = Keccak.PAD_SHA3; outLen = 64;
        } else if (ins == INS_SHAKE128) {
            rate = Keccak.RATE_SHAKE128; pad = Keccak.PAD_SHAKE; outLen = (short) (buf[ISO7816.OFFSET_P2] & 0xFF);
        } else if (ins == INS_SHAKE256) {
            rate = Keccak.RATE_SHAKE256; pad = Keccak.PAD_SHAKE; outLen = (short) (buf[ISO7816.OFFSET_P2] & 0xFF);
        } else {
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            return;
        }
        if (outLen == 0) {
            outLen = 32;
        }
        byte p1 = buf[ISO7816.OFFSET_P1];
        if ((p1 & P1_CONTINUE) == 0) {
            keccak.clearCount();
            keccak.init(rate, pad);
        }
        short len = apdu.setIncomingAndReceive();
        keccak.absorb(buf, ISO7816.OFFSET_CDATA, len);
        if ((p1 & P1_MORE) != 0) {
            return;
        }
        keccak.squeeze(buf, (short) 0, outLen);
        apdu.setOutgoingAndSend((short) 0, outLen);
    }

    private void report(APDU apdu, byte[] buf) {
        short allocated = (short) (Keccak.transientBytes() + 2);
        if (mlkem != null) {
            allocated += MlKem512.transientBytes();
        }
        Util.setShort(buf, (short) 0, keccak.permutations());
        Util.setShort(buf, (short) 2, allocated);
        buf[4] = mlkem != null ? (byte) 1 : (byte) 0;
        Util.setShort(buf, (short) 5, freeResetAtInstall);
        Util.setShort(buf, (short) 7, freeDeselectAtInstall);
        Util.setShort(buf, (short) 9, freePersistentAtInstall);
        Util.setShort(buf, (short) 11, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET));
        Util.setShort(buf, (short) 13, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT));
        Util.setShort(buf, (short) 15, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT));
        apdu.setOutgoingAndSend((short) 0, REPORT_LEN);
    }

    private void mlkem(APDU apdu, byte[] buf, byte ins) {
        boolean load = ins == INS_MLKEM_LOAD;
        byte[] into = load ? dk : ct;
        byte p1 = buf[ISO7816.OFFSET_P1];
        if ((p1 & P1_CONTINUE) == 0) {
            pos[0] = 0;
            if (load) {
                keyLoaded = false;
            }
        }
        short len = apdu.setIncomingAndReceive();
        if ((short) (pos[0] + len) > (short) into.length) {
            pos[0] = 0;
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, into, pos[0], len);
        pos[0] += len;
        if ((p1 & P1_MORE) != 0) {
            return;
        }
        short got = pos[0];
        pos[0] = 0;
        if (got != (short) into.length) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        keccak.clearCount();
        if (load) {
            if (!mlkem.keyCheck(dk, (short) 0, buf, (short) 0)) {
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
            keyLoaded = true;
            return;
        }
        if (!keyLoaded) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        mlkem.decaps(dk, (short) 0, ct, (short) 0, buf, (short) 0);
        apdu.setOutgoingAndSend((short) 0, (short) 32);
    }
}
