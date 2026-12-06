// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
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
 *   INS 0x0F report: permutations run by the last hash or decapsulation
 *     (2 bytes), then the transient bytes this applet allocated (2 bytes).
 */
public final class PqDeskApplet extends Applet {
    private static final byte INS_SHA3_256 = 0x01;
    private static final byte INS_SHA3_512 = 0x02;
    private static final byte INS_SHAKE128 = 0x03;
    private static final byte INS_SHAKE256 = 0x04;
    private static final byte INS_REPORT = 0x0F;
    private static final byte INS_MLKEM_LOAD = 0x20;
    private static final byte INS_MLKEM_DECAPS = 0x21;
    private static final byte P1_MORE = 0x01;
    private static final byte P1_CONTINUE = 0x02;

    private final Keccak keccak;
    private final MlKem512 mlkem;
    // The key and the ciphertext are in persistent memory: the cards have too
    // little RAM for them. The ciphertext is written once per decapsulation.
    private final byte[] dk;
    private final byte[] ct;
    private boolean keyLoaded;
    private final short[] pos;          // bytes received so far of a key or ciphertext

    private PqDeskApplet() {
        keccak = new Keccak();
        mlkem = new MlKem512(keccak);
        dk = new byte[MlKem512.DK_LEN];
        ct = new byte[MlKem512.CT_LEN];
        pos = JCSystem.makeTransientShortArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new PqDeskApplet().register();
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
            Util.setShort(buf, (short) 0, keccak.permutations());
            Util.setShort(buf, (short) 2, (short) (Keccak.transientBytes() + MlKem512.transientBytes() + 2));
            apdu.setOutgoingAndSend((short) 0, (short) 4);
            return;
        }
        if (ins == INS_MLKEM_LOAD || ins == INS_MLKEM_DECAPS) {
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
