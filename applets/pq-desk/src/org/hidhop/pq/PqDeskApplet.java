// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * Desk prototype: post-quantum building blocks in applet code, to measure
 * what they cost on a Java Card. It holds no keys and is not for use.
 *
 * Commands (CLA 0x80):
 *   INS 0x01 SHA3-256, 0x02 SHA3-512, 0x03 SHAKE128, 0x04 SHAKE256.
 *     P1 bit 0x01: more data follows in the next command (absorb only).
 *     P1 bit 0x02: this command continues the previous one (don't restart).
 *     P2: output length for SHAKE (0 means 32).
 *   INS 0x0F report: permutations run by the last hash (2 bytes), then the
 *     transient bytes this applet allocated (2 bytes).
 */
public final class PqDeskApplet extends Applet {
    private static final byte INS_SHA3_256 = 0x01;
    private static final byte INS_SHA3_512 = 0x02;
    private static final byte INS_SHAKE128 = 0x03;
    private static final byte INS_SHAKE256 = 0x04;
    private static final byte INS_REPORT = 0x0F;
    private static final byte P1_MORE = 0x01;
    private static final byte P1_CONTINUE = 0x02;

    private final Keccak keccak;

    private PqDeskApplet() {
        keccak = new Keccak();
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
            Util.setShort(buf, (short) 2, Keccak.transientBytes());
            apdu.setOutgoingAndSend((short) 0, (short) 4);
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
}
