// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;

/**
 * Shows what the simulator does with transient memory and transactions,
 * alone and with the desk's model of a card (DeskCard), before any test
 * relies on it: whether clear-on-deselect memory is cleared on a reset and
 * on a deselect, and whether a transaction that an exception (the desk's
 * stand-in for a card pull) left open is rolled back. Desk tests only.
 */
public class CanaryApplet extends Applet {
    private final byte[] transientByte = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
    private byte persistentByte;

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        CanaryApplet a = new CanaryApplet();
        a.register();
        DeskCard.register(a);
    }

    public void deselect() {
        DeskCard.clearTransient(this, true);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buf = apdu.getBuffer();
        switch (buf[ISO7816.OFFSET_INS]) {
            case 0x01:              // set the transient byte to P1
                transientByte[0] = buf[ISO7816.OFFSET_P1];
                return;
            case 0x02:              // read both bytes
                buf[0] = transientByte[0];
                buf[1] = persistentByte;
                buf[2] = JCSystem.getTransactionDepth();
                apdu.setOutgoingAndSend((short) 0, (short) 3);
                return;
            case 0x03:              // write the persistent byte to P1 inside a transaction, then throw
                DeskCard.beforeTransaction(this);
                JCSystem.beginTransaction();
                persistentByte = buf[ISO7816.OFFSET_P1];
                throw new LmsDeskApplet.Tear((byte) 0);
            case 0x04:              // write the persistent byte to P1 outside a transaction
                persistentByte = buf[ISO7816.OFFSET_P1];
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
