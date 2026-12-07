// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms;

import java.security.MessageDigest;
import javacard.framework.Util;

/**
 * The card's applet with the card's parameters (H5/W4 at both levels), for
 * the desk tests in jCardSim only: never in the card build. The simulator
 * has no key-generation or true random generator, so draws come from
 * SHA-256 of a test-chosen seed and a counter, which lets a test repeat a
 * run exactly. A test arms a named tear point (an exception there, as a
 * card pull would stop the card) or a fault point (one byte changed there).
 */
public class LmsDeskApplet extends LmsApplet {
    /** The draw seed for applets installed from now on. */
    static byte[] seed = new byte[32];
    /** The armed tear point, 0 for none, and how many passes to let through first. */
    static byte tearAt;
    static int tearSkip;
    /** Whether the armed tear point was reached. */
    static boolean fired;
    /** The armed fault point, 0 for none, and how many passes to let through first. */
    static byte faultAt;
    static int faultSkip;
    /** Every draw, in order, as (what, bytes), for the tests to inspect. */
    static final java.util.List<Object[]> draws = new java.util.ArrayList<>();

    private final byte[] mySeed = seed.clone();
    private int counter;

    /** The applet installed last, for the tests to inspect its memory. */
    static LmsDeskApplet last;

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        last = new LmsDeskApplet();
        last.register();
        DeskCard.register(last);
    }

    @Override
    public void deselect() {
        super.deselect();
        DeskCard.clearTransient(this, true);
    }

    /** Thrown at an armed tear point. */
    public static final class Tear extends RuntimeException {
        Tear(byte point) {
            super("tear at " + point);
        }
    }

    static void arm(byte point, int skip) {
        tearAt = point;
        tearSkip = skip;
        fired = false;
    }

    static void armFault(byte point, int skip) {
        faultAt = point;
        faultSkip = skip;
    }

    @Override
    boolean generatorReady() {
        return true;
    }

    @Override
    byte generatorId() {
        return (byte) 0x80;
    }

    @Override
    void draw(byte[] buf, short off, short len, byte what) {
        try {
            MessageDigest h = MessageDigest.getInstance("SHA-256");
            h.update(mySeed);
            h.update(new byte[] {(byte) (counter >>> 24), (byte) (counter >>> 16), (byte) (counter >>> 8), (byte) counter});
            counter++;
            byte[] d = h.digest();
            for (short k = 0; k < len; k++) {
                buf[(short) (off + k)] = d[k % 32];
            }
            byte[] copy = new byte[len];
            Util.arrayCopyNonAtomic(buf, off, copy, (short) 0, len);
            draws.add(new Object[] {what, copy});
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    void tear(byte point) {
        if (point == T_KEYGEN_BEFORE_TRANSACTION || point == T_TREE_BEFORE_DRAW_TRANSACTION
                || point == T_TREE_BEFORE_COMMIT_TRANSACTION) {
            DeskCard.beforeTransaction(this);
        }
        if (point == tearAt) {
            if (tearSkip-- == 0) {
                tearAt = 0;
                fired = true;
                throw new Tear(point);
            }
        }
    }

    @Override
    void fault(byte point, byte[] buf, short off) {
        if (point == faultAt) {
            if (faultSkip-- == 0) {
                faultAt = 0;
                buf[off] ^= 0x01;
            }
        }
    }
}
