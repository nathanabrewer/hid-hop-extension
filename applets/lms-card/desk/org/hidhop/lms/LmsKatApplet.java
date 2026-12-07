// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms;

import java.security.MessageDigest;

/**
 * The known-answer test of RFC 8554 Test Case 2, for the desk tests in
 * jCardSim only: never in the card build. Its parameters are the test
 * case's (top LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W4, bottom
 * LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8), and its random draws replay
 * the test case's values in the order the applet asks for them: the top
 * SEED and I; for each bottom tree its SEED, I and the top signature's
 * randomizer; then each signature's randomizer. Bottom tree 3 (under top
 * leaf 3) and the 101st signature (bottom leaf 4 of that tree) get the
 * RFC's values; the leaves before them are burnt through the applet's own
 * commands, and their draws are filler derived from a label.
 */
public class LmsKatApplet extends LmsApplet {
    /** Set by the test from the RFC's text before install. */
    static byte[] topSeed, topI, bottomSeed, bottomI, topC, bottomC;

    private int trees = -1;
    private int signatures;

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new LmsKatApplet().register();
    }

    @Override
    byte lmsTypeOf(byte level) {
        return level == 0 ? (byte) 6 : (byte) 5;
    }

    @Override
    byte otsTypeOf(byte level) {
        return level == 0 ? (byte) 3 : (byte) 4;
    }

    @Override
    boolean generatorReady() {
        return true;
    }

    @Override
    byte generatorId() {
        return (byte) 0x81;
    }

    @Override
    void draw(byte[] buf, short off, short len, byte what) {
        byte[] v;
        switch (what) {
            case DRAW_TOP_SEED:
                v = topSeed;
                break;
            case DRAW_TOP_I:
                v = topI;
                break;
            case DRAW_TREE_SEED:
                trees++;
                v = trees == 3 ? bottomSeed : filler("seed", trees);
                break;
            case DRAW_TREE_I:
                v = trees == 3 ? bottomI : filler("I", trees);
                break;
            case DRAW_TREE_C:
                v = trees == 3 ? topC : filler("top C", trees);
                break;
            case DRAW_SIG_C:
                v = signatures == 100 ? bottomC : filler("C", signatures);
                signatures++;
                break;
            default:
                throw new IllegalStateException("unknown draw " + what);
        }
        if (v.length < len) {
            throw new IllegalStateException("draw " + what + " wants " + len + " bytes");
        }
        System.arraycopy(v, 0, buf, off, len);
    }

    private static byte[] filler(String label, int n) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(("known-answer filler " + label + " " + n).getBytes("UTF-8"));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
