// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq;

import javacard.framework.JCSystem;
import javacardx.framework.util.intx.JCint;

/**
 * Keccak-f[1600] and the FIPS 202 functions that ML-KEM and ML-DSA use
 * (SHA3-256, SHA3-512, SHAKE128, SHAKE256), written in the Java Card subset.
 *
 * Java Card 3.0.5 has no SHAKE, and the JCOP 4 cards we have offer no SHA-3
 * either, so the permutation runs in applet code. It needs the optional int
 * type. RAM is the scarce resource on these cards (a few kilobytes free), so
 * the state is the only array: 25 lanes of 64 bits as 50 ints, 200 bytes.
 * Rho and pi run in place along the lanes' single 24-step cycle, theta and
 * chi in local variables.
 *
 * Lanes are little-endian as FIPS 202 defines: st[2i] holds the high 32 bits
 * of lane i, st[2i+1] the low 32 bits.
 */
final class Keccak {
    static final short RATE_SHAKE128 = 168;
    static final short RATE_SHAKE256 = 136;   // also SHA3-256
    static final short RATE_SHA3_512 = 72;
    static final byte PAD_SHA3 = (byte) 0x06;
    static final byte PAD_SHAKE = (byte) 0x1F;

    // Iota's round constants, as (high, low) pairs.
    private static final int[] RC = {
        0x00000000, 0x00000001, 0x00000000, 0x00008082, 0x80000000, 0x0000808A, 0x80000000, 0x80008000,
        0x00000000, 0x0000808B, 0x00000000, 0x80000001, 0x80000000, 0x80008081, 0x80000000, 0x00008009,
        0x00000000, 0x0000008A, 0x00000000, 0x00000088, 0x00000000, 0x80008009, 0x00000000, 0x8000000A,
        0x00000000, 0x8000808B, 0x80000000, 0x0000008B, 0x80000000, 0x00008089, 0x80000000, 0x00008003,
        0x80000000, 0x00008002, 0x80000000, 0x00000080, 0x00000000, 0x0000800A, 0x80000000, 0x8000000A,
        0x80000000, 0x80008081, 0x80000000, 0x00008080, 0x00000000, 0x80000001, 0x80000000, 0x80008008,
    };
    // Rho's rotations and pi's lane order along the cycle that starts at lane 1.
    private static final byte[] ROTC = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
    private static final byte[] PILN = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

    // Object fields live in persistent memory on a card, and writing them is
    // slow and wears the chip, so everything that changes while hashing is in
    // transient arrays: the state, and the small counters in v.
    private final int[] st;
    private final short[] v;
    private static final short RATE = 0, POS = 1, PAD = 2, SQUEEZING = 3, PERMUTATIONS = 4;

    Keccak() {
        st = JCint.makeTransientIntArray((short) 50, JCSystem.CLEAR_ON_DESELECT);
        v = JCSystem.makeTransientShortArray((short) 5, JCSystem.CLEAR_ON_DESELECT);
    }

    /** Bytes of transient memory this object holds. */
    static short transientBytes() {
        return (short) (50 * 4 + 5 * 2);
    }

    /** Permutations run since the counter was last cleared: the desk measure of hashing cost. */
    short permutations() {
        return v[PERMUTATIONS];
    }

    void clearCount() {
        v[PERMUTATIONS] = 0;
    }

    void init(short rateBytes, byte padByte) {
        for (short i = 0; i < 50; i++) {
            st[i] = 0;
        }
        v[RATE] = rateBytes;
        v[PAD] = padByte;
        v[POS] = 0;
        v[SQUEEZING] = 0;
    }

    private void xorByte(short k, byte b) {
        short lane = (short) ((k >> 3) << 1);
        short off = (short) (k & 7);
        if (off < 4) {
            st[(short) (lane + 1)] ^= (b & 0xFF) << (off << 3);
        } else {
            st[lane] ^= (b & 0xFF) << ((short) (off - 4) << 3);
        }
    }

    private byte readByte(short k) {
        short lane = (short) ((k >> 3) << 1);
        short off = (short) (k & 7);
        int w = off < 4 ? st[(short) (lane + 1)] : st[lane];
        return (byte) (w >>> ((off & 3) << 3));
    }

    void absorb(byte[] in, short off, short len) {
        short pos = v[POS];
        short rate = v[RATE];
        for (short i = 0; i < len; i++) {
            xorByte(pos, in[(short) (off + i)]);
            pos++;
            if (pos == rate) {
                permute();
                pos = 0;
            }
        }
        v[POS] = pos;
    }

    void squeeze(byte[] out, short off, short len) {
        short rate = v[RATE];
        if (v[SQUEEZING] == 0) {
            xorByte(v[POS], (byte) v[PAD]);
            xorByte((short) (rate - 1), (byte) 0x80);
            permute();
            v[POS] = 0;
            v[SQUEEZING] = 1;
        }
        short pos = v[POS];
        for (short i = 0; i < len; i++) {
            if (pos == rate) {
                permute();
                pos = 0;
            }
            out[(short) (off + i)] = readByte(pos);
            pos++;
        }
        v[POS] = pos;
    }

    /** Rotates the 64-bit lane (hi, lo) left by n and stores it as lane j. */
    private void putRotated(short j, int hi, int lo, short n) {
        short h = (short) (j << 1);
        if (n == 32) {
            st[h] = lo;
            st[(short) (h + 1)] = hi;
        } else if (n < 32) {
            st[h] = (hi << n) | (lo >>> (32 - n));
            st[(short) (h + 1)] = (lo << n) | (hi >>> (32 - n));
        } else {
            short m = (short) (n - 32);
            st[h] = (lo << m) | (hi >>> (32 - m));
            st[(short) (h + 1)] = (hi << m) | (lo >>> (32 - m));
        }
    }

    void permute() {
        v[PERMUTATIONS]++;
        for (short round = 0; round < 24; round++) {
            // Theta: column parities, then each lane takes in its neighbours'.
            int c0h = st[0] ^ st[10] ^ st[20] ^ st[30] ^ st[40], c0l = st[1] ^ st[11] ^ st[21] ^ st[31] ^ st[41];
            int c1h = st[2] ^ st[12] ^ st[22] ^ st[32] ^ st[42], c1l = st[3] ^ st[13] ^ st[23] ^ st[33] ^ st[43];
            int c2h = st[4] ^ st[14] ^ st[24] ^ st[34] ^ st[44], c2l = st[5] ^ st[15] ^ st[25] ^ st[35] ^ st[45];
            int c3h = st[6] ^ st[16] ^ st[26] ^ st[36] ^ st[46], c3l = st[7] ^ st[17] ^ st[27] ^ st[37] ^ st[47];
            int c4h = st[8] ^ st[18] ^ st[28] ^ st[38] ^ st[48], c4l = st[9] ^ st[19] ^ st[29] ^ st[39] ^ st[49];
            thetaColumn((short) 0, c4h, c4l, c1h, c1l);
            thetaColumn((short) 1, c0h, c0l, c2h, c2l);
            thetaColumn((short) 2, c1h, c1l, c3h, c3l);
            thetaColumn((short) 3, c2h, c2l, c4h, c4l);
            thetaColumn((short) 4, c3h, c3l, c0h, c0l);

            // Rho and pi together, along the 24-lane cycle, with one lane in hand.
            int th = st[2];
            int tl = st[3];
            for (short i = 0; i < 24; i++) {
                short j = PILN[i];
                short jh = (short) (j << 1);
                int nh = st[jh];
                int nl = st[(short) (jh + 1)];
                putRotated(j, th, tl, ROTC[i]);
                th = nh;
                tl = nl;
            }

            // Chi, one row of five lanes at a time.
            for (short y = 0; y < 50; y += 10) {
                int b0h = st[y], b0l = st[(short) (y + 1)];
                int b1h = st[(short) (y + 2)], b1l = st[(short) (y + 3)];
                int b2h = st[(short) (y + 4)], b2l = st[(short) (y + 5)];
                int b3h = st[(short) (y + 6)], b3l = st[(short) (y + 7)];
                int b4h = st[(short) (y + 8)], b4l = st[(short) (y + 9)];
                st[y] = b0h ^ (~b1h & b2h);
                st[(short) (y + 1)] = b0l ^ (~b1l & b2l);
                st[(short) (y + 2)] = b1h ^ (~b2h & b3h);
                st[(short) (y + 3)] = b1l ^ (~b2l & b3l);
                st[(short) (y + 4)] = b2h ^ (~b3h & b4h);
                st[(short) (y + 5)] = b2l ^ (~b3l & b4l);
                st[(short) (y + 6)] = b3h ^ (~b4h & b0h);
                st[(short) (y + 7)] = b3l ^ (~b4l & b0l);
                st[(short) (y + 8)] = b4h ^ (~b0h & b1h);
                st[(short) (y + 9)] = b4l ^ (~b0l & b1l);
            }

            // Iota.
            short r = (short) (round << 1);
            st[0] ^= RC[r];
            st[1] ^= RC[(short) (r + 1)];
        }
    }

    /** Lanes of column x take in D = C[x-1] ^ rotl(C[x+1], 1). */
    private void thetaColumn(short x, int prevH, int prevL, int nextH, int nextL) {
        int dh = prevH ^ ((nextH << 1) | (nextL >>> 31));
        int dl = prevL ^ ((nextL << 1) | (nextH >>> 31));
        for (short y = 0; y < 50; y += 10) {
            short a = (short) (y + (x << 1));
            st[a] ^= dh;
            st[(short) (a + 1)] ^= dl;
        }
    }
}
