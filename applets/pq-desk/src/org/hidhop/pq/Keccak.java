// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq;

import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * Keccak-f[1600] and the FIPS 202 functions that ML-KEM and ML-DSA use
 * (SHA3-256, SHA3-512, SHAKE128, SHAKE256), written in the Java Card subset.
 *
 * Java Card 3.0.5 has no SHAKE, and the JCOP 4 cards we have offer no SHA-3
 * either, so the permutation runs in applet code. It needs the optional int
 * type, but not the optional javacardx.framework.util.intx package, which
 * JCOP 4 cards lack (JCAlgTest package scans): there are no int arrays.
 *
 * RAM is the scarce resource on these cards (a few kilobytes free), so the
 * state is the only array: 200 transient bytes in FIPS 202's byte order
 * (lane i is bytes 8i..8i+7, little-endian), so absorbing and squeezing are
 * plain byte operations. A permutation loads the 25 lanes into 50 int local
 * variables (h<i> the high 32 bits of lane i, l<i> the low 32 bits), runs
 * the 24 rounds on them, and stores them back: array accesses are among the
 * slowest operations of a card's interpreter, local variables the fastest.
 * The round is written out lane by lane; rho and pi run in place along the
 * lanes' single 24-step cycle.
 */
final class Keccak {
    static final short RATE_SHAKE128 = 168;
    static final short RATE_SHAKE256 = 136;   // also SHA3-256
    static final short RATE_SHA3_512 = 72;
    static final byte PAD_SHA3 = (byte) 0x06;
    static final byte PAD_SHAKE = (byte) 0x1F;
    private static final short STATE_LEN = 200;

    // Iota's round constants, as (high, low) pairs.
    private static final int[] RC = {
        0x00000000, 0x00000001, 0x00000000, 0x00008082, 0x80000000, 0x0000808A, 0x80000000, 0x80008000,
        0x00000000, 0x0000808B, 0x00000000, 0x80000001, 0x80000000, 0x80008081, 0x80000000, 0x00008009,
        0x00000000, 0x0000008A, 0x00000000, 0x00000088, 0x00000000, 0x80008009, 0x00000000, 0x8000000A,
        0x00000000, 0x8000808B, 0x80000000, 0x0000008B, 0x80000000, 0x00008089, 0x80000000, 0x00008003,
        0x80000000, 0x00008002, 0x80000000, 0x00000080, 0x00000000, 0x0000800A, 0x80000000, 0x8000000A,
        0x80000000, 0x80008081, 0x80000000, 0x00008080, 0x00000000, 0x80000001, 0x80000000, 0x80008008,
    };

    // Object fields live in persistent memory on a card, and writing them is
    // slow and wears the chip, so everything that changes while hashing is in
    // transient arrays: the state, and the small counters in v.
    private final byte[] st;
    private final short[] v;
    private static final short RATE = 0, POS = 1, PAD = 2, SQUEEZING = 3, PERMUTATIONS = 4;

    Keccak() {
        st = JCSystem.makeTransientByteArray(STATE_LEN, JCSystem.CLEAR_ON_DESELECT);
        v = JCSystem.makeTransientShortArray((short) 5, JCSystem.CLEAR_ON_DESELECT);
    }

    /** Bytes of transient memory this object holds. */
    static short transientBytes() {
        return (short) (STATE_LEN + 5 * 2);
    }

    /** Permutations run since the counter was last cleared: the desk measure of hashing cost. */
    short permutations() {
        return v[PERMUTATIONS];
    }

    void clearCount() {
        v[PERMUTATIONS] = 0;
    }

    void init(short rateBytes, byte padByte) {
        Util.arrayFillNonAtomic(st, (short) 0, STATE_LEN, (byte) 0);
        v[RATE] = rateBytes;
        v[PAD] = padByte;
        v[POS] = 0;
        v[SQUEEZING] = 0;
    }

    void absorb(byte[] in, short off, short len) {
        short pos = v[POS];
        short rate = v[RATE];
        for (short i = 0; i < len; i++) {
            st[pos] ^= in[(short) (off + i)];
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
            st[v[POS]] ^= (byte) v[PAD];
            st[(short) (rate - 1)] ^= (byte) 0x80;
            permute();
            v[POS] = 0;
            v[SQUEEZING] = 1;
        }
        short pos = v[POS];
        while (len > 0) {
            if (pos == rate) {
                permute();
                pos = 0;
            }
            short n = (short) (rate - pos);
            if (n > len) {
                n = len;
            }
            Util.arrayCopyNonAtomic(st, pos, out, off, n);
            pos += n;
            off += n;
            len -= n;
        }
        v[POS] = pos;
    }

    /** The little-endian 32-bit word at st[k..k+3]. */
    private int le32(short k) {
        return (st[k] & 0xFF) | ((st[(short) (k + 1)] & 0xFF) << 8)
                | ((st[(short) (k + 2)] & 0xFF) << 16) | (st[(short) (k + 3)] << 24);
    }

    private void put32(short k, int w) {
        st[k] = (byte) w;
        st[(short) (k + 1)] = (byte) (w >>> 8);
        st[(short) (k + 2)] = (byte) (w >>> 16);
        st[(short) (k + 3)] = (byte) (w >>> 24);
    }

    void permute() {
        v[PERMUTATIONS]++;
        // Load: lane i is h<i> (high 32 bits) and l<i> (low 32 bits).
        int l0 = le32((short) 0), h0 = le32((short) 4);
        int l1 = le32((short) 8), h1 = le32((short) 12);
        int l2 = le32((short) 16), h2 = le32((short) 20);
        int l3 = le32((short) 24), h3 = le32((short) 28);
        int l4 = le32((short) 32), h4 = le32((short) 36);
        int l5 = le32((short) 40), h5 = le32((short) 44);
        int l6 = le32((short) 48), h6 = le32((short) 52);
        int l7 = le32((short) 56), h7 = le32((short) 60);
        int l8 = le32((short) 64), h8 = le32((short) 68);
        int l9 = le32((short) 72), h9 = le32((short) 76);
        int l10 = le32((short) 80), h10 = le32((short) 84);
        int l11 = le32((short) 88), h11 = le32((short) 92);
        int l12 = le32((short) 96), h12 = le32((short) 100);
        int l13 = le32((short) 104), h13 = le32((short) 108);
        int l14 = le32((short) 112), h14 = le32((short) 116);
        int l15 = le32((short) 120), h15 = le32((short) 124);
        int l16 = le32((short) 128), h16 = le32((short) 132);
        int l17 = le32((short) 136), h17 = le32((short) 140);
        int l18 = le32((short) 144), h18 = le32((short) 148);
        int l19 = le32((short) 152), h19 = le32((short) 156);
        int l20 = le32((short) 160), h20 = le32((short) 164);
        int l21 = le32((short) 168), h21 = le32((short) 172);
        int l22 = le32((short) 176), h22 = le32((short) 180);
        int l23 = le32((short) 184), h23 = le32((short) 188);
        int l24 = le32((short) 192), h24 = le32((short) 196);
        int c0h, c0l, c1h, c1l, c2h, c2l, c3h, c3l, c4h, c4l;
        int d0h, d0l, d1h, d1l, d2h, d2l, d3h, d3l, d4h, d4l;
        int th, tl, nh, nl;
        for (short round = 0; round < 48; round += 2) {
            // Theta: column parities, then each lane takes in D[x] = C[x-1] ^ rotl(C[x+1], 1).
            c0h = h0 ^ h5 ^ h10 ^ h15 ^ h20;
            c0l = l0 ^ l5 ^ l10 ^ l15 ^ l20;
            c1h = h1 ^ h6 ^ h11 ^ h16 ^ h21;
            c1l = l1 ^ l6 ^ l11 ^ l16 ^ l21;
            c2h = h2 ^ h7 ^ h12 ^ h17 ^ h22;
            c2l = l2 ^ l7 ^ l12 ^ l17 ^ l22;
            c3h = h3 ^ h8 ^ h13 ^ h18 ^ h23;
            c3l = l3 ^ l8 ^ l13 ^ l18 ^ l23;
            c4h = h4 ^ h9 ^ h14 ^ h19 ^ h24;
            c4l = l4 ^ l9 ^ l14 ^ l19 ^ l24;
            d0h = c4h ^ ((c1h << 1) | (c1l >>> 31));
            d0l = c4l ^ ((c1l << 1) | (c1h >>> 31));
            d1h = c0h ^ ((c2h << 1) | (c2l >>> 31));
            d1l = c0l ^ ((c2l << 1) | (c2h >>> 31));
            d2h = c1h ^ ((c3h << 1) | (c3l >>> 31));
            d2l = c1l ^ ((c3l << 1) | (c3h >>> 31));
            d3h = c2h ^ ((c4h << 1) | (c4l >>> 31));
            d3l = c2l ^ ((c4l << 1) | (c4h >>> 31));
            d4h = c3h ^ ((c0h << 1) | (c0l >>> 31));
            d4l = c3l ^ ((c0l << 1) | (c0h >>> 31));
            h0 ^= d0h; h1 ^= d1h; h2 ^= d2h; h3 ^= d3h; h4 ^= d4h;
            l0 ^= d0l; l1 ^= d1l; l2 ^= d2l; l3 ^= d3l; l4 ^= d4l;
            h5 ^= d0h; h6 ^= d1h; h7 ^= d2h; h8 ^= d3h; h9 ^= d4h;
            l5 ^= d0l; l6 ^= d1l; l7 ^= d2l; l8 ^= d3l; l9 ^= d4l;
            h10 ^= d0h; h11 ^= d1h; h12 ^= d2h; h13 ^= d3h; h14 ^= d4h;
            l10 ^= d0l; l11 ^= d1l; l12 ^= d2l; l13 ^= d3l; l14 ^= d4l;
            h15 ^= d0h; h16 ^= d1h; h17 ^= d2h; h18 ^= d3h; h19 ^= d4h;
            l15 ^= d0l; l16 ^= d1l; l17 ^= d2l; l18 ^= d3l; l19 ^= d4l;
            h20 ^= d0h; h21 ^= d1h; h22 ^= d2h; h23 ^= d3h; h24 ^= d4h;
            l20 ^= d0l; l21 ^= d1l; l22 ^= d2l; l23 ^= d3l; l24 ^= d4l;
            // Rho and pi together, along the lanes' single 24-step cycle from lane 1.
            th = h1; tl = l1;
            nh = h10; nl = l10;
            h10 = (th << 1) | (tl >>> 31); l10 = (tl << 1) | (th >>> 31);
            th = nh; tl = nl;
            nh = h7; nl = l7;
            h7 = (th << 3) | (tl >>> 29); l7 = (tl << 3) | (th >>> 29);
            th = nh; tl = nl;
            nh = h11; nl = l11;
            h11 = (th << 6) | (tl >>> 26); l11 = (tl << 6) | (th >>> 26);
            th = nh; tl = nl;
            nh = h17; nl = l17;
            h17 = (th << 10) | (tl >>> 22); l17 = (tl << 10) | (th >>> 22);
            th = nh; tl = nl;
            nh = h18; nl = l18;
            h18 = (th << 15) | (tl >>> 17); l18 = (tl << 15) | (th >>> 17);
            th = nh; tl = nl;
            nh = h3; nl = l3;
            h3 = (th << 21) | (tl >>> 11); l3 = (tl << 21) | (th >>> 11);
            th = nh; tl = nl;
            nh = h5; nl = l5;
            h5 = (th << 28) | (tl >>> 4); l5 = (tl << 28) | (th >>> 4);
            th = nh; tl = nl;
            nh = h16; nl = l16;
            h16 = (tl << 4) | (th >>> 28); l16 = (th << 4) | (tl >>> 28);
            th = nh; tl = nl;
            nh = h8; nl = l8;
            h8 = (tl << 13) | (th >>> 19); l8 = (th << 13) | (tl >>> 19);
            th = nh; tl = nl;
            nh = h21; nl = l21;
            h21 = (tl << 23) | (th >>> 9); l21 = (th << 23) | (tl >>> 9);
            th = nh; tl = nl;
            nh = h24; nl = l24;
            h24 = (th << 2) | (tl >>> 30); l24 = (tl << 2) | (th >>> 30);
            th = nh; tl = nl;
            nh = h4; nl = l4;
            h4 = (th << 14) | (tl >>> 18); l4 = (tl << 14) | (th >>> 18);
            th = nh; tl = nl;
            nh = h15; nl = l15;
            h15 = (th << 27) | (tl >>> 5); l15 = (tl << 27) | (th >>> 5);
            th = nh; tl = nl;
            nh = h23; nl = l23;
            h23 = (tl << 9) | (th >>> 23); l23 = (th << 9) | (tl >>> 23);
            th = nh; tl = nl;
            nh = h19; nl = l19;
            h19 = (tl << 24) | (th >>> 8); l19 = (th << 24) | (tl >>> 8);
            th = nh; tl = nl;
            nh = h13; nl = l13;
            h13 = (th << 8) | (tl >>> 24); l13 = (tl << 8) | (th >>> 24);
            th = nh; tl = nl;
            nh = h12; nl = l12;
            h12 = (th << 25) | (tl >>> 7); l12 = (tl << 25) | (th >>> 7);
            th = nh; tl = nl;
            nh = h2; nl = l2;
            h2 = (tl << 11) | (th >>> 21); l2 = (th << 11) | (tl >>> 21);
            th = nh; tl = nl;
            nh = h20; nl = l20;
            h20 = (tl << 30) | (th >>> 2); l20 = (th << 30) | (tl >>> 2);
            th = nh; tl = nl;
            nh = h14; nl = l14;
            h14 = (th << 18) | (tl >>> 14); l14 = (tl << 18) | (th >>> 14);
            th = nh; tl = nl;
            nh = h22; nl = l22;
            h22 = (tl << 7) | (th >>> 25); l22 = (th << 7) | (tl >>> 25);
            th = nh; tl = nl;
            nh = h9; nl = l9;
            h9 = (tl << 29) | (th >>> 3); l9 = (th << 29) | (tl >>> 3);
            th = nh; tl = nl;
            nh = h6; nl = l6;
            h6 = (th << 20) | (tl >>> 12); l6 = (tl << 20) | (th >>> 12);
            th = nh; tl = nl;
            h1 = (tl << 12) | (th >>> 20); l1 = (th << 12) | (tl >>> 20);
            // Chi, one row of five lanes at a time (the C variables hold the row).
            c0h = h0; c1h = h1; c2h = h2; c3h = h3; c4h = h4;
            c0l = l0; c1l = l1; c2l = l2; c3l = l3; c4l = l4;
            h0 = c0h ^ (~c1h & c2h); l0 = c0l ^ (~c1l & c2l);
            h1 = c1h ^ (~c2h & c3h); l1 = c1l ^ (~c2l & c3l);
            h2 = c2h ^ (~c3h & c4h); l2 = c2l ^ (~c3l & c4l);
            h3 = c3h ^ (~c4h & c0h); l3 = c3l ^ (~c4l & c0l);
            h4 = c4h ^ (~c0h & c1h); l4 = c4l ^ (~c0l & c1l);
            c0h = h5; c1h = h6; c2h = h7; c3h = h8; c4h = h9;
            c0l = l5; c1l = l6; c2l = l7; c3l = l8; c4l = l9;
            h5 = c0h ^ (~c1h & c2h); l5 = c0l ^ (~c1l & c2l);
            h6 = c1h ^ (~c2h & c3h); l6 = c1l ^ (~c2l & c3l);
            h7 = c2h ^ (~c3h & c4h); l7 = c2l ^ (~c3l & c4l);
            h8 = c3h ^ (~c4h & c0h); l8 = c3l ^ (~c4l & c0l);
            h9 = c4h ^ (~c0h & c1h); l9 = c4l ^ (~c0l & c1l);
            c0h = h10; c1h = h11; c2h = h12; c3h = h13; c4h = h14;
            c0l = l10; c1l = l11; c2l = l12; c3l = l13; c4l = l14;
            h10 = c0h ^ (~c1h & c2h); l10 = c0l ^ (~c1l & c2l);
            h11 = c1h ^ (~c2h & c3h); l11 = c1l ^ (~c2l & c3l);
            h12 = c2h ^ (~c3h & c4h); l12 = c2l ^ (~c3l & c4l);
            h13 = c3h ^ (~c4h & c0h); l13 = c3l ^ (~c4l & c0l);
            h14 = c4h ^ (~c0h & c1h); l14 = c4l ^ (~c0l & c1l);
            c0h = h15; c1h = h16; c2h = h17; c3h = h18; c4h = h19;
            c0l = l15; c1l = l16; c2l = l17; c3l = l18; c4l = l19;
            h15 = c0h ^ (~c1h & c2h); l15 = c0l ^ (~c1l & c2l);
            h16 = c1h ^ (~c2h & c3h); l16 = c1l ^ (~c2l & c3l);
            h17 = c2h ^ (~c3h & c4h); l17 = c2l ^ (~c3l & c4l);
            h18 = c3h ^ (~c4h & c0h); l18 = c3l ^ (~c4l & c0l);
            h19 = c4h ^ (~c0h & c1h); l19 = c4l ^ (~c0l & c1l);
            c0h = h20; c1h = h21; c2h = h22; c3h = h23; c4h = h24;
            c0l = l20; c1l = l21; c2l = l22; c3l = l23; c4l = l24;
            h20 = c0h ^ (~c1h & c2h); l20 = c0l ^ (~c1l & c2l);
            h21 = c1h ^ (~c2h & c3h); l21 = c1l ^ (~c2l & c3l);
            h22 = c2h ^ (~c3h & c4h); l22 = c2l ^ (~c3l & c4l);
            h23 = c3h ^ (~c4h & c0h); l23 = c3l ^ (~c4l & c0l);
            h24 = c4h ^ (~c0h & c1h); l24 = c4l ^ (~c0l & c1l);
            // Iota.
            h0 ^= RC[round];
            l0 ^= RC[(short) (round + 1)];
        }
        // Store.
        put32((short) 0, l0); put32((short) 4, h0);
        put32((short) 8, l1); put32((short) 12, h1);
        put32((short) 16, l2); put32((short) 20, h2);
        put32((short) 24, l3); put32((short) 28, h3);
        put32((short) 32, l4); put32((short) 36, h4);
        put32((short) 40, l5); put32((short) 44, h5);
        put32((short) 48, l6); put32((short) 52, h6);
        put32((short) 56, l7); put32((short) 60, h7);
        put32((short) 64, l8); put32((short) 68, h8);
        put32((short) 72, l9); put32((short) 76, h9);
        put32((short) 80, l10); put32((short) 84, h10);
        put32((short) 88, l11); put32((short) 92, h11);
        put32((short) 96, l12); put32((short) 100, h12);
        put32((short) 104, l13); put32((short) 108, h13);
        put32((short) 112, l14); put32((short) 116, h14);
        put32((short) 120, l15); put32((short) 124, h15);
        put32((short) 128, l16); put32((short) 132, h16);
        put32((short) 136, l17); put32((short) 140, h17);
        put32((short) 144, l18); put32((short) 148, h18);
        put32((short) 152, l19); put32((short) 156, h19);
        put32((short) 160, l20); put32((short) 164, h20);
        put32((short) 168, l21); put32((short) 172, h21);
        put32((short) 176, l22); put32((short) 180, h22);
        put32((short) 184, l23); put32((short) 188, h23);
        put32((short) 192, l24); put32((short) 196, h24);
    }
}
