// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq;

import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * ML-KEM-512 decapsulation (FIPS 203, Algorithm 18) in the Java Card subset,
 * streamed to fit the few kilobytes of transient RAM a JCOP 4 card has free.
 *
 * The decapsulation key (1,632 bytes) and the ciphertext (768 bytes) stay in
 * the caller's arrays, persistent memory on a card. The transient work space
 * is one 1,280-byte array: during decryption two polynomials of 256 16-bit
 * coefficients; during re-encryption one polynomial plus the two NTT(y)
 * polynomials packed in 12 bits (768 bytes). The matrix A is never stored:
 * each entry is sampled from SHAKE128 straight into the base multiplication,
 * one coefficient pair at a time. The noise polynomials are sampled from
 * SHAKE256 as they are added, and the re-encrypted ciphertext is compared
 * with the received one as it is produced, so neither is stored either.
 *
 * Arithmetic follows the structure of the CRYSTALS-Kyber reference
 * implementation (Montgomery multiplication with R = 2^16, Barrett
 * reduction, division-free compression), written anew for Java Card's int
 * subset. The NTT's twiddle factors are computed from FIPS 203's definition
 * (zeta = 17, bit-reversed, times 2^16 mod q). Comparisons of secret values
 * and the final choice of key are written without branches; whether a card's
 * interpreter runs them in constant time is to be measured on the card.
 *
 * Desk prototype: it is checked in jCardSim against published FIPS 203
 * vectors and is not used by the extension, the helper or the card path.
 */
final class MlKem512 {
    static final short Q = 3329;
    private static final short QINV = -3327;          // q^-1 mod 2^16
    private static final short INVNTT_F = 1441;      // 2^32 / 128 mod q: undoes basemul's R^-1, scales by 1/128
    static final short DK_LEN = 1632;
    static final short CT_LEN = 768;
    static final short EK_OFF = 768;                 // dk = s-hat (768) || ek (800) || H(ek) (32) || z (32)
    static final short EK_LEN = 800;
    static final short RHO_OFF = (short) (EK_OFF + 768);
    static final short H_OFF = 1568;
    static final short Z_OFF = 1600;
    private static final short C1_POLY = 320;        // one polynomial of u, 10 bits per coefficient
    private static final short C2_OFF = 640;         // v, 4 bits per coefficient

    // zeta^BitRev7(i) * 2^16 mod q, centred: from FIPS 203 with zeta = 17.
    private static final short[] ZETAS = {
        -1044, -758, -359, -1517, 1493, 1422, 287, 202, -171, 622, 1577, 182, 962, -1202, -1474, 1468,
        573, -1325, 264, 383, -829, 1458, -1602, -130, -681, 1017, 732, 608, -1542, 411, -205, -1571,
        1223, 652, -552, 1015, -1293, 1491, -282, -1544, 516, -8, -320, -666, -1618, -1162, 126, 1469,
        -853, -90, -271, 830, 107, -1421, -247, -951, -398, 961, -1508, -725, 448, -1065, 677, -1275,
        -1103, 430, 555, 843, -1251, 871, 1550, 105, 422, 587, 177, -235, -291, -460, 1574, 1653,
        -246, 778, 1159, -147, -777, 1483, -602, 1119, -1590, 644, -872, 349, 418, 329, -156, -75,
        817, 1097, 603, 610, 1322, -1285, -1465, 384, -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
        -1185, -1530, -1278, 794, -1510, -854, -870, 478, -108, -308, 996, 991, 958, -1460, 1522, 1628,
    };

    // Work space offsets. ACC: the polynomial being built. TMP (decryption)
    // and YHAT (re-encryption) share the rest.
    private static final short ACC = 0;
    private static final short TMP = 512;
    private static final short YHAT = 512;
    private static final short WS_LEN = 1280;
    // Small transient values: m' (32), K' || r (64), a 3-byte squeeze buffer.
    private static final short M = 0;
    private static final short KR = 32;
    private static final short R = 64;
    private static final short SCR = 96;
    private static final short SM_LEN = 100;

    private final byte[] ws;
    private final byte[] sm;
    private final Keccak keccak;

    MlKem512(Keccak keccak) {
        this.keccak = keccak;
        ws = JCSystem.makeTransientByteArray(WS_LEN, JCSystem.CLEAR_ON_DESELECT);
        sm = JCSystem.makeTransientByteArray(SM_LEN, JCSystem.CLEAR_ON_DESELECT);
    }

    /** Bytes of transient memory this object holds (the Keccak state is counted by Keccak). */
    static short transientBytes() {
        return (short) (WS_LEN + SM_LEN);
    }

    // ------------------------------------------------------------ arithmetic

    /** a * 2^-16 mod q, for |a| < q * 2^15; the result is in (-q, q). */
    static short montRed(int a) {
        short t = (short) (a * QINV);
        return (short) ((a - t * Q) >> 16);
    }

    static short fqmul(short a, short b) {
        return montRed(a * b);
    }

    /** A representative of a mod q in about (-q/2, q/2], for any short a. */
    static short barrett(short a) {
        int t = (20159 * a + (1 << 25)) >> 26;
        return (short) (a - t * Q);
    }

    /** The representative of a mod q in [0, q), for any short a, without branches. */
    static short canon(short a) {
        int r = barrett(a);
        r += (r >> 15) & Q;
        r -= Q;
        r += (r >> 15) & Q;
        return (short) r;
    }

    /** Compress_1 of x in [0, q): round(2x / q) mod 2, without division. */
    static short compress1(short x) {
        return (short) ((((x << 1) + 1665) * 80635 >>> 28) & 1);
    }

    /** Compress_4 of x in [0, q). The product wraps past 2^32 for large x, which
     *  takes exactly 16 off the shifted value and so leaves it right mod 16. */
    static short compress4(short x) {
        return (short) ((((x << 4) + 1665) * 80635 >>> 28) & 0xF);
    }

    /** Compress_10 of x in [0, q): floor(((x << 10) + 1665) * 1290167 / 2^32) mod 1024,
     *  with the 43-bit product taken in 16-bit halves. */
    static short compress10(short x) {
        int v = (x << 10) + 1665;
        int vh = v >>> 16, vl = v & 0xFFFF;
        int mid = vh * 44983 + vl * 19;               // 1290167 = 19 * 2^16 + 44983
        int low = vl * 44983;                         // may pass 2^31: read it unsigned
        return (short) ((vh * 19 + ((mid + (low >>> 16)) >>> 16)) & 0x3FF);
    }

    static short decompress(int y, short d) {
        return (short) ((y * Q + (1 << (d - 1))) >> d);
    }

    // -------------------------------------------------------- the work space

    private short get(short base, short i) {
        return Util.getShort(ws, (short) (base + (i << 1)));
    }

    private void set(short base, short i, short v) {
        Util.setShort(ws, (short) (base + (i << 1)), v);
    }

    private void clear(short base) {
        Util.arrayFillNonAtomic(ws, base, (short) 512, (byte) 0);
    }

    private void reduce(short base) {
        for (short i = 0; i < 256; i++) {
            set(base, i, barrett(get(base, i)));
        }
    }

    /** Forward NTT in place: standard order in, bit-reversed order out. */
    private void ntt(short p) {
        short k = 1;
        for (short len = 128; len >= 2; len >>= 1) {
            for (short start = 0; start < 256; start = (short) (start + (len << 1))) {
                short zeta = ZETAS[k++];
                for (short j = start; j < (short) (start + len); j++) {
                    short t = fqmul(zeta, get(p, (short) (j + len)));
                    short a = get(p, j);
                    set(p, (short) (j + len), (short) (a - t));
                    set(p, j, (short) (a + t));
                }
            }
        }
    }

    /** Inverse NTT in place, times 2^16 (it undoes base multiplication's 2^-16). */
    private void invntt(short p) {
        short k = 127;
        for (short len = 2; len <= 128; len <<= 1) {
            for (short start = 0; start < 256; start = (short) (start + (len << 1))) {
                short zeta = ZETAS[k--];
                for (short j = start; j < (short) (start + len); j++) {
                    short t = get(p, j);
                    short u = get(p, (short) (j + len));
                    set(p, j, barrett((short) (t + u)));
                    set(p, (short) (j + len), fqmul(zeta, (short) (u - t)));
                }
            }
        }
        for (short j = 0; j < 256; j++) {
            set(p, j, fqmul(get(p, j), INVNTT_F));
        }
    }

    /** ACC's coefficient pair p += (a0 + a1 X)(b0 + b1 X) mod (X^2 - zeta), times 2^-16. */
    private void basemulAcc(short p, short a0, short a1, short b0, short b1) {
        short zeta = ZETAS[(short) (64 + (p >> 1))];
        if ((p & 1) != 0) {
            zeta = (short) -zeta;                     // which pair: public, not secret
        }
        short r0 = (short) (fqmul(fqmul(a1, b1), zeta) + fqmul(a0, b0));
        short r1 = (short) (fqmul(a0, b1) + fqmul(a1, b0));
        short i = (short) (p << 1);
        set(ACC, i, (short) (get(ACC, i) + r0));
        set(ACC, (short) (i + 1), (short) (get(ACC, (short) (i + 1)) + r1));
    }

    /** ByteDecode_12 of one coefficient pair, each reduced mod q. */
    private static short dec12lo(byte[] d, short o) {
        short x = (short) ((d[o] & 0xFF) | ((d[(short) (o + 1)] & 0x0F) << 8));
        return csubq(x);
    }

    private static short dec12hi(byte[] d, short o) {
        short x = (short) (((d[(short) (o + 1)] & 0xFF) >> 4) | ((d[(short) (o + 2)] & 0xFF) << 4));
        return csubq(x);
    }

    /** x - q if x >= q, for x in [0, 2q), without branches. */
    private static short csubq(short x) {
        int r = x - Q;
        r += (r >> 15) & Q;
        return (short) r;
    }

    // ------------------------------------------------------------ decapsulation

    /**
     * ML-KEM-512 decapsulation of the 768-byte ciphertext ct[ctOff..] with the
     * 1,632-byte key dk[dkOff..]. Writes the 32-byte shared key to out[outOff..]
     * (out needs 32 bytes of scratch there). On a ciphertext that does not
     * re-encrypt to itself the key is J(z || c), as FIPS 203 requires,
     * chosen without a branch.
     */
    void decaps(byte[] dk, short dkOff, byte[] ct, short ctOff, byte[] out, short outOff) {
        decrypt(dk, dkOff, ct, ctOff);
        // (K', r) = G(m' || H(ek))
        keccak.init(Keccak.RATE_SHA3_512, Keccak.PAD_SHA3);
        keccak.absorb(sm, M, (short) 32);
        keccak.absorb(dk, (short) (dkOff + H_OFF), (short) 32);
        keccak.squeeze(sm, KR, (short) 64);
        int diff = reencryptAndCompare(dk, dkOff, ct, ctOff);
        // K-bar = J(z || c) = SHAKE256(z || c, 32), computed every time.
        keccak.init(Keccak.RATE_SHAKE256, Keccak.PAD_SHAKE);
        keccak.absorb(dk, (short) (dkOff + Z_OFF), (short) 32);
        keccak.absorb(ct, ctOff, CT_LEN);
        keccak.squeeze(out, outOff, (short) 32);
        int mask = -(diff & 0xFF) >> 31;              // all ones when the ciphertexts differ
        for (short i = 0; i < 32; i++) {
            short o = (short) (outOff + i);
            out[o] = (byte) ((out[o] & mask) | (sm[(short) (KR + i)] & ~mask));
        }
        Util.arrayFillNonAtomic(ws, (short) 0, WS_LEN, (byte) 0);
        Util.arrayFillNonAtomic(sm, (short) 0, SM_LEN, (byte) 0);
    }

    /** K-PKE.Decrypt: m' = Compress_1(v - NTT^-1(s-hat^T o NTT(u))), into sm[M..M+32]. */
    private void decrypt(byte[] dk, short dkOff, byte[] ct, short ctOff) {
        clear(ACC);
        for (short j = 0; j < 2; j++) {
            // u_j: ByteDecode_10 then Decompress_10, into TMP.
            short c = (short) (ctOff + j * C1_POLY);
            for (short g = 0; g < 64; g++) {
                short o = (short) (c + g * 5);
                int b0 = ct[o] & 0xFF, b1 = ct[(short) (o + 1)] & 0xFF, b2 = ct[(short) (o + 2)] & 0xFF;
                int b3 = ct[(short) (o + 3)] & 0xFF, b4 = ct[(short) (o + 4)] & 0xFF;
                short i = (short) (g << 2);
                set(TMP, i, decompress(b0 | ((b1 & 0x03) << 8), (short) 10));
                set(TMP, (short) (i + 1), decompress((b1 >> 2) | ((b2 & 0x0F) << 6), (short) 10));
                set(TMP, (short) (i + 2), decompress((b2 >> 4) | ((b3 & 0x3F) << 4), (short) 10));
                set(TMP, (short) (i + 3), decompress((b3 >> 6) | (b4 << 2), (short) 10));
            }
            ntt(TMP);
            reduce(TMP);
            short s = (short) (dkOff + j * 384);
            for (short p = 0; p < 128; p++) {
                short o = (short) (s + p * 3);
                basemulAcc(p, dec12lo(dk, o), dec12hi(dk, o), get(TMP, (short) (p << 1)), get(TMP, (short) ((p << 1) + 1)));
            }
        }
        reduce(ACC);
        invntt(ACC);
        Util.arrayFillNonAtomic(sm, M, (short) 32, (byte) 0);
        for (short i = 0; i < 256; i++) {
            int y = ct[(short) (ctOff + C2_OFF + (i >> 1))] & 0xFF;
            short v = decompress((i & 1) == 0 ? (y & 0x0F) : (y >> 4), (short) 4);
            short w = canon((short) (v - get(ACC, i)));
            short o = (short) (M + (i >> 3));
            sm[o] |= (byte) (compress1(w) << (i & 7));
        }
    }

    /**
     * K-PKE.Encrypt(ek, m', r), compared with ct as it is produced. Returns
     * the OR of every byte's difference: 0 only when they are the same.
     */
    private int reencryptAndCompare(byte[] dk, short dkOff, byte[] ct, short ctOff) {
        short ek = (short) (dkOff + EK_OFF);
        // y-hat_j = NTT(SamplePolyCBD_3(PRF_3(r, j))), packed in 12 bits in YHAT.
        for (short j = 0; j < 2; j++) {
            prf(j);
            for (short g = 0; g < 64; g++) {
                keccak.squeeze(sm, SCR, (short) 3);
                int w = (sm[SCR] & 0xFF) | ((sm[(short) (SCR + 1)] & 0xFF) << 8) | ((sm[(short) (SCR + 2)] & 0xFF) << 16);
                int d = (w & 0x249249) + ((w >> 1) & 0x249249) + ((w >> 2) & 0x249249);
                for (short c = 0; c < 4; c++) {
                    short sh = (short) (6 * c);
                    set(ACC, (short) ((g << 2) + c), (short) (((d >> sh) & 7) - ((d >> (sh + 3)) & 7)));
                }
            }
            ntt(ACC);
            short y = (short) (YHAT + j * 384);
            for (short p = 0; p < 128; p++) {
                short a0 = canon(get(ACC, (short) (p << 1)));
                short a1 = canon(get(ACC, (short) ((p << 1) + 1)));
                short o = (short) (y + p * 3);
                ws[o] = (byte) a0;
                ws[(short) (o + 1)] = (byte) ((a0 >> 8) | (a1 << 4));
                ws[(short) (o + 2)] = (byte) (a1 >> 4);
            }
        }
        int diff = 0;
        // u_i = NTT^-1(sum_j A[j][i] o y-hat_j) + e1_i, with A[j][i] = SampleNTT(rho || i || j).
        for (short i = 0; i < 2; i++) {
            clear(ACC);
            for (short j = 0; j < 2; j++) {
                keccak.init(Keccak.RATE_SHAKE128, Keccak.PAD_SHAKE);
                keccak.absorb(dk, (short) (dkOff + RHO_OFF), (short) 32);
                sm[SCR] = (byte) i;
                sm[(short) (SCR + 1)] = (byte) j;
                keccak.absorb(sm, SCR, (short) 2);
                short y = (short) (YHAT + j * 384);
                short n = 0;
                short a0 = 0;
                while (n < 256) {
                    keccak.squeeze(sm, SCR, (short) 3);
                    int b1 = sm[(short) (SCR + 1)] & 0xFF;
                    short d1 = (short) ((sm[SCR] & 0xFF) | ((b1 & 0x0F) << 8));
                    short d2 = (short) ((b1 >> 4) | ((sm[(short) (SCR + 2)] & 0xFF) << 4));
                    // A is public: sampling it may branch.
                    if (d1 < Q) {
                        if ((n & 1) == 0) {
                            a0 = d1;
                        } else {
                            short o = (short) (y + (n >> 1) * 3);
                            basemulAcc((short) (n >> 1), a0, d1, dec12lo(ws, o), dec12hi(ws, o));
                        }
                        n++;
                    }
                    if (d2 < Q && n < 256) {
                        if ((n & 1) == 0) {
                            a0 = d2;
                        } else {
                            short o = (short) (y + (n >> 1) * 3);
                            basemulAcc((short) (n >> 1), a0, d2, dec12lo(ws, o), dec12hi(ws, o));
                        }
                        n++;
                    }
                }
            }
            reduce(ACC);
            invntt(ACC);
            prf((short) (2 + i));
            short c = (short) (ctOff + i * C1_POLY);
            for (short g = 0; g < 64; g++) {
                keccak.squeeze(sm, SCR, (short) 2);
                short k0 = (short) (g << 2);
                short t0 = compress10(canon((short) (get(ACC, k0) + cbd2(sm[SCR], (short) 0))));
                short t1 = compress10(canon((short) (get(ACC, (short) (k0 + 1)) + cbd2(sm[SCR], (short) 4))));
                short t2 = compress10(canon((short) (get(ACC, (short) (k0 + 2)) + cbd2(sm[(short) (SCR + 1)], (short) 0))));
                short t3 = compress10(canon((short) (get(ACC, (short) (k0 + 3)) + cbd2(sm[(short) (SCR + 1)], (short) 4))));
                short o = (short) (c + g * 5);
                diff |= ct[o] ^ (byte) t0;
                diff |= ct[(short) (o + 1)] ^ (byte) ((t0 >> 8) | (t1 << 2));
                diff |= ct[(short) (o + 2)] ^ (byte) ((t1 >> 6) | (t2 << 4));
                diff |= ct[(short) (o + 3)] ^ (byte) ((t2 >> 4) | (t3 << 6));
                diff |= ct[(short) (o + 4)] ^ (byte) (t3 >> 2);
            }
        }
        // v = NTT^-1(t-hat^T o y-hat) + e2 + Decompress_1(m').
        clear(ACC);
        for (short j = 0; j < 2; j++) {
            short t = (short) (ek + j * 384);
            short y = (short) (YHAT + j * 384);
            for (short p = 0; p < 128; p++) {
                short o = (short) (t + p * 3);
                short oy = (short) (y + p * 3);
                basemulAcc(p, dec12lo(dk, o), dec12hi(dk, o), dec12lo(ws, oy), dec12hi(ws, oy));
            }
        }
        reduce(ACC);
        invntt(ACC);
        prf((short) 4);
        for (short g = 0; g < 128; g++) {
            keccak.squeeze(sm, SCR, (short) 1);
            short i = (short) (g << 1);
            short mu0 = (short) (-((sm[(short) (M + (i >> 3))] >> (i & 7)) & 1) & 1665);
            short mu1 = (short) (-((sm[(short) (M + ((i + 1) >> 3))] >> ((i + 1) & 7)) & 1) & 1665);
            short v0 = compress4(canon((short) (get(ACC, i) + cbd2(sm[SCR], (short) 0) + mu0)));
            short v1 = compress4(canon((short) (get(ACC, (short) (i + 1)) + cbd2(sm[SCR], (short) 4) + mu1)));
            diff |= ct[(short) (ctOff + C2_OFF + g)] ^ (byte) (v0 | (v1 << 4));
        }
        return diff;
    }

    /** Starts PRF(r, n) = SHAKE256(r || n); the caller squeezes what it needs. */
    private void prf(short n) {
        keccak.init(Keccak.RATE_SHAKE256, Keccak.PAD_SHAKE);
        keccak.absorb(sm, R, (short) 32);
        sm[SCR] = (byte) n;
        keccak.absorb(sm, SCR, (short) 1);
    }

    /** SamplePolyCBD_2 for the 4 bits of b at bit `at`: (b0 + b1) - (b2 + b3). */
    private static short cbd2(byte b, short at) {
        int x = (b & 0xFF) >> at;
        return (short) ((x & 1) + ((x >> 1) & 1) - ((x >> 2) & 1) - ((x >> 3) & 1));
    }

    /** FIPS 203's hash check on a decapsulation key: H(ek) = SHA3-256(ek) must be the stored H. */
    boolean keyCheck(byte[] dk, short dkOff, byte[] scratch, short scratchOff) {
        keccak.init(Keccak.RATE_SHAKE256, Keccak.PAD_SHA3);
        keccak.absorb(dk, (short) (dkOff + EK_OFF), EK_LEN);
        keccak.squeeze(scratch, scratchOff, (short) 32);
        byte d = 0;
        for (short i = 0; i < 32; i++) {
            d |= (byte) (scratch[(short) (scratchOff + i)] ^ dk[(short) (dkOff + H_OFF + i)]);
        }
        return d == 0;
    }
}
