// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms.host;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * An HSS/LMS verifier written from RFC 8554 (algorithms 4b, 6a and 6), for
 * the SHA-256 parameter sets with n = m = 32: LMS types 5 to 9 (H5 to H25)
 * and LM-OTS types 1 to 4 (W1 to W8). It parses strictly: every length and
 * type must match, and nothing may follow the signature.
 *
 * Its job is to check the card's signatures on the host, independently of
 * the card's code; Bouncy Castle's verifier checks them a second time.
 */
public final class LmsVerify {
    static final int N = 32;
    static final int D_PBLC = 0x8080, D_MESG = 0x8181, D_LEAF = 0x8282, D_INTR = 0x8383;

    private LmsVerify() {
    }

    /** LM-OTS parameters (RFC 8554 table 1), or null for a type this verifier doesn't take. */
    record Ots(int type, int w, int p, int ls) {
        static Ots of(int type) {
            switch (type) {
                case 1: return new Ots(1, 1, 265, 7);
                case 2: return new Ots(2, 2, 133, 6);
                case 3: return new Ots(3, 4, 67, 4);
                case 4: return new Ots(4, 8, 34, 0);
                default: return null;
            }
        }

        int sigLen() {
            return 4 + N + p * N;
        }
    }

    /** The tree height of an LMS type (RFC 8554 table 2), or -1. */
    static int height(int lmsType) {
        return lmsType >= 5 && lmsType <= 9 ? 5 * (lmsType - 4) : -1;
    }

    static int u32(byte[] b, int o) {
        return ((b[o] & 0xFF) << 24) | ((b[o + 1] & 0xFF) << 16) | ((b[o + 2] & 0xFF) << 8) | (b[o + 3] & 0xFF);
    }

    static byte[] u32str(long v) {
        return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    static byte[] u16str(int v) {
        return new byte[] {(byte) (v >>> 8), (byte) v};
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** coef(S, i, w) of RFC 8554 section 3.1.3. */
    static int coef(byte[] s, int i, int w) {
        int mask = (1 << w) - 1;
        int b = s[i * w / 8] & 0xFF;
        int shift = 8 - (w * (i % (8 / w)) + w);
        return (b >>> shift) & mask;
    }

    /** Q || Cksm(Q), RFC 8554 section 4.4. */
    static byte[] withChecksum(byte[] q, Ots o) {
        int sum = 0;
        for (int i = 0; i < N * 8 / o.w(); i++) {
            sum += (1 << o.w()) - 1 - coef(q, i, o.w());
        }
        sum <<= o.ls();
        byte[] out = Arrays.copyOf(q, N + 2);
        out[N] = (byte) (sum >>> 8);
        out[N + 1] = (byte) sum;
        return out;
    }

    /** Algorithm 4b: the candidate LM-OTS public key K from a signature, or null if it doesn't parse. */
    static byte[] otsCandidate(byte[] sig, int off, int len, byte[] msg, byte[] id, int q, int expectedType) {
        Ots o = Ots.of(expectedType);
        if (o == null || len != o.sigLen() || u32(sig, off) != expectedType) {
            return null;
        }
        MessageDigest h = sha256();
        h.update(id);
        h.update(u32str(q));
        h.update(u16str(D_MESG));
        h.update(sig, off + 4, N);
        h.update(msg);
        byte[] qc = withChecksum(h.digest(), o);
        MessageDigest k = sha256();
        k.update(id);
        k.update(u32str(q));
        k.update(u16str(D_PBLC));
        for (int i = 0; i < o.p(); i++) {
            byte[] tmp = Arrays.copyOfRange(sig, off + 4 + N + i * N, off + 4 + N + (i + 1) * N);
            for (int j = coef(qc, i, o.w()); j < (1 << o.w()) - 1; j++) {
                h.update(id);
                h.update(u32str(q));
                h.update(u16str(i));
                h.update((byte) j);
                h.update(tmp);
                tmp = h.digest();
            }
            k.update(tmp);
        }
        return k.digest();
    }

    /** The length of the LMS signature at off, from its own type fields, or -1. */
    static int lmsSigLen(byte[] sig, int off) {
        if (off + 8 > sig.length) {
            return -1;
        }
        Ots o = Ots.of(u32(sig, off + 4));
        if (o == null || off + 4 + o.sigLen() + 4 > sig.length) {
            return -1;
        }
        int h = height(u32(sig, off + 4 + o.sigLen()));
        return h < 0 ? -1 : 4 + o.sigLen() + 4 + h * N;
    }

    /** Algorithm 6a: an LMS signature (sig[off .. off + len)) over msg, with the 56-byte LMS public key pub. */
    static boolean lmsVerify(byte[] pub, byte[] msg, byte[] sig, int off, int len) {
        if (pub.length != 24 + N || len < 8) {
            return false;
        }
        int pubType = u32(pub, 0), otsType = u32(pub, 4);
        int h = height(pubType);
        Ots o = Ots.of(otsType);
        if (h < 0 || o == null || len != 4 + o.sigLen() + 4 + h * N || off + len > sig.length) {
            return false;
        }
        byte[] id = Arrays.copyOfRange(pub, 8, 24);
        long q = u32(sig, off) & 0xFFFFFFFFL;
        if (q >= (1L << h) || u32(sig, off + 4 + o.sigLen()) != pubType) {
            return false;
        }
        byte[] kc = otsCandidate(sig, off + 4, o.sigLen(), msg, id, (int) q, otsType);
        if (kc == null) {
            return false;
        }
        MessageDigest d = sha256();
        long node = (1L << h) + q;
        d.update(id);
        d.update(u32str(node));
        d.update(u16str(D_LEAF));
        d.update(kc);
        byte[] tmp = d.digest();
        int path = off + 4 + o.sigLen() + 4;
        for (int i = 0; node > 1; i++, node >>= 1) {
            d.update(id);
            d.update(u32str(node / 2));
            d.update(u16str(D_INTR));
            if ((node & 1) == 1) {
                d.update(sig, path + i * N, N);
                d.update(tmp);
            } else {
                d.update(tmp);
                d.update(sig, path + i * N, N);
            }
            tmp = d.digest();
        }
        return MessageDigest.isEqual(tmp, Arrays.copyOfRange(pub, 24, 24 + N));
    }

    /** Algorithm 6: an HSS signature over msg with the HSS public key pub (u32str(L) || LMS public key). */
    public static boolean hssVerify(byte[] pub, byte[] msg, byte[] sig) {
        if (pub.length != 4 + 24 + N || sig.length < 4) {
            return false;
        }
        long levels = u32(pub, 0) & 0xFFFFFFFFL;
        long nspk = u32(sig, 0) & 0xFFFFFFFFL;
        if (levels < 1 || levels > 8 || nspk + 1 != levels) {
            return false;
        }
        byte[] key = Arrays.copyOfRange(pub, 4, pub.length);
        int off = 4;
        for (int i = 0; i < nspk; i++) {
            int len = lmsSigLen(sig, off);
            if (len < 0 || off + len + 24 + N > sig.length) {
                return false;
            }
            byte[] next = Arrays.copyOfRange(sig, off + len, off + len + 24 + N);
            if (!lmsVerify(key, next, sig, off, len)) {
                return false;
            }
            key = next;
            off += len + 24 + N;
        }
        return lmsVerify(key, msg, sig, off, sig.length - off);
    }
}
