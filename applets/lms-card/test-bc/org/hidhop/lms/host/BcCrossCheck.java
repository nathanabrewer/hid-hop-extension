// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms.host;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import org.bouncycastle.crypto.params.HSSPublicKeyParameters;
import org.bouncycastle.crypto.signers.HSSSigner;

/**
 * Checks signatures with Bouncy Castle's HSS verifier (Bouncy Castle
 * licence, an MIT-style licence; a test dependency, not kept in this
 * repository) beside this project's own, LmsVerify. Both must accept every
 * signature in the files, and both must refuse the same tampered copies.
 *
 *     java -cp ...:bcprov-jdk18on-<version>.jar org.hidhop.lms.host.BcCrossCheck file.txt [more.txt ...]
 *
 * Files hold lines "pub <case> <hex>", "msg <case> <hex>" and "sig <case>
 * <hex>", as rfc8554-vectors.py and the card runner write them.
 */
public final class BcCrossCheck {
    private static int failures;

    static void check(String name, boolean ok) {
        System.out.println((ok ? "ok   " : "FAIL ") + name);
        if (!ok) {
            failures++;
        }
    }

    static boolean bc(byte[] pub, byte[] msg, byte[] sig) {
        try {
            HSSSigner s = new HSSSigner();
            s.init(false, HSSPublicKeyParameters.getInstance(pub));
            return s.verifySignature(msg, sig);
        } catch (Exception | Error e) {
            return false;
        }
    }

    static byte[] flip(byte[] b, int at) {
        byte[] c = b.clone();
        c[at] ^= 0x01;
        return c;
    }

    public static void main(String[] args) throws Exception {
        HexFormat hex = HexFormat.of();
        for (String file : args) {
            Map<String, byte[]> pub = new LinkedHashMap<>(), msg = new LinkedHashMap<>(), sig = new LinkedHashMap<>();
            for (String line : Files.readAllLines(Path.of(file))) {
                String[] f = line.trim().split(" ");
                Map<String, byte[]> to = f[0].equals("pub") ? pub : f[0].equals("msg") ? msg : f[0].equals("sig") ? sig : null;
                if (to != null && (f.length == 2 || f.length == 3)) {
                    to.put(f[1], f.length == 3 ? hex.parseHex(f[2]) : new byte[0]);   // an empty message has no hex
                }
            }
            int accepted = 0, refusedAlike = 0, cases = 0, missing = 0;
            boolean all = true, alike = true;
            for (String c : sig.keySet()) {
                byte[] p = pub.get(c), m = msg.get(c), s = sig.get(c);
                if (p == null || m == null) {
                    missing++;
                    continue;
                }
                cases++;
                boolean ours = LmsVerify.hssVerify(p, m, s), theirs = bc(p, m, s);
                all &= ours && theirs;
                accepted += ours && theirs ? 1 : 0;
                // Tampered copies: a message bit, a key bit, and signature bytes across its length.
                int step = Math.max(1, s.length / 24);
                for (int at = 0; at < s.length; at += step) {
                    boolean o = LmsVerify.hssVerify(p, m, flip(s, at)), t = bc(p, m, flip(s, at));
                    alike &= !o && !t;
                    refusedAlike += !o && !t ? 1 : 0;
                }
                byte[][] msgs = {m.length > 0 ? flip(m, m.length - 1) : new byte[] {0}, Arrays.copyOf(m, m.length + 1)};
                for (byte[] mm : msgs) {
                    alike &= !LmsVerify.hssVerify(p, mm, s) && !bc(p, mm, s);
                }
                alike &= !LmsVerify.hssVerify(flip(p, p.length - 1), m, s) && !bc(flip(p, p.length - 1), m, s);
            }
            check(file + ": both verifiers accept all " + cases + " signatures (" + accepted + ")"
                    + (missing > 0 ? ", but " + missing + " have no key or message" : ""), all && cases > 0 && missing == 0);
            check(file + ": both refuse every tampered copy (" + refusedAlike + " signature changes, and changed messages and keys)",
                    alike);
        }
        System.out.println("failures: " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }
}
