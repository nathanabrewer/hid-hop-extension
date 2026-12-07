// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms.host;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;

/**
 * The host verifier against RFC 8554's test cases (made by
 * rfc8554-vectors.py): both verify, and tampering with the message, the
 * signature or the public key, or cutting or extending the signature, makes
 * each fail.
 *
 *     java ... org.hidhop.lms.host.LmsVerifyTest rfc-vectors.txt
 */
public final class LmsVerifyTest {
    private static int failures;

    static void check(String name, boolean ok) {
        System.out.println((ok ? "ok   " : "FAIL ") + name);
        if (!ok) {
            failures++;
        }
    }

    static byte[] flip(byte[] b, int at) {
        byte[] c = b.clone();
        c[at] ^= 0x01;
        return c;
    }

    public static void main(String[] args) throws Exception {
        HexFormat hex = HexFormat.of();
        Map<String, byte[]> v = new HashMap<>();
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            String[] f = line.split(" ");
            if (f[0].equals("pub") || f[0].equals("msg") || f[0].equals("sig")) {
                v.put(f[0] + f[1], hex.parseHex(f[2]));
            }
        }
        for (String c : new String[] {"1", "2"}) {
            byte[] pub = v.get("pub" + c), msg = v.get("msg" + c), sig = v.get("sig" + c);
            String tc = "RFC 8554 Test Case " + c;
            check(tc + " verifies (" + sig.length + "-byte signature)", LmsVerify.hssVerify(pub, msg, sig));
            check(tc + " with one message bit flipped fails", !LmsVerify.hssVerify(pub, flip(msg, msg.length / 2), sig));
            check(tc + " with an empty message fails", !LmsVerify.hssVerify(pub, new byte[0], sig));
            check(tc + " with the public key's root changed fails", !LmsVerify.hssVerify(flip(pub, 40), msg, sig));
            check(tc + " with the public key's I changed fails", !LmsVerify.hssVerify(flip(pub, 12), msg, sig));
            // Every 97th byte of the signature, changed one at a time: types, q,
            // C, y, paths and the signed public key of the lower tree.
            boolean all = true;
            int tried = 0;
            for (int at = 0; at < sig.length; at += 97) {
                all &= !LmsVerify.hssVerify(pub, msg, flip(sig, at));
                tried++;
            }
            all &= !LmsVerify.hssVerify(pub, msg, flip(sig, sig.length - 1));
            check(tc + " with any of " + (tried + 1) + " signature bytes changed fails", all);
            check(tc + " cut short by one byte fails",
                    !LmsVerify.hssVerify(pub, msg, java.util.Arrays.copyOf(sig, sig.length - 1)));
            check(tc + " with a byte added fails",
                    !LmsVerify.hssVerify(pub, msg, java.util.Arrays.copyOf(sig, sig.length + 1)));
        }
        check("Test Case 1's signature does not verify Test Case 2's message",
                !LmsVerify.hssVerify(v.get("pub1"), v.get("msg2"), v.get("sig1")));
        check("Test Case 2's signature does not verify under Test Case 1's public key",
                !LmsVerify.hssVerify(v.get("pub1"), v.get("msg2"), v.get("sig2")));
        System.out.println("failures: " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }
}
