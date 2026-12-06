// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq.host;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

/**
 * The constant-time runner (CardTiming --ct) at the desk, in jCardSim: its
 * statistics against worked values, its sorting of ciphertexts into classes,
 * and a whole run with a delay added on purpose to one class, which the
 * runner has to see and place. No card involved; test keys only.
 *
 *     java ... org.hidhop.pq.host.DecapsTimingDeskTest ct-vectors.txt
 *
 * ct-vectors.txt comes from make-mlkem-vectors.py openssl-ct.
 */
public final class DecapsTimingDeskTest {
    private static int failures;

    private static void check(String name, boolean ok, String detail) {
        System.out.println((ok ? "ok   " : "FAIL ") + name + (ok ? "" : "  (" + detail + ")"));
        if (!ok) {
            failures++;
        }
    }

    private static List<Long> longs(long... v) {
        List<Long> x = new ArrayList<>();
        for (long a : v) {
            x.add(a);
        }
        return x;
    }

    private static void statistics() {
        // Means 3 and 6, variances 2.5 and 10: t = -3 / sqrt(2.5/5 + 10/5) = -1.8974.
        double t = DecapsTiming.welchT(longs(1, 2, 3, 4, 5), longs(2, 4, 6, 8, 10));
        check("Welch's t of a worked example is -1.8974", Math.abs(t + 1.8974) < 1e-4, "t " + t);

        // 30 runs a class around 16.3 s with 0.2 ms of noise: 1 ms apart is
        // seen, the same distribution is not.
        Random r = new Random(9421);
        List<Long> a = new ArrayList<>(), b = new ArrayList<>(), same = new ArrayList<>();
        for (int i = 0; i < 30; i++) {
            a.add(16_300_000_000L + (long) (r.nextGaussian() * 200_000));
            b.add(16_301_000_000L + (long) (r.nextGaussian() * 200_000));
            same.add(16_300_000_000L + (long) (r.nextGaussian() * 200_000));
        }
        double seen = DecapsTiming.welchT(b, a), notSeen = DecapsTiming.welchT(same, a);
        check("a 1 ms difference over 0.2 ms of noise is seen (|t| >= 4.5)", Math.abs(seen) >= DecapsTiming.T_SEEN,
                "t " + seen);
        check("the same distribution is not (|t| < 4.5)", Math.abs(notSeen) < DecapsTiming.T_SEEN, "t " + notSeen);
        double smallest = DecapsTiming.smallestSeen(same, a);
        check("the smallest difference that would show is about 4.5 x 0.2 ms x sqrt(2/30), 0.23 ms",
                smallest > 150_000 && smallest < 320_000, "ns " + smallest);
    }

    private static void classes() {
        byte[] v = new byte[CardTiming.CT_LEN];
        new Random(1).nextBytes(v);
        List<byte[]> valid = List.of(v);
        byte[] first = v.clone(), last = v.clone(), two = v.clone();
        first[0] ^= 0x10;
        last[CardTiming.CT_LEN - 1] ^= 0x01;
        two[5] ^= 0x03;
        check("a one-bit change in the first byte is found at byte 0", DecapsTiming.flippedByte(valid, first) == 0, "");
        check("a one-bit change in the last byte is found at byte 767",
                DecapsTiming.flippedByte(valid, last) == CardTiming.CT_LEN - 1, "");
        check("a two-bit change, and no change, belong to no class",
                DecapsTiming.flippedByte(valid, two) == -1 && DecapsTiming.flippedByte(valid, v) == -1, "");
    }

    /** jCardSim, with the last command of every decapsulation of a v-class ciphertext delayed by 5 ms. */
    static final class DelayV implements Transport {
        private final SimTransport sim = new SimTransport(CardTiming.APPLET_AID);
        private final Set<String> validTails = new HashSet<>();

        DelayV(List<DecapsTiming.Vector> vectors) {
            int tailAt = (CardTiming.CT_LEN - 1) / CardTiming.CHUNK * CardTiming.CHUNK;
            for (DecapsTiming.Vector v : vectors) {
                if (v.cls() != 2) {
                    validTails.add(HexFormat.of().formatHex(Arrays.copyOfRange(v.c(), tailAt, CardTiming.CT_LEN)));
                }
            }
        }

        @Override
        public byte[] transmit(byte[] apdu) throws Exception {
            boolean lastDecaps = apdu.length > 5 && apdu[1] == 0x21 && (apdu[2] & 0x01) == 0;
            if (lastDecaps) {
                String tail = HexFormat.of().formatHex(Arrays.copyOfRange(apdu, 5, 5 + (apdu[4] & 0xFF)));
                if (!validTails.contains(tail)) {
                    Thread.sleep(5);
                }
            }
            return sim.transmit(apdu);
        }

        @Override
        public String describe() {
            return "jCardSim, with 5 ms added to the v class on purpose";
        }

        @Override
        public void close() {
            sim.close();
        }
    }

    public static void main(String[] args) throws Exception {
        statistics();
        classes();
        Path vectors = Path.of(args[0]);
        Map.Entry<byte[], List<DecapsTiming.Vector>> chosen = DecapsTiming.choose(vectors);
        int[] n = new int[3];
        for (DecapsTiming.Vector v : chosen.getValue()) {
            n[v.cls()]++;
        }
        check("the openssl-ct file sorts into all three classes", n[0] > 0 && n[1] > 0 && n[2] > 0,
                Arrays.toString(n));

        System.out.println("-- a plain run in jCardSim (its times say nothing about a card)");
        CardTiming plain;
        try (Transport t = new SimTransport(CardTiming.APPLET_AID)) {
            plain = new CardTiming(t);
            plain.runConstantTime(vectors, 12, null);
        }
        check("the plain run: every decapsulation right, nothing stopped", plain.failures() == 0,
                "failures " + plain.failures());

        System.out.println("-- the same with 5 ms added to every v-class decapsulation");
        CardTiming delayed;
        double[] ts;
        try (Transport t = new DelayV(chosen.getValue())) {
            delayed = new CardTiming(t);
            ts = delayed.runConstantTime(vectors, 12, null);
        }
        check("the delayed run: every decapsulation right, nothing stopped", delayed.failures() == 0,
                "failures " + delayed.failures());
        check("the runner sees the added delay as v minus valid", ts[1] >= DecapsTiming.T_SEEN, "t " + ts[1]);
        check("the runner sees the added delay as v minus u", ts[2] >= DecapsTiming.T_SEEN, "t " + ts[2]);
        System.out.println("failures: " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }
}
