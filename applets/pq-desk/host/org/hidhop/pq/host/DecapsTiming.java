// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq.host;

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeSet;

/**
 * Whether ML-KEM-512 decapsulation on the card takes the same time whatever
 * the ciphertext (CardTiming --ct): many decapsulations under one test key,
 * in three classes, in a shuffled order so a drift in the reader or the
 * card's clock falls on all three alike.
 *
 *  - valid ciphertexts, which give the encapsulated key;
 *  - ciphertexts with one bit flipped in the u part (bytes 0 to 639);
 *  - ciphertexts with one bit flipped in the v part (bytes 640 to 767).
 *
 * A modified ciphertext must give the implicit-rejection key J(z || c), in
 * the same time as a valid one. A comparison of the re-encrypted
 * ciphertext that stopped at the first differing byte would make the u
 * class faster than the v class; a branch on the comparison's result would
 * set both apart from the valid class.
 *
 * The time measured is the decapsulation's last command, from the host,
 * through the reader. A difference shows up only when it is larger than the
 * reader's and the host's jitter allow at the run count; the report gives
 * that size for every pair. A run in which no difference shows does not
 * prove the code runs in constant time, and power and electromagnetic
 * side channels are not measured at all.
 */
final class DecapsTiming {
    static final int U_LEN = 640;
    /** The Welch t above which a difference counts as seen (the threshold dudect uses). */
    static final double T_SEEN = 4.5;
    private static final String[] CLASS = {"valid", "bit flipped in u (bytes 0-639)", "bit flipped in v (bytes 640-767)"};
    private static final HexFormat HEX = HexFormat.of();

    private final CardTiming ct;

    DecapsTiming(CardTiming ct) {
        this.ct = ct;
    }

    /** One ciphertext for the chosen key: its class (0 valid, 1 u, 2 v) and the key it must give. */
    record Vector(String name, byte[] c, byte[] k, int cls) {
    }

    /** The test key with the most ciphertexts in all three classes, and those ciphertexts. */
    static Map.Entry<byte[], List<Vector>> choose(Path vectors) throws Exception {
        Map<String, List<String[]>> byKey = new LinkedHashMap<>();
        for (String line : Files.readAllLines(vectors)) {
            String[] f = line.trim().split(" ");
            if (f.length == 5 && f[0].equals("decap")) {
                byKey.computeIfAbsent(f[2], x -> new ArrayList<>()).add(f);
            }
        }
        byte[] bestKey = null;
        List<Vector> best = null;
        int bestMin = 0;
        for (Map.Entry<String, List<String[]>> e : byKey.entrySet()) {
            byte[] dk = HEX.parseHex(e.getKey());
            if (dk.length != CardTiming.DK_LEN) {
                continue;
            }
            List<byte[]> valid = new ArrayList<>();
            List<String[]> modified = new ArrayList<>();
            List<Vector> out = new ArrayList<>();
            for (String[] f : e.getValue()) {
                byte[] c = HEX.parseHex(f[3]), k = HEX.parseHex(f[4]);
                if (c.length != CardTiming.CT_LEN) {
                    continue;
                }
                if (Arrays.equals(k, CardTiming.rejectionKey(dk, c))) {
                    modified.add(f);
                } else {
                    valid.add(c);
                    out.add(new Vector(f[1], c, k, 0));
                }
            }
            // A modified ciphertext's class is where it differs, by one bit,
            // from a valid one for the same key; others are left out.
            for (String[] f : modified) {
                byte[] c = HEX.parseHex(f[3]);
                int at = flippedByte(valid, c);
                if (at >= 0) {
                    out.add(new Vector(f[1], c, HEX.parseHex(f[4]), at < U_LEN ? 1 : 2));
                }
            }
            int[] n = new int[3];
            for (Vector v : out) {
                n[v.cls()]++;
            }
            int min = Math.min(n[0], Math.min(n[1], n[2]));
            if (min > bestMin) {
                bestMin = min;
                bestKey = dk;
                best = out;
            }
        }
        if (best == null) {
            throw new IllegalArgumentException("no test key in " + vectors + " with a valid ciphertext and one-bit"
                    + " changes of it in both the u and the v part (make-mlkem-vectors.py openssl-ct makes them)");
        }
        return Map.entry(bestKey, best);
    }

    /** The byte at which c differs, by exactly one bit, from one of the valid ciphertexts; -1 if none. */
    static int flippedByte(List<byte[]> valid, byte[] c) {
        for (byte[] v : valid) {
            int at = -1;
            int bits = 0;
            for (int i = 0; i < c.length && bits <= 1; i++) {
                int d = Integer.bitCount((v[i] ^ c[i]) & 0xFF);
                if (d > 0) {
                    bits += d;
                    at = i;
                }
            }
            if (bits == 1) {
                return at;
            }
        }
        return -1;
    }

    static double mean(List<Long> x) {
        double s = 0;
        for (long v : x) {
            s += v;
        }
        return s / x.size();
    }

    static double variance(List<Long> x) {
        double m = mean(x), s = 0;
        for (long v : x) {
            s += (v - m) * (v - m);
        }
        return s / (x.size() - 1);
    }

    /** Welch's t statistic for the difference of the means of a and b. */
    static double welchT(List<Long> a, List<Long> b) {
        return (mean(a) - mean(b)) / Math.sqrt(variance(a) / a.size() + variance(b) / b.size());
    }

    /** The difference of means at which Welch's t would reach T_SEEN, with these samples' spread and sizes. */
    static double smallestSeen(List<Long> a, List<Long> b) {
        return T_SEEN * Math.sqrt(variance(a) / a.size() + variance(b) / b.size());
    }

    /**
     * perClass decapsulations of each class; the raw times go to csv when it
     * is given. Returns Welch's t for u minus valid, v minus valid and v
     * minus u (NaN with one run per class).
     */
    double[] run(Path vectors, int perClass, Path csv) throws Exception {
        Map.Entry<byte[], List<Vector>> chosen = choose(vectors);
        List<List<Vector>> byClass = List.of(new ArrayList<>(), new ArrayList<>(), new ArrayList<>());
        for (Vector v : chosen.getValue()) {
            byClass.get(v.cls()).add(v);
        }
        for (int c = 0; c < 3; c++) {
            System.out.println("ciphertexts, " + CLASS[c] + ": " + byClass.get(c).size());
        }
        long[] tm = new long[2];
        ct.ok(ct.sendAll(0x20, chosen.getKey(), tm), "loading the test key");

        // One of each first, untimed: the first commands after a load can
        // be slower for reasons that have nothing to do with the ciphertext.
        boolean right = true;
        for (List<Vector> cls : byClass) {
            right &= decaps(cls.get(0), tm);
        }

        long seed = new SecureRandom().nextLong();
        List<Integer> order = new ArrayList<>();
        for (int c = 0; c < 3; c++) {
            order.addAll(Collections.nCopies(perClass, c));
        }
        Collections.shuffle(order, new Random(seed));
        System.out.printf("%d decapsulations in a shuffled order (seed %d); on the JCOP 4 card timed on"
                + " 2026-12-06, at 16.3 s each, about %.0f minutes%n", order.size(), seed, order.size() * 16.3 / 60);

        List<List<Long>> last = List.of(new ArrayList<>(), new ArrayList<>(), new ArrayList<>());
        List<List<Long>> all = List.of(new ArrayList<>(), new ArrayList<>(), new ArrayList<>());
        int[] next = new int[3];
        TreeSet<Integer> perms = new TreeSet<>();
        long start = System.nanoTime();
        try (PrintWriter out = csv == null ? null : new PrintWriter(Files.newBufferedWriter(csv))) {
            if (out != null) {
                out.println("run,class,ciphertext,last_command_ns,all_commands_ns,keccak_permutations");
            }
            for (int i = 0; i < order.size(); i++) {
                int c = order.get(i);
                List<Vector> cls = byClass.get(c);
                Vector v = cls.get(next[c]++ % cls.size());
                right &= decaps(v, tm);
                int perm = ct.report()[0];
                perms.add(perm);
                last.get(c).add(tm[1]);
                all.get(c).add(tm[0]);
                if (out != null) {
                    out.println(i + "," + c + "," + v.name() + "," + tm[1] + "," + tm[0] + "," + perm);
                }
                if ((i + 1) % 10 == 0 || i + 1 == order.size()) {
                    System.out.printf("     %d of %d, %.1f minutes%n", i + 1, order.size(),
                            (System.nanoTime() - start) / 60e9);
                }
            }
        }
        ct.check("every decapsulation gave its key: the encapsulated key for a valid ciphertext, J(z || c) for a"
                + " modified one", right, "");
        ct.check("the same number of Keccak-f permutations in every decapsulation", perms.size() == 1,
                "counts " + perms);
        System.out.println("Keccak-f permutations per decapsulation: " + perms);
        for (int c = 0; c < 3; c++) {
            System.out.println("last command, " + CLASS[c] + ": " + CardTiming.spread(last.get(c)));
        }
        for (int c = 0; c < 3; c++) {
            System.out.println("all commands, " + CLASS[c] + ": " + CardTiming.spread(all.get(c)));
        }
        double[] ts = {Double.NaN, Double.NaN, Double.NaN};
        if (perClass < 2) {
            System.out.println("one run per class: no comparison");
            return ts;
        }
        int[][] pairs = {{1, 0}, {2, 0}, {2, 1}};
        for (int i = 0; i < pairs.length; i++) {
            int[] p = pairs[i];
            List<Long> a = last.get(p[0]), b = last.get(p[1]);
            double t = welchT(a, b);
            ts[i] = t;
            String verdict = Math.abs(t) >= T_SEEN ? "a difference was seen"
                    : "no difference seen; one under " + CardTiming.ms(smallestSeen(a, b)) + " would not show at this run count";
            System.out.printf("%s minus %s, last command: means %s, medians %s, Welch t %.2f: %s%n",
                    CLASS[p[0]], CLASS[p[1]], CardTiming.ms(mean(a) - mean(b)),
                    CardTiming.ms(CardTiming.median(a) - CardTiming.median(b)), t, verdict);
        }
        System.out.println("A timing test through the reader: it can show a difference, not prove there is none."
                + " Power and electromagnetic side channels are not measured.");
        return ts;
    }

    private boolean decaps(Vector v, long[] tm) throws Exception {
        byte[] r = ct.sendAll(0x21, v.c(), tm);
        return CardTiming.sw(r) == 0x9000 && Arrays.equals(Arrays.copyOf(r, r.length - 2), v.k());
    }
}
