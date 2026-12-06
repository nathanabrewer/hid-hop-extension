// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq.host;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;

/**
 * Times the post-quantum desk applet: on a card on a PC/SC reader, or in
 * jCardSim for a desk run of this program itself.
 *
 *     CardTiming --sim vectors.txt [--reps k] [--perm-reps k] [--skip-rsa]
 *     CardTiming --reader <part of the reader's name> vectors.txt [--reps k] [--perm-reps k] [--skip-rsa]
 *
 * --reps: runs of each decapsulation, key generation and signature (default
 * 3); --perm-reps: runs of each permutation and SHA-256 command (default:
 * --reps); --skip-rsa: leave out RSA-2048, whose key generation can take a
 * card a long time. After ML-KEM it tests the card's own cryptography (see
 * CardCapabilities).
 *     CardTiming --list
 *     CardTiming (--sim | --reader <part of the reader's name>) vectors.txt --ct <runs per class> [--ct-csv file]
 *
 * --ct: only the constant-time runs of ML-KEM-512 decapsulation (see
 * DecapsTiming), for one key and many ciphertexts, as
 * make-mlkem-vectors.py openssl-ct makes them; --ct-csv writes every run's
 * times to a file.
 *
 * vectors.txt is a file made by make-mlkem-vectors.py; its first valid
 * decapsulation gives the test key and ciphertext. All keys are test keys.
 *
 * It talks only to the applet: it selects the applet's AID and sends the
 * applet's own commands, and refuses to send anything else. It never
 * authenticates to the card manager, installs, deletes or changes a key.
 * The only things it writes on the card are the applet's own test key and
 * ciphertext buffers, and the keys the applet makes on the card or loads
 * (invented) for known-answer tests.
 */
public final class CardTiming {
    static final byte[] APPLET_AID = HexFormat.of().parseHex("F0484944484F50505101");
    private static final byte[] APPLET_INS = {0x01, 0x02, 0x03, 0x04, 0x0F, 0x10, 0x20, 0x21,
        0x30, 0x31, 0x40, 0x41, 0x42, 0x43, 0x44, 0x58, 0x59, 0x5A, 0x60};
    private static final HexFormat HEX = HexFormat.of();
    static final int DK_LEN = 1632;
    static final int CT_LEN = 768;
    // Data per command: with the header and Le, 246 bytes, within the
    // 261-byte APDU buffer common on cards and in the desk simulator.
    static final int CHUNK = 240;

    private final Transport t;
    private boolean selected;
    private int failures;

    CardTiming(Transport t) {
        this.t = t;
    }

    /** The only commands this program sends: SELECT of the applet, then the applet's own (CLA 0x80). */
    private static boolean allowed(byte[] a, boolean selected) {
        if (a.length == 5 + APPLET_AID.length && a[0] == 0x00 && a[1] == (byte) 0xA4 && a[2] == 0x04
                && a[3] == 0x00 && a[4] == APPLET_AID.length
                && Arrays.equals(Arrays.copyOfRange(a, 5, a.length), APPLET_AID)) {
            return true;
        }
        if (!selected || a.length < 4 || a[0] != (byte) 0x80) {
            return false;
        }
        for (byte ins : APPLET_INS) {
            if (a[1] == ins) {
                return true;
            }
        }
        return false;
    }

    byte[] send(byte[] apdu) throws Exception {
        if (!allowed(apdu, selected)) {
            throw new IllegalStateException("refusing to send " + HEX.formatHex(apdu, 0, Math.min(5, apdu.length)));
        }
        return t.transmit(apdu);
    }

    static int sw(byte[] r) {
        return ((r[r.length - 2] & 0xFF) << 8) | (r[r.length - 1] & 0xFF);
    }

    /** A short command; one with data also carries Le = 00 (ISO 7816-4 case 4), so the card may answer. */
    static byte[] apdu(int ins, int p1, int p2, byte[] data, int off, int len) {
        byte[] a = new byte[5 + len + (len > 0 ? 1 : 0)];
        a[0] = (byte) 0x80;
        a[1] = (byte) ins;
        a[2] = (byte) p1;
        a[3] = (byte) p2;
        a[4] = (byte) len;
        System.arraycopy(data, off, a, 5, len);
        return a;
    }

    byte[] ok(byte[] r, String what) {
        if (sw(r) != 0x9000) {
            throw new IllegalStateException(what + ": status " + String.format("%04X", sw(r)));
        }
        return Arrays.copyOf(r, r.length - 2);
    }

    void check(String name, boolean good, String detail) {
        System.out.println((good ? "ok   " : "FAIL ") + name + (good ? "" : "  (" + detail + ")"));
        if (!good) {
            failures++;
        }
    }

    /** Sends data over several commands; returns the last response and, in times[0..1], the time of all and of the last. */
    byte[] sendAll(int ins, byte[] data, long[] times) throws Exception {
        byte[] r = null;
        long start = System.nanoTime();
        long lastStart = start;
        for (int off = 0; off < data.length; off += CHUNK) {
            int len = Math.min(CHUNK, data.length - off);
            boolean last = off + len == data.length;
            byte[] a = apdu(ins, (off > 0 ? 0x02 : 0) | (last ? 0 : 0x01), 0, data, off, len);
            lastStart = System.nanoTime();
            r = send(a);
            if (!last && sw(r) != 0x9000) {
                break;
            }
        }
        long end = System.nanoTime();
        if (times != null) {
            times[0] = end - start;
            times[1] = end - lastStart;
        }
        return r;
    }

    int[] report() throws Exception {
        byte[] r = ok(send(apdu(0x0F, 0, 0, new byte[0], 0, 0)), "report");
        if (r.length != 17) {
            throw new IllegalStateException("report of " + r.length + " bytes; expected 17");
        }
        int[] v = new int[9];
        v[0] = u16(r, 0);
        v[1] = u16(r, 2);
        v[2] = r[4];
        for (int i = 0; i < 6; i++) {
            v[3 + i] = u16(r, 5 + 2 * i);
        }
        return v;
    }

    private static int u16(byte[] b, int o) {
        return ((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF);
    }

    private static String mem(int v) {
        return v >= 32767 ? "32,767 or more" : String.format("%,d", v);
    }

    static String ms(double nanos) {
        return String.format("%.3f ms", nanos / 1e6);
    }

    static double median(List<Long> x) {
        List<Long> s = new ArrayList<>(x);
        s.sort(null);
        int n = s.size();
        return n % 2 == 1 ? s.get(n / 2) : (s.get(n / 2 - 1) + s.get(n / 2)) / 2.0;
    }

    /** The value at or below which `q` of the runs fall (nearest rank). */
    private static double quantile(List<? extends Number> x, double q) {
        List<Double> s = new ArrayList<>();
        for (Number v : x) {
            s.add(v.doubleValue());
        }
        s.sort(null);
        return s.get(Math.max(0, (int) Math.ceil(q * s.size()) - 1));
    }

    static String spread(List<? extends Number> x) {
        return "min " + ms(quantile(x, 0)) + ", median " + ms(quantile(x, 0.5)) + ", p95 " + ms(quantile(x, 0.95))
                + ", max " + ms(quantile(x, 1)) + " (" + x.size() + " runs)";
    }

    /** SHAKE256(data, 32) from Python's hashlib: an implementation independent of the applet's. */
    private static byte[] shake256(byte[] data) throws Exception {
        Process py = new ProcessBuilder("python3", "-I", "-c",
                "import hashlib,sys; print(hashlib.shake_256(bytes.fromhex(sys.stdin.read().strip())).hexdigest(32))")
                .start();
        py.getOutputStream().write(HEX.formatHex(data).getBytes(StandardCharsets.US_ASCII));
        py.getOutputStream().close();
        String out = new String(py.getInputStream().readAllBytes(), StandardCharsets.US_ASCII).trim();
        if (py.waitFor() != 0) {
            throw new IllegalStateException("python3 hashlib failed");
        }
        return HEX.parseHex(out);
    }

    static byte[] rejectionKey(byte[] dk, byte[] c) throws Exception {
        byte[] in = new byte[32 + c.length];
        System.arraycopy(dk, DK_LEN - 32, in, 0, 32);
        System.arraycopy(c, 0, in, 32, c.length);
        return shake256(in);
    }

    /** The guard refuses the card manager's commands, before and after the applet is selected. */
    private void checkGuard() {
        HexFormat h = HexFormat.of();
        String[] refused = {
            "00A4040008A000000151000000",           // SELECT of the card manager (ISD)
            "00A4040000",                           // SELECT of the default application
            "8050000008" + "0000000000000000",      // INITIALIZE UPDATE
            "84820000100000000000000000000000000000000000", // EXTERNAL AUTHENTICATE
            "80E60C0000",                           // INSTALL
            "80E4000000",                           // DELETE
            "80F2400000",                           // GET STATUS
            "80D8000000",                           // PUT KEY
            "80F0000000",                           // SET STATUS
            "00CA006600",                           // GET DATA
        };
        boolean all = true;
        for (String a : refused) {
            all &= !allowed(h.parseHex(a), false) && !allowed(h.parseHex(a), true);
        }
        all &= !allowed(apdu(0x0F, 0, 0, new byte[0], 0, 0), false);   // the applet's commands only after its SELECT
        check("the guard refuses card-manager commands, and the applet's own before its SELECT", all, "");
    }

    /** Least-squares slope of y against x over the points {x, y}. */
    static double slope(List<double[]> points) {
        double mx = 0, my = 0;
        for (double[] p : points) {
            mx += p[0];
            my += p[1];
        }
        mx /= points.size();
        my /= points.size();
        double sxy = 0, sxx = 0;
        for (double[] p : points) {
            sxy += (p[0] - mx) * (p[1] - my);
            sxx += (p[0] - mx) * (p[0] - mx);
        }
        return sxy / sxx;
    }

    interface Step {
        void run() throws Exception;
    }

    private final List<String> stopped = new ArrayList<>();
    private int maxPerm = 16;

    /**
     * Runs one test. A refusal or an error ends that test only: it is
     * reported with its status word, counted as a failure, and the run goes
     * on, so one thing the card can't do doesn't hide the rest.
     */
    void section(String name, Step step) {
        try {
            step.run();
        } catch (Exception e) {
            failures++;
            stopped.add(name + ": " + e.getMessage());
            System.out.println("STOPPED " + name + ": " + e.getMessage() + " (the run goes on with the next test)");
        }
    }

    private void runAll(Path vectors, int reps, int permReps, boolean skipRsa) throws Exception {
        runHashesAndKem(vectors, reps, permReps);
        new CardCapabilities(this).run(reps, permReps, skipRsa);
        section("free memory at the end", () -> {
            int[] rep = report();
            System.out.println();
            System.out.println("free at the end: transient reset " + mem(rep[6]) + ", transient deselect " + mem(rep[7])
                    + ", persistent " + mem(rep[8]) + "; transient bytes this applet allocated: " + rep[1]);
        });
        System.out.println(stopped.isEmpty() ? "tests stopped early: none" : "tests stopped early: " + String.join("; ", stopped));
    }

    /** Checks the guard, selects the applet and prints its memory report, which it returns. */
    private int[] open() throws Exception {
        System.out.println("target: " + t.describe());
        checkGuard();
        byte[] sel = new byte[5 + APPLET_AID.length];
        sel[1] = (byte) 0xA4;
        sel[2] = 0x04;
        sel[4] = (byte) APPLET_AID.length;
        System.arraycopy(APPLET_AID, 0, sel, 5, APPLET_AID.length);
        ok(send(sel), "SELECT of the applet " + HEX.formatHex(APPLET_AID));
        selected = true;

        int[] rep = report();
        System.out.println("transient bytes allocated by the applet: " + rep[1]);
        System.out.println("ML-KEM-512: " + (rep[2] == 1 ? "available" : "not available (its work space didn't fit)"));
        System.out.println("free at install, before the applet allocated: transient reset " + mem(rep[3])
                + ", transient deselect " + mem(rep[4]) + ", persistent " + mem(rep[5]));
        System.out.println("free now: transient reset " + mem(rep[6]) + ", transient deselect " + mem(rep[7])
                + ", persistent " + mem(rep[8]));
        return rep;
    }

    /** The constant-time runs alone; returns DecapsTiming's t values (NaN if the runs stopped). */
    double[] runConstantTime(Path vectors, int perClass, Path csv) throws Exception {
        int[] rep = open();
        double[][] ts = {{Double.NaN, Double.NaN, Double.NaN}};
        section("ML-KEM-512 constant-time runs", () -> {
            if (rep[2] != 1) {
                throw new IllegalStateException("ML-KEM-512 is not available on this install");
            }
            ts[0] = new DecapsTiming(this).run(vectors, perClass, csv);
        });
        System.out.println(stopped.isEmpty() ? "tests stopped early: none" : "tests stopped early: " + String.join("; ", stopped));
        return ts[0];
    }

    int failures() {
        return failures;
    }

    private void runHashesAndKem(Path vectors, int reps, int permReps) throws Exception {
        int[] rep = open();

        // The hash agrees with an independent implementation before anything is timed.
        section("SHA3-256 check", () -> {
            byte[] msg = new byte[200];
            new Random(9421).nextBytes(msg);
            byte[] got = ok(send(apdu(0x01, 0, 0, msg, 0, msg.length)), "SHA3-256");
            check("SHA3-256 of 200 bytes matches the JDK", Arrays.equals(got, MessageDigest.getInstance("SHA3-256").digest(msg)),
                    HEX.formatHex(got));

        });

        // Per-permutation time: the slope of command time against the number of permutations.
        section("Keccak-f timing", () -> {
            ok(send(apdu(0x10, 1, 0, new byte[0], 0, 0)), "warm-up");
            // Kept short by default (16 permutations, about 2 s at the 0.14 s
            // another project measured): some contactless readers give up on a
            // command after about 5 s. --max-perm raises it on a reader that
            // waits.
            int[] counts = {1, Math.max(2, maxPerm / 4), maxPerm};
            List<double[]> points = new ArrayList<>();
            List<Long> ones = new ArrayList<>(), longest = new ArrayList<>();
            for (int n : counts) {
                List<Long> times = n == 1 ? ones : n == maxPerm ? longest : new ArrayList<>();
                for (int i = 0; i < permReps; i++) {
                    long s = System.nanoTime();
                    ok(send(apdu(0x10, n, 0, new byte[0], 0, 0)), "permutations");
                    long d = System.nanoTime() - s;
                    times.add(d);
                    points.add(new double[] {n, d});
                }
                int counted = report()[0];
                check("INS 0x10 with P1 = " + n + " ran " + n + " permutations (the applet's count)", counted == n,
                        "count " + counted);
                System.out.println("     P1 = " + n + ": " + spread(times));
            }
            double slope = slope(points);
            double mx = 0, my = 0;
            for (double[] p : points) {
                mx += p[0] / points.size();
                my += p[1] / points.size();
            }
            System.out.println("one Keccak-f[1600] permutation: " + ms(slope) + " (least-squares slope over "
                    + points.size() + " commands); command overhead: " + ms(my - slope * mx));
            // The spread per permutation: each longest command, less the
            // median 1-permutation command (the command's own overhead), over 63.
            double base = median(ones);
            List<Double> per = new ArrayList<>();
            for (long d : longest) {
                per.add((d - base) / (maxPerm - 1.0));
            }
            System.out.println("one Keccak-f[1600] permutation, per " + maxPerm + "-permutation command: " + spread(per));
        });

        section("ML-KEM-512", () -> {
            if (rep[2] != 1) {
                System.out.println("ML-KEM-512 not timed: not available on this install");
                return;
            }
            byte[] dk = null, c = null, k = null;
            for (String line : Files.readAllLines(vectors)) {
                String[] f = line.trim().split(" ");
                if (f[0].equals("decap")) {
                    byte[] d = HEX.parseHex(f[2]), cc = HEX.parseHex(f[3]), kk = HEX.parseHex(f[4]);
                    if (!Arrays.equals(kk, rejectionKey(d, cc))) {
                        dk = d;
                        c = cc;
                        k = kk;
                        System.out.println("test key and ciphertext: " + f[1]);
                        break;
                    }
                }
            }
            if (dk == null || dk.length != DK_LEN || c.length != CT_LEN) {
                throw new IllegalArgumentException("no valid ML-KEM-512 decapsulation in " + vectors);
            }
            byte[] bad = c.clone();
            bad[0] ^= 0x01;
            byte[] kBad = rejectionKey(dk, bad);

            long[] tm = new long[2];
            ok(sendAll(0x20, dk, tm), "loading the test key");
            System.out.println("loading the test key (with FIPS 203's hash check): " + ms(tm[0]) + " in all, "
                    + ms(tm[1]) + " for the last command; permutations " + report()[0]);

            List<Long> validAll = new ArrayList<>(), validLast = new ArrayList<>();
            List<Long> badAll = new ArrayList<>(), badLast = new ArrayList<>();
            boolean validOk = true, badOk = true;
            int perm = 0;
            for (int i = 0; i < reps; i++) {
                // Interleaved, so a drift in the reader or the card's clock affects both alike.
                byte[] r = sendAll(0x21, c, tm);
                validOk &= sw(r) == 0x9000 && Arrays.equals(Arrays.copyOf(r, r.length - 2), k);
                validAll.add(tm[0]);
                validLast.add(tm[1]);
                perm = report()[0];
                r = sendAll(0x21, bad, tm);
                badOk &= sw(r) == 0x9000 && Arrays.equals(Arrays.copyOf(r, r.length - 2), kBad);
                badAll.add(tm[0]);
                badLast.add(tm[1]);
            }
            check("decapsulation gives the test vector's key, every time", validOk, "");
            check("a ciphertext with one bit flipped gives the implicit-rejection key J(z || c), every time", badOk, "");
            System.out.println("Keccak-f permutations per decapsulation: " + perm);
            System.out.println("decapsulation, valid ciphertext, last command (the computation): " + spread(validLast));
            System.out.println("decapsulation, modified ciphertext, last command: " + spread(badLast));
            System.out.println("decapsulation, valid ciphertext, all four commands: " + spread(validAll));
            System.out.println("decapsulation, modified ciphertext, all four commands: " + spread(badAll));
            double diff = median(badLast) - median(validLast);
            System.out.printf("modified minus valid, medians of the last command: %s (%.2f%% of the valid median)%n",
                    ms(diff), 100.0 * diff / median(validLast));
        });
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("--list")) {
            System.out.println("readers: " + PcscTransport.names());
            return;
        }
        int reps = 3;
        int permReps = -1;
        int maxPermArg = 16;
        boolean skipRsa = false;
        int ctRuns = 0;
        Path ctCsv = null;
        String reader = null;
        boolean sim = false;
        Path vectors = null;
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--sim")) {
                sim = true;
            } else if (args[i].equals("--reader") && i + 1 < args.length) {
                reader = args[++i];
            } else if (args[i].equals("--reps") && i + 1 < args.length) {
                reps = Integer.parseInt(args[++i]);
            } else if (args[i].equals("--max-perm") && i + 1 < args.length) {
                maxPermArg = Integer.parseInt(args[++i]);
            } else if (args[i].equals("--perm-reps") && i + 1 < args.length) {
                permReps = Integer.parseInt(args[++i]);
            } else if (args[i].equals("--skip-rsa")) {
                skipRsa = true;
            } else if (args[i].equals("--ct") && i + 1 < args.length) {
                ctRuns = Integer.parseInt(args[++i]);
                if (ctRuns < 1) {
                    vectors = null;
                    break;
                }
            } else if (args[i].equals("--ct-csv") && i + 1 < args.length) {
                ctCsv = Path.of(args[++i]);
            } else {
                vectors = Path.of(args[i]);
            }
        }
        if (sim == (reader != null) || vectors == null || reps < 1 || maxPermArg < 2 || maxPermArg > 255
                || (ctCsv != null && ctRuns == 0)) {
            System.err.println("usage: CardTiming (--sim | --reader <part of name>) vectors.txt [--reps k] [--perm-reps k] [--max-perm n] [--skip-rsa]"
                    + " | (--sim | --reader <part of name>) vectors.txt --ct <runs per class> [--ct-csv file] | --list");
            System.exit(2);
        }
        CardTiming ct;
        try (Transport t = sim ? new SimTransport(APPLET_AID) : new PcscTransport(reader)) {
            ct = new CardTiming(t);
            ct.maxPerm = maxPermArg;
            if (ctRuns > 0) {
                ct.runConstantTime(vectors, ctRuns, ctCsv);
            } else {
                ct.runAll(vectors, reps, permReps > 0 ? permReps : reps, skipRsa);
            }
        }
        System.out.println("failures: " + ct.failures);
        System.exit(ct.failures == 0 ? 0 : 1);
    }
}
