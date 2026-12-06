// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq;

import com.licel.jcardsim.base.Simulator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import javacard.framework.AID;

/**
 * The applet's ML-KEM-512 decapsulation in jCardSim, against vector files
 * made by make-mlkem-vectors.py (NIST's published FIPS 203 vectors, and
 * fresh keys from OpenSSL with their implicit-rejection cases), and its
 * arithmetic against exact formulas over every input. Test keys only; no
 * card involved.
 *
 *     java ... org.hidhop.pq.MlKemDeskTest vectors.txt [more.txt ...]
 */
public final class MlKemDeskTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final int Q = 3329;
    private static int failures;
    private static Simulator sim;

    private static void check(String name, boolean ok, String detail) {
        System.out.println((ok ? "ok   " : "FAIL ") + name + (ok ? "" : "  (" + detail + ")"));
        if (!ok) {
            failures++;
        }
    }

    /** One command; returns data followed by the two status bytes. */
    private static byte[] send(int ins, int p1, byte[] data, int off, int len) {
        byte[] apdu = new byte[5 + len];
        apdu[0] = (byte) 0x80;
        apdu[1] = (byte) ins;
        apdu[2] = (byte) p1;
        apdu[4] = (byte) len;
        System.arraycopy(data, off, apdu, 5, len);
        return sim.transmitCommand(apdu);
    }

    private static int sw(byte[] r) {
        return ((r[r.length - 2] & 0xFF) << 8) | (r[r.length - 1] & 0xFF);
    }

    /** Sends data over several commands, at most 255 bytes each; returns the last answer. */
    private static byte[] sendAll(int ins, byte[] data) {
        byte[] r = null;
        for (int off = 0; off < data.length; off += 255) {
            int len = Math.min(255, data.length - off);
            boolean last = off + len == data.length;
            r = send(ins, (off > 0 ? 0x02 : 0) | (last ? 0 : 0x01), data, off, len);
            if (!last && sw(r) != 0x9000) {
                return r;
            }
        }
        return r;
    }

    private static int[] report() {
        byte[] r = send(0x0F, 0, new byte[0], 0, 0);
        return new int[] {((r[0] & 0xFF) << 8) | (r[1] & 0xFF), ((r[2] & 0xFF) << 8) | (r[3] & 0xFF)};
    }

    private static void arithmetic() {
        boolean ok = true;
        for (int a = Short.MIN_VALUE; a <= Short.MAX_VALUE && ok; a++) {
            ok = MlKem512.canon((short) a) == Math.floorMod(a, Q);
        }
        check("canon gives the representative in [0, q) for every 16-bit input", ok, "");
        for (int d : new int[] {1, 4, 10}) {
            boolean c = true;
            for (int x = 0; x < Q && c; x++) {
                // round(2^d x / q) mod 2^d, with halves rounded up
                int want = (int) ((((long) x << (d + 1)) + Q) / (2L * Q)) & ((1 << d) - 1);
                int got = d == 1 ? MlKem512.compress1((short) x) : d == 4 ? MlKem512.compress4((short) x)
                        : MlKem512.compress10((short) x);
                c = got == want;
            }
            check("Compress_" + d + " matches round(2^d x / q) for every x in [0, q)", c, "");
            boolean dc = true;
            for (int y = 0; y < (1 << d) && dc; y++) {
                int want = (int) ((2L * Q * y + (1 << d)) / (1L << (d + 1)));
                dc = MlKem512.decompress(y, (short) d) == want;
            }
            check("Decompress_" + d + " matches round(q y / 2^d) for every y", dc, "");
        }
        Random rnd = new Random(203);
        boolean m = true;
        for (int i = 0; i < 1_000_000 && m; i++) {
            int a = rnd.nextInt(2 * Q * 32768 - 1) - (Q * 32768 - 1);
            int r = MlKem512.montRed(a);
            m = Math.abs(r) < Q && Math.floorMod((long) r * 65536 - a, Q) == 0;
        }
        check("Montgomery reduction: r * 2^16 = a mod q and |r| < q, a million inputs", m, "");
        boolean b = true;
        for (int a = Short.MIN_VALUE; a <= Short.MAX_VALUE && b; a++) {
            int r = MlKem512.barrett((short) a);
            b = Math.floorMod(r - a, Q) == 0 && r > -Q && r < Q;
        }
        check("Barrett reduction: r = a mod q, |r| < q, for every 16-bit input", b, "");
    }

    public static void main(String[] args) throws Exception {
        arithmetic();
        sim = new Simulator();
        AID aid = new AID(new byte[] {(byte) 0xF0, 0x48, 0x48, 0x50, 0x51, 0x44, 0x01}, (short) 0, (byte) 7);
        sim.installApplet(aid, PqDeskApplet.class);
        sim.selectApplet(aid);

        byte[] ct0 = new byte[MlKem512.CT_LEN];
        check("decapsulation before any key is loaded is refused", sw(sendAll(0x21, ct0)) == 0x6985, "");

        int decaps = 0, keychecks = 0, minPerm = Integer.MAX_VALUE, maxPerm = 0;
        long nanos = 0;
        for (String file : args) {
            List<String> lines = Files.readAllLines(Path.of(file));
            for (String line : lines) {
                String[] f = line.trim().split(" ");
                if (f[0].equals("decap")) {
                    byte[] dk = HEX.parseHex(f[2]), c = HEX.parseHex(f[3]), k = HEX.parseHex(f[4]);
                    int s = sw(sendAll(0x20, dk));
                    long t0 = System.nanoTime();
                    byte[] r = sendAll(0x21, c);
                    nanos += System.nanoTime() - t0;
                    byte[] got = Arrays.copyOf(r, r.length - 2);
                    boolean ok = s == 0x9000 && sw(r) == 0x9000 && Arrays.equals(got, k);
                    check("decapsulation " + f[1], ok, "load " + Integer.toHexString(s) + ", got " + HEX.formatHex(got)
                            + ", want " + HEX.formatHex(k));
                    int perm = report()[0];
                    minPerm = Math.min(minPerm, perm);
                    maxPerm = Math.max(maxPerm, perm);
                    decaps++;
                } else if (f[0].equals("keycheck")) {
                    boolean accept = f[3].equals("1");
                    int s = sw(sendAll(0x20, HEX.parseHex(f[2])));
                    check("key check " + f[1] + (accept ? " (accepted)" : " (refused)"),
                            accept ? s == 0x9000 : s == 0x6A80, Integer.toHexString(s));
                    keychecks++;
                }
            }
        }
        check("vectors were read", decaps > 0, "pass one or more files from make-mlkem-vectors.py");
        byte[] shortKey = new byte[100];
        check("a key of the wrong length is refused", sw(sendAll(0x20, shortKey)) == 0x6700, "");
        check("after a refused key, decapsulation is refused", sw(sendAll(0x21, ct0)) == 0x6985, "");
        byte[] longCt = new byte[MlKem512.CT_LEN + 1];
        check("a ciphertext of the wrong length is refused", sw(sendAll(0x21, longCt)) == 0x6700, "");

        int[] rep = report();
        System.out.println();
        System.out.println("decapsulations: " + decaps + ", key checks: " + keychecks);
        System.out.println("Keccak-f permutations per decapsulation: " + minPerm + " to " + maxPerm);
        System.out.println("transient bytes allocated by the applet: " + rep[1]);
        System.out.printf("jCardSim time per decapsulation on this computer: %.1f ms (not a card figure)%n",
                decaps > 0 ? nanos / 1e6 / decaps : 0.0);
        System.out.println("failures: " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }
}
