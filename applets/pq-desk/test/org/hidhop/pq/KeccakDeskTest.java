// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq;

import com.licel.jcardsim.base.Simulator;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import javacard.framework.AID;

/**
 * The applet's SHA3-256, SHA3-512, SHAKE128 and SHAKE256 against independent
 * implementations, in jCardSim: the JDK for SHA-3 and Python's hashlib for
 * SHAKE. Inputs cross every rate boundary and span several commands.
 * Invented inputs only; no card involved.
 */
public final class KeccakDeskTest {
    private static final HexFormat HEX = HexFormat.of();
    private static int failures;
    private static Simulator sim;

    private static void check(String name, boolean ok, String detail) {
        System.out.println((ok ? "ok   " : "FAIL ") + name + (ok ? "" : "  (" + detail + ")"));
        if (!ok) {
            failures++;
        }
    }

    private static byte[] send(int ins, int p1, int p2, byte[] data, int off, int len) {
        byte[] apdu = new byte[5 + len];
        apdu[0] = (byte) 0x80;
        apdu[1] = (byte) ins;
        apdu[2] = (byte) p1;
        apdu[3] = (byte) p2;
        apdu[4] = (byte) len;
        System.arraycopy(data, off, apdu, 5, len);
        byte[] r = sim.transmitCommand(apdu);
        int sw = ((r[r.length - 2] & 0xFF) << 8) | (r[r.length - 1] & 0xFF);
        if (sw != 0x9000) {
            throw new IllegalStateException(String.format("status %04X", sw));
        }
        return Arrays.copyOf(r, r.length - 2);
    }

    /** Sends data in pieces of at most `piece` bytes, as one hash. */
    private static byte[] hash(int ins, int outLen, byte[] data, int piece) {
        int off = 0;
        byte[] out = null;
        do {
            int len = Math.min(piece, data.length - off);
            boolean last = off + len == data.length;
            int p1 = (off > 0 ? 0x02 : 0) | (last ? 0 : 0x01);
            out = send(ins, p1, outLen, data, off, len);
            off += len;
        } while (off < data.length);
        return out;
    }

    private static List<String> pythonShake(List<String[]> asks) throws Exception {
        Process py = new ProcessBuilder("python3", "-I", "-c",
            "import hashlib,sys\n"
            + "for line in sys.stdin:\n"
            + "    kind, n, data = line.split()\n"
            + "    h = hashlib.shake_128 if kind == '128' else hashlib.shake_256\n"
            + "    print(h(bytes.fromhex(data if data != '-' else '')).hexdigest(int(n)))\n").start();
        try (OutputStreamWriter w = new OutputStreamWriter(py.getOutputStream(), StandardCharsets.US_ASCII)) {
            for (String[] a : asks) {
                w.write(a[0] + " " + a[1] + " " + (a[2].isEmpty() ? "-" : a[2]) + "\n");
            }
        }
        List<String> out = new ArrayList<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(py.getInputStream(), StandardCharsets.US_ASCII))) {
            for (String line; (line = r.readLine()) != null; ) {
                out.add(line.trim());
            }
        }
        if (py.waitFor() != 0 || out.size() != asks.size()) {
            throw new IllegalStateException("python3 hashlib did not answer every case");
        }
        return out;
    }

    public static void main(String[] args) throws Exception {
        sim = new Simulator();
        AID aid = new AID(HEX.parseHex("F0484944484F50505101"), (short) 0, (byte) 10);
        sim.installApplet(aid, PqDeskApplet.class);
        sim.selectApplet(aid);

        Random rnd = new Random(20261205L);
        int[] lengths = {0, 1, 71, 72, 73, 135, 136, 137, 167, 168, 169, 200, 255, 300, 1000};
        MessageDigest sha256 = MessageDigest.getInstance("SHA3-256");
        MessageDigest sha512 = MessageDigest.getInstance("SHA3-512");
        boolean all256 = true, all512 = true;
        for (int n : lengths) {
            byte[] data = new byte[n];
            rnd.nextBytes(data);
            for (int piece : new int[] {255, 100, 7}) {
                byte[] a = hash(0x01, 0, data, piece);
                byte[] b = hash(0x02, 0, data, piece);
                all256 &= Arrays.equals(a, sha256.digest(data));
                all512 &= Arrays.equals(b, sha512.digest(data));
            }
        }
        check("SHA3-256 matches the JDK for 15 lengths across rate edges, in pieces of 255, 100 and 7", all256, "");
        check("SHA3-512 matches the JDK for the same inputs", all512, "");

        List<String[]> asks = new ArrayList<>();
        List<String> got = new ArrayList<>();
        int[] outs = {1, 32, 136, 168, 169, 255};
        for (int n : lengths) {
            byte[] data = new byte[n];
            rnd.nextBytes(data);
            for (int out : outs) {
                for (String kind : new String[] {"128", "256"}) {
                    asks.add(new String[] {kind, Integer.toString(out), HEX.formatHex(data)});
                    got.add(HEX.formatHex(hash(kind.equals("128") ? 0x03 : 0x04, out, data, 100)));
                }
            }
        }
        List<String> want = pythonShake(asks);
        int bad = 0;
        for (int i = 0; i < want.size(); i++) {
            if (!want.get(i).equals(got.get(i))) {
                bad++;
            }
        }
        check("SHAKE128 and SHAKE256 match hashlib for " + want.size() + " cases (outputs up to 255 bytes)", bad == 0, bad + " differ");

        // Cost: the permutation counts ML-KEM's hashing would pay, as the card counts them.
        hash(0x02, 0, new byte[64], 255);
        int[] rep = toInts(send(0x0F, 0, 0, new byte[0], 0, 0));
        check("SHA3-512 of 64 bytes (ML-KEM's G) runs 1 permutation", rep[0] == 1, "ran " + rep[0]);
        hash(0x04, 32, new byte[800], 255);
        rep = toInts(send(0x0F, 0, 0, new byte[0], 0, 0));
        check("SHAKE256 of 800 bytes (ML-KEM-512's J) runs 6 permutations", rep[0] == 6, "ran " + rep[0]);
        check("transient memory: 1,592 bytes (Keccak state 200 and counters 10, ML-KEM work space 1,280"
                + " and small values 100, the applet's receive counter 2)", rep[1] == 1592, rep[1] + " bytes");

        System.out.println("failures: " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }

    private static int[] toInts(byte[] r) {
        return new int[] {((r[0] & 0xFF) << 8) | (r[1] & 0xFF), ((r[2] & 0xFF) << 8) | (r[3] & 0xFF)};
    }
}
