// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms.host;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * The card sitting for the LMS signer applet (SITTING.md), on a card on a
 * PC/SC reader, or at the desk in jCardSim:
 *
 *     LmsCardRun (--reader <part of the reader's name> | --sim) [--ledger file] [--chunk n]
 *                <step> [+ <step> ...]
 *
 * Steps, run in order in one session with the card:
 *   status                     everything 0x78 reports
 *   keygen [--replace] [--leaves k]
 *                              0x70, then 0x71 steps of k leaves (default 2), timed by kind of step
 *   sign <n> [--p256]          n signatures over invented messages of 32, 2,000, 0, 1, 240 and 241
 *                              bytes in turn, timed; every one checked here (its index against what
 *                              0x73 answered, and its P-256 signature if asked)
 *   refusals                   a second 0x75; 0x76 past the end; 0x71 with no tree owed; a re-select
 *                              and a select on a second logical channel mid-session; 0x77 after a
 *                              session without P-256 and after an abandoned one; 0x73 while a tree
 *                              is owed
 *   pulls <phase> <n>          runs one kind of command over and over while the card is pulled by
 *                              hand n times: begin (bursts of 0x73), finish (whole signatures),
 *                              tree (0x71 leaf steps), root (0x71 root-signing steps), keygen (0x70
 *                              over a key); after each pull it waits for the card, selects the
 *                              applet again and checks what the card says against what it was
 *                              doing
 *   drawpull                   the step that draws a bottom tree's values, then a pull right after
 *                              it (the step itself is too short to pull during by hand)
 *   check                      the whole ledger: every signature checked again, no (tree, leaf)
 *                              twice for a key, one top signature and bottom key per top leaf,
 *                              next never down
 *
 * The ledger (a text file, appended to) keeps every released signature with
 * its key and message, and every value of next the card reported, across
 * pulls, keys and runs; Bouncy Castle's check (BcCrossCheck) reads the same
 * file.
 *
 * It talks only to the applet: it selects the applet's AID and sends the
 * applet's own commands (CLA 80, INS 70 to 78), plus, for the one refusal
 * that needs it, MANAGE CHANNEL to open and close one logical channel and a
 * SELECT of the same applet on it. It refuses to send anything else, so it
 * never authenticates to the card manager, installs, deletes or locks
 * anything; the only state it changes is the applet's own test key.
 * Messages are invented.
 */
public final class LmsCardRun {
    static final byte[] AID = HexFormat.of().parseHex("F0484944484F504C4D01");
    private static final HexFormat HEX = HexFormat.of();
    private static final int OK = 0x9000, ORDER = 0x6985, WRONG_P1P2 = 0x6B00;
    private static final long WAIT_MS = 120_000;
    private static final int[] LENGTHS = {32, 2000, 0, 1, 240, 241};

    private final Transport t;
    private final PrintWriter ledger;
    private int chunk = 240;
    private boolean selected;
    private int failures;
    private int messages;
    private String lastCommand = "";
    private int lastNext = Integer.MIN_VALUE;
    private Status lastStatus;
    private int beginsSinceStatus;
    private byte[] knownKey;
    private final List<String> notes = new ArrayList<>();

    LmsCardRun(Transport t, PrintWriter ledger) {
        this.t = t;
        this.ledger = ledger;
    }

    // ---------------------------------------------------------------- transport

    private static boolean selectOfApplet(byte[] a) {
        return a.length == 5 + AID.length && a[0] >= 0x00 && a[0] <= 0x03 && a[1] == (byte) 0xA4 && a[2] == 0x04
                && a[3] == 0x00 && a[4] == AID.length && Arrays.equals(Arrays.copyOfRange(a, 5, a.length), AID);
    }

    /**
     * The only commands this program sends: SELECT of the applet (on the
     * basic channel, or on channel 1 to 3 for the second-channel refusal),
     * MANAGE CHANNEL to open one channel and to close channel 1 to 3, and
     * the applet's own commands once it is selected.
     */
    static boolean allowed(byte[] a, boolean selected) {
        if (selectOfApplet(a)) {
            return true;
        }
        if (Arrays.equals(a, new byte[] {0x00, 0x70, 0x00, 0x00, 0x01})) {
            return true;
        }
        if (a.length == 4 && a[0] == 0x00 && a[1] == 0x70 && a[2] == (byte) 0x80 && a[3] >= 1 && a[3] <= 3) {
            return true;
        }
        return selected && a.length >= 4 && a[0] == (byte) 0x80 && a[1] >= 0x70 && a[1] <= 0x78;
    }

    byte[] send(byte[] apdu) throws Exception {
        if (!allowed(apdu, selected)) {
            throw new IllegalStateException("refusing to send " + HEX.formatHex(apdu, 0, Math.min(5, apdu.length)));
        }
        lastCommand = String.format("%02X", apdu[1]);
        if (apdu[0] == (byte) 0x80 && apdu[1] == 0x73) {
            beginsSinceStatus++;
        }
        return t.transmit(apdu);
    }

    static byte[] selectCommand(int channel) {
        byte[] a = new byte[5 + AID.length];
        a[0] = (byte) channel;
        a[1] = (byte) 0xA4;
        a[2] = 0x04;
        a[4] = (byte) AID.length;
        System.arraycopy(AID, 0, a, 5, AID.length);
        return a;
    }

    void select() throws Exception {
        selected = false;
        byte[] r = send(selectCommand(0));
        if (sw(r) != OK) {
            throw new IllegalStateException(String.format("the applet isn't on this card (SELECT: %04X)", sw(r)));
        }
        selected = true;
    }

    static int sw(byte[] r) {
        return ((r[r.length - 2] & 0xFF) << 8) | (r[r.length - 1] & 0xFF);
    }

    static String hex4(int sw) {
        return String.format("%04X", sw);
    }

    /** A command: with data and no answer (case 3), or with no data and Le (case 2). */
    static byte[] apdu(int ins, int p1, int p2, byte[] data, int le) {
        if (data == null) {
            return new byte[] {(byte) 0x80, (byte) ins, (byte) p1, (byte) p2, (byte) le};
        }
        byte[] a = new byte[5 + data.length];
        a[0] = (byte) 0x80;
        a[1] = (byte) ins;
        a[2] = (byte) p1;
        a[3] = (byte) p2;
        a[4] = (byte) data.length;
        System.arraycopy(data, 0, a, 5, data.length);
        return a;
    }

    int swOf(int ins, int p1, int p2, byte[] data, int le) throws Exception {
        return sw(send(apdu(ins, p1, p2, data, le)));
    }

    byte[] ok(int ins, int p1, int p2, byte[] data, int le) throws Exception {
        byte[] r = send(apdu(ins, p1, p2, data, le));
        if (sw(r) != OK) {
            throw new IllegalStateException(String.format("INS %02X: status %04X", ins, sw(r)));
        }
        return Arrays.copyOf(r, r.length - 2);
    }

    void check(String name, boolean good, Object detail) {
        System.out.println((good ? "ok   " : "FAIL ") + name + (good ? "" : "  (" + detail + ")"));
        if (!good) {
            failures++;
        }
    }

    // ---------------------------------------------------------------- the applet

    record Status(int keyState, int next, int left, int owed, int tree, int progress, int leaves, int freeRam,
                  int freeEeprom, int generator, int p256, int session, String types, int total, int currentTree,
                  int bottomTree) {
        static final String[] KEY = {"none", "generating", "seeded", "ready"};

        String brief() {
            return String.format("key %s, next %d, left %d, %s, session %d", KEY[keyState & 3], next, left,
                    owed == 0 ? "no tree owed" : (owed == 1 ? "top tree" : "bottom tree " + tree) + " " + progress + "/" + leaves,
                    session);
        }

        /** The kind of the next 0x71 step. */
        String step() {
            if (owed == 1) {
                return "top leaves";
            }
            if (owed != 2) {
                return "none";
            }
            return bottomTree != tree ? "draw" : progress < leaves ? "bottom leaves" : "root signature";
        }
    }

    static int s16(byte[] b, int o) {
        return (short) (((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF));
    }

    static int u16(byte[] b, int o) {
        return s16(b, o) & 0xFFFF;
    }

    Status status() throws Exception {
        byte[] b = ok(0x78, 0, 0, null, 0);
        Status s = new Status(b[0], s16(b, 1), s16(b, 3), b[5], s16(b, 6), s16(b, 8), s16(b, 10), u16(b, 12),
                u16(b, 14), b[16] & 0xFF, b[17], b[18], HEX.formatHex(b, 19, 23), u16(b, 23), s16(b, 25), s16(b, 27));
        if (s.next != lastNext) {
            ledger.println("next " + s.next);
            ledger.flush();
            lastNext = s.next;
        }
        lastStatus = s;
        beginsSinceStatus = 0;
        return s;
    }

    /** The HSS public key (60 bytes) and the P-256 point (65 bytes, or empty). */
    byte[][] publicKeys() throws Exception {
        byte[] b = ok(0x72, 0, 0, null, 0);
        return new byte[][] {Arrays.copyOf(b, 60), Arrays.copyOfRange(b, 60, b.length)};
    }

    /** 0x71 steps of up to `leaves` leaves until no tree is owed, each timed under its kind. */
    void build(int leaves, Map<String, List<Double>> times) throws Exception {
        while (status().owed != 0) {
            String kind = lastStatus.step() + (lastStatus.step().endsWith("leaves") ? " (P1 = " + leaves + ")" : "");
            long t0 = System.nanoTime();
            ok(0x71, leaves, 0, null, 0);
            times.computeIfAbsent(kind, x -> new ArrayList<>()).add((System.nanoTime() - t0) / 1e6);
        }
    }

    void build(int leaves) throws Exception {
        build(leaves, new HashMap<>());
    }

    /** 0x73 until a bottom tree is owed: the leaves taken are burnt (never signed with). */
    int burnToTree() throws Exception {
        int burnt = 0;
        while (status().owed == 0) {
            if (lastStatus.left == 0) {
                throw new IllegalStateException("the key is used up: " + lastStatus.brief());
            }
            ok(0x73, 0, 0, null, 0);
            burnt++;
        }
        return burnt;
    }

    byte[] message(int k, int len) {
        String line = "invented message " + k + " for the LMS card sitting; ";
        return Arrays.copyOf(line.repeat(len / line.length() + 1).getBytes(StandardCharsets.US_ASCII), len);
    }

    record Signed(int q, byte[] sig, byte[] p256, double finishMs, double totalMs) {
    }

    Signed sign(byte[] m, boolean p256) throws Exception {
        long t0 = System.nanoTime();
        int q = u16(ok(0x73, p256 ? 1 : 0, 0, null, 0), 0);
        for (int at = 0; at < m.length; at += chunk) {
            ok(0x74, 0, 0, Arrays.copyOfRange(m, at, Math.min(m.length, at + chunk)), 0);
        }
        long t1 = System.nanoTime();
        int len = u16(ok(0x75, 0, 0, null, 0), 0);
        long t2 = System.nanoTime();
        byte[] sig = readSignature(len);
        byte[] ec = p256 ? ok(0x77, 0, 0, null, 0) : null;
        long t3 = System.nanoTime();
        return new Signed(q, sig, ec, (t2 - t1) / 1e6, (t3 - t0) / 1e6);
    }

    /** 0x76 in chunks until the whole signature is read. */
    byte[] readSignature(int len) throws Exception {
        byte[] sig = new byte[len];
        for (int at = 0; at < len; ) {
            byte[] r = ok(0x76, at >> 8, at & 0xFF, null, Math.min(chunk, len - at));
            if (r.length == 0) {
                throw new IllegalStateException("0x76 answered nothing at offset " + at);
            }
            System.arraycopy(r, 0, sig, at, r.length);
            at += r.length;
        }
        return sig;
    }

    /** The leaf index over the key that an HSS signature (L = 2) carries: top leaf, then bottom leaf. */
    static int indexOf(byte[] sig) {
        int topLen = LmsVerify.lmsSigLen(sig, 4);
        int h = LmsVerify.height(LmsVerify.u32(sig, 4 + topLen));
        return (LmsVerify.u32(sig, 4) << h) | LmsVerify.u32(sig, 4 + topLen + 56);
    }

    /** Checks a released signature here (and its index, and its P-256 signature) and writes it to the ledger. */
    boolean record(byte[][] keys, byte[] m, Signed s) throws Exception {
        boolean good = LmsVerify.hssVerify(keys[0], m, s.sig) && indexOf(s.sig) == s.q;
        if (s.p256 != null) {
            good &= p256Verify(keys[1], m, s.p256);
        }
        messages++;
        String id = "c" + System.nanoTime();
        ledger.println("pub " + id + " " + HEX.formatHex(keys[0]));
        ledger.println("msg " + id + " " + HEX.formatHex(m));
        ledger.println("sig " + id + " " + HEX.formatHex(s.sig));
        ledger.flush();
        return good;
    }

    /** One signature over a 32-byte message, checked and recorded. */
    void signOne(String name) throws Exception {
        byte[][] keys = publicKeys();
        byte[] m = message(messages, 32);
        check(name, record(keys, m, sign(m, false)), null);
    }

    static boolean p256Verify(byte[] point, byte[] m, byte[] der) throws Exception {
        if (point.length != 65 || point[0] != 0x04) {
            return false;
        }
        AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
        ap.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
        ECPoint w = new ECPoint(new BigInteger(1, Arrays.copyOfRange(point, 1, 33)), new BigInteger(1, Arrays.copyOfRange(point, 33, 65)));
        PublicKey key = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, spec));
        Signature v = Signature.getInstance("SHA256withECDSA");
        v.initVerify(key);
        v.update(m);
        return v.verify(der);
    }

    static String stats(List<Double> ms) {
        if (ms == null || ms.isEmpty()) {
            return "none";
        }
        List<Double> s = new ArrayList<>(ms);
        Collections.sort(s);
        return String.format("n %d, min %.0f, median %.0f, p95 %.0f, max %.0f ms", s.size(), s.get(0), s.get(s.size() / 2),
                s.get(Math.min(s.size() - 1, (int) Math.ceil(s.size() * 0.95) - 1)), s.get(s.size() - 1));
    }

    static void printTimes(String what, Map<String, List<Double>> times) {
        for (Map.Entry<String, List<Double>> e : new TreeMap<>(times).entrySet()) {
            System.out.println("  " + what + e.getKey() + ": " + stats(e.getValue()));
        }
    }

    // ---------------------------------------------------------------- steps

    void statusStep() throws Exception {
        Status s = status();
        System.out.println("status: " + s.brief());
        System.out.printf("  generator %s, P-256 %s, free transient (deselect) %d, persistent %d (32,767 means that or more)%n",
                s.generator == 6 ? "key generation (06)" : s.generator == 3 ? "true random (03)" : String.format("%02X", s.generator),
                s.p256 == 1 ? "yes" : "no", s.freeRam, s.freeEeprom);
        System.out.printf("  types %s, signatures per key %d, current tree %d, bottom tree %d%n", s.types, s.total,
                s.currentTree, s.bottomTree);
    }

    void keygen(boolean replace, int leaves) throws Exception {
        long t0 = System.nanoTime();
        ok(0x70, replace ? 1 : 0, 0, null, 0);
        double gen = (System.nanoTime() - t0) / 1e6;
        Map<String, List<Double>> times = new HashMap<>();
        build(leaves, times);
        double total = (System.nanoTime() - t0) / 1e6;
        System.out.printf("keygen: 0x70 %.0f ms; %.1f s in all; 0x71 steps by kind:%n", gen, total / 1000);
        printTimes("", times);
        statusStep();
        Status s = lastStatus;
        check("keygen: the key is ready at leaf 0", s.keyState == 3 && s.next == 0, s.brief());
        knownKey = publicKeys()[0];
    }

    void signMany(int n, boolean p256) throws Exception {
        byte[][] keys = publicKeys();
        Map<String, List<Double>> finish = new HashMap<>(), whole = new HashMap<>(), builds = new HashMap<>();
        int bad = 0, size = -1;
        for (int k = 0; k < n; k++) {
            build(2, builds);
            int len = LENGTHS[k % LENGTHS.length];
            byte[] m = message(messages, len);
            Signed s = sign(m, p256);
            bad += record(keys, m, s) ? 0 : 1;
            size = s.sig.length;
            String key = String.format("%5d-byte message", len);
            finish.computeIfAbsent(key, x -> new ArrayList<>()).add(s.finishMs);
            whole.computeIfAbsent(key, x -> new ArrayList<>()).add(s.totalMs);
        }
        System.out.println("0x75 (sign and check on the card):");
        printTimes("", finish);
        System.out.println("whole signature, 0x73 to the last read (" + chunk + "-byte chunks):");
        printTimes("", whole);
        System.out.println("tree steps between them:");
        printTimes("", builds);
        check("sign: " + n + " signatures of " + size + " bytes" + (p256 ? " with P-256" : "")
                + ", every one verified here, at the index 0x73 answered", bad == 0, bad);
        System.out.println("status: " + status().brief());
    }

    void refusals() throws Exception {
        build(2);
        byte[][] keys = publicKeys();
        byte[] m = message(messages, 32);
        Signed s = sign(m, false);
        check("a signature to test the refusals on verifies", record(keys, m, s), null);
        int second = swOf(0x75, 0, 0, null, 0);
        check("a second 0x75 for the same leaf is refused (6985)", second == ORDER, hex4(second));
        List<String> past = new ArrayList<>();
        for (int off : new int[] {s.sig.length, s.sig.length + 1, 0x7FFF, 0xFFFF}) {
            int r = swOf(0x76, off >> 8, off & 0xFF, null, 16);
            if (r != WRONG_P1P2) {
                past.add(off + ": " + hex4(r));
            }
        }
        check("0x76 at offsets " + s.sig.length + ", " + (s.sig.length + 1) + ", 0x7FFF and 0xFFFF is refused (6B00)",
                past.isEmpty(), past);
        int noTree = swOf(0x71, 1, 0, null, 0);
        check("0x71 with no tree owed is refused (6985)", noTree == ORDER, hex4(noTree));

        build(2);
        ok(0x73, 0, 0, null, 0);
        ok(0x74, 0, 0, message(messages, 32), 0);
        select();
        int msg = swOf(0x74, 0, 0, message(messages, 32), 0), fin = swOf(0x75, 0, 0, null, 0);
        check("a re-select mid-session ends it: 0x74 and 0x75 refused (6985)", msg == ORDER && fin == ORDER,
                hex4(msg) + " " + hex4(fin));

        build(2);
        secondChannel();

        if (status().p256 == 1) {
            build(2);
            ok(0x73, 0, 0, null, 0);
            ok(0x74, 0, 0, message(messages, 32), 0);
            ok(0x75, 0, 0, null, 0);
            int plain = swOf(0x77, 0, 0, null, 0);
            check("0x77 after a session without P-256 is refused (6985)", plain == ORDER, hex4(plain));
            build(2);
            ok(0x73, 1, 0, null, 0);
            ok(0x74, 0, 0, message(messages, 32), 0);
            ok(0x73, 0, 0, null, 0);
            int abandoned = swOf(0x77, 0, 0, null, 0);
            check("0x77 after a P-256 session was abandoned for another is refused (6985)", abandoned == ORDER, hex4(abandoned));
        } else {
            notes.add("no P-256 on this applet instance: the 0x77 refusals were not run");
        }

        build(2);
        int burnt = burnToTree();
        int during = swOf(0x73, 0, 0, null, 0);
        check("0x73 while a tree is owed is refused (6985); " + burnt + " leaves burnt to get there", during == ORDER,
                hex4(during));
        build(2);
    }

    /** A SELECT of the applet on a second logical channel while a session is open on the first. */
    void secondChannel() throws Exception {
        byte[][] keys = publicKeys();
        int q = u16(ok(0x73, 0, 0, null, 0), 0);
        byte[] m = message(messages, 32);
        ok(0x74, 0, 0, m, 0);
        byte[] open = send(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01});
        if (sw(open) != OK || open.length != 3 || open[0] < 1 || open[0] > 3) {
            notes.add("MANAGE CHANNEL was refused (" + hex4(sw(open)) + "): no second logical channel on this card and reader");
            select();   // ends the session
            return;
        }
        int channel = open[0];
        int sel = sw(send(selectCommand(channel)));
        int close = sw(send(new byte[] {0x00, 0x70, (byte) 0x80, (byte) channel}));
        check("a SELECT of the applet on logical channel " + channel + " mid-session is refused (not multiselectable)",
                sel != OK, hex4(sel));
        byte[] r = send(apdu(0x75, 0, 0, null, 0));
        if (sw(r) == OK) {
            // The session went on and released its signature: check it and record it like any other.
            byte[] sig = readSignature(u16(r, 0));
            check("the session that went on after it released a signature that verifies, at its leaf",
                    record(keys, m, new Signed(q, sig, null, 0, 0)), null);
            notes.add("after the refused second-channel SELECT (channel closed: " + hex4(close)
                    + ") the session on the basic channel went on");
        } else {
            notes.add("after the refused second-channel SELECT (channel closed: " + hex4(close)
                    + ") the session on the basic channel had ended: 0x75 answered " + hex4(sw(r)));
        }
    }

    /** The key can still sign. */
    Status usable() throws Exception {
        Status s = status();
        if (s.keyState != 3 || s.left == 0 && s.owed == 0) {
            throw new IllegalStateException("no key that can sign: " + s.brief());
        }
        return s;
    }

    /** One round of the commands a pulls phase runs. */
    void pullStep(String phase, boolean[] keyMade) throws Exception {
        switch (phase) {
            case "begin" -> {
                usable();
                build(2);
                for (int k = 0; k < 8; k++) {
                    if (swOf(0x73, 0, 0, null, 0) != OK) {
                        break;
                    }
                }
                build(2);
                signOne("a signature made between pulls verifies");
            }
            case "finish" -> {
                usable();
                build(2);
                byte[][] keys = publicKeys();
                byte[] m = message(messages, 2000);
                check("a signature made between pulls verifies", record(keys, m, sign(m, false)), null);
            }
            case "tree" -> {
                Status s = usable();
                if (s.owed == 0) {
                    burnToTree();
                } else {
                    ok(0x71, 1, 0, null, 0);
                    if (status().owed == 0) {
                        signOne("a signature from a tree built across pulls verifies");
                    }
                }
            }
            case "root" -> {
                Status s = usable();
                if (s.owed == 0) {
                    burnToTree();
                } else if (!s.step().equals("root signature")) {
                    ok(0x71, 8, 0, null, 0);
                } else {
                    System.out.println("  root-signing step for bottom tree " + s.tree + " now");
                    ok(0x71, 1, 0, null, 0);
                    signOne("a signature from a tree whose root signing was pulled verifies");
                }
            }
            case "keygen" -> {
                ok(0x70, 1, 0, null, 0);
                keyMade[0] = true;
            }
            default -> throw new IllegalArgumentException("pulls: begin, finish, tree, root or keygen");
        }
    }

    void pulls(String phase, int n) throws Exception {
        Map<String, Integer> during = new TreeMap<>();
        boolean[] keyMade = {false};
        int[] readyOld = {0};
        byte[] keyBefore = knownKey;
        System.out.println("pulls during " + phase + ": take the card off the reader and put it back, " + n + " times");
        t.pullsExpected(true);
        try {
            pullsUntil(phase, n, during, keyMade, readyOld);
        } finally {
            t.pullsExpected(false);
        }
        System.out.println("pulls by the command in flight: " + during);
        if (phase.equals("keygen")) {
            if (readyOld[0] > 0) {
                notes.add("keygen: " + readyOld[0] + " pull(s) found the old key still READY: the 0x70 had not reached "
                        + "the applet (a pull before the command), or a fault; the run can't tell which");
            }
            // The last pull may have left GENERATING (or the old key, if no 0x70 got through): make the key once more.
            Status s = status();
            if (s.keyState == 0 || s.keyState == 1 || s.keyState == 3 && keyBefore != null
                    && Arrays.equals(publicKeys()[0], keyBefore)) {
                ok(0x70, 1, 0, null, 0);
            }
            build(2);
            knownKey = publicKeys()[0];
            check("keygen: the key made across the pulls is a new one", keyBefore == null || !Arrays.equals(knownKey, keyBefore),
                    null);
            signOne("keygen: the key made across the pulls signs, and the signature verifies");
        }
        notes.add("pulls by hand land in hashing or between commands, almost never inside a write or a commit: "
                + "write atomicity and rollback rest on the JCRE specification, not on this run");
    }

    /**
     * Runs the phase until n pulls; after each, waits for the card, selects
     * the applet, and checks the card against what it was doing. A pull
     * during that recovery is one more pull; the last recovery runs with no
     * more pulls expected.
     */
    private void pullsUntil(String phase, int n, Map<String, Integer> during, boolean[] keyMade, int[] readyOld)
            throws Exception {
        int pulls = 0;
        boolean gone = false;
        Status before = lastStatus;
        int begins = 0;
        byte[] keyBefore = knownKey;
        while (pulls < n || gone) {
            try {
                if (gone) {
                    if (pulls >= n) {
                        t.pullsExpected(false);
                    }
                    if (!t.reconnect(WAIT_MS)) {
                        throw new IllegalStateException("the card didn't come back within " + WAIT_MS / 1000 + " s");
                    }
                    select();
                    Status s = status();
                    gone = false;
                    System.out.println("  before: " + (before == null ? "?" : before.brief()) + ", 0x73 sent since: " + begins);
                    System.out.println("  after:  " + s.brief());
                    afterPull(phase, before, begins, s, keyBefore, readyOld);
                    continue;
                }
                pullStep(phase, keyMade);
            } catch (Transport.CardGone g) {
                pulls++;
                if (!gone) {
                    before = lastStatus;
                    begins = beginsSinceStatus;
                }
                gone = true;
                during.merge(lastCommand, 1, Integer::sum);
                System.out.println("pull " + pulls + " of " + n + " during INS " + lastCommand + "; waiting for the card");
            }
        }
    }

    /** What must hold after a pull, whatever the command in flight. */
    void afterPull(String phase, Status before, int begins, Status s, byte[] keyBefore, int[] readyOld) throws Exception {
        int fin = swOf(0x75, 0, 0, null, 0), read = swOf(0x76, 0, 0, null, 16);
        check("  no session survived the pull: session 0, 0x75 and 0x76 refused (6985)",
                s.session == 0 && fin == ORDER && read == ORDER, s.session + " " + hex4(fin) + " " + hex4(read));
        if (!phase.equals("keygen")) {
            boolean nextOk = before != null && s.next >= before.next && s.next <= before.next + begins;
            check("  next not lower, and at most one higher per 0x73 sent (" + (before == null ? "?" : before.next) + " + "
                    + begins + " -> " + s.next + ")", nextOk, s.next);
            byte[] key = s.keyState == 3 ? publicKeys()[0] : null;
            check("  the key is still ready, with the same public key", key != null && Arrays.equals(key, knownKey),
                    s.brief());
            return;
        }
        // keygen: GENERATING with everything refused, or SEEDED at leaf 0; never READY with the old key.
        if (s.keyState == 1) {
            int tr = swOf(0x71, 1, 0, null, 0), pk = swOf(0x72, 0, 0, null, 0), bg = swOf(0x73, 0, 0, null, 0);
            check("  a pulled 0x70 left GENERATING: 0x71, 0x72 and 0x73 refused", tr != OK && pk != OK && bg != OK,
                    hex4(tr) + " " + hex4(pk) + " " + hex4(bg));
        } else if (s.keyState == 2) {
            check("  a pulled 0x70 left SEEDED at leaf 0", s.next == 0, s.brief());
        } else if (s.keyState == 3) {
            byte[] key = publicKeys()[0];
            if (keyBefore != null && Arrays.equals(key, keyBefore)) {
                readyOld[0]++;
            } else {
                check("  after a pulled 0x70 the key is never READY with a key not made to the end", false, s.brief());
            }
        } else {
            check("  after a pulled 0x70 there is a key state", false, s.brief());
        }
    }

    /**
     * The draw step (new SEED, I and C for the next bottom tree, in one
     * transaction), then a pull right after it, prompted.
     */
    void drawPull() throws Exception {
        usable();
        if (status().owed == 0) {
            burnToTree();
        }
        Status s = status();
        if (!s.step().equals("draw")) {
            throw new IllegalStateException("the next step is not a draw: " + s.brief());
        }
        ok(0x71, 1, 0, null, 0);
        Status drawn = status();
        System.out.println("drawpull: bottom tree " + drawn.tree + " drawn; take the card off the reader now and put it back");
        t.pullsExpected(true);
        t.operatorPull();
        long until = System.currentTimeMillis() + WAIT_MS;
        boolean pulled = false;
        try {
            while (System.currentTimeMillis() < until) {
                status();
                Thread.sleep(200);
            }
        } catch (Transport.CardGone g) {
            pulled = true;
        } finally {
            t.pullsExpected(false);
        }
        if (!pulled) {
            notes.add("drawpull: no pull seen within " + WAIT_MS / 1000 + " s");
            return;
        }
        if (!t.reconnect(WAIT_MS)) {
            throw new IllegalStateException("the card didn't come back within " + WAIT_MS / 1000 + " s");
        }
        select();
        Status after = status();
        check("drawpull: after the pull the drawn tree stays (bottom tree " + drawn.tree + ", no leaves yet, session 0)",
                after.owed == 2 && after.tree == drawn.tree && after.bottomTree == drawn.tree && after.progress == 0
                        && after.session == 0, after.brief());
        build(4);
        signOne("drawpull: the tree drawn before the pull builds, and its signature verifies");
    }

    /** The whole ledger, every key in it. */
    void checkLedger(Path file) throws Exception {
        Map<String, byte[]> pub = new LinkedHashMap<>(), msg = new HashMap<>(), sig = new HashMap<>();
        List<Integer> nexts = new ArrayList<>();
        for (String line : Files.readAllLines(file)) {
            String[] f = line.trim().split(" ");
            byte[] v = f.length == 3 ? HEX.parseHex(f[2]) : new byte[0];     // an empty message has no hex
            switch (f[0]) {
                case "pub" -> pub.put(f[1], v);
                case "msg" -> msg.put(f[1], v);
                case "sig" -> sig.put(f[1], v);
                case "next" -> nexts.add(Integer.parseInt(f[1]));
                default -> { }
            }
        }
        int verified = 0, repeats = 0, conflicts = 0;
        Map<String, Map<Integer, String>> topSigned = new HashMap<>();
        Map<String, Set<Integer>> used = new HashMap<>();
        for (String c : sig.keySet()) {
            byte[] p = pub.get(c), m = msg.get(c), s = sig.get(c);
            if (p == null || m == null) {
                continue;   // counted as not verified
            }
            verified += LmsVerify.hssVerify(p, m, s) ? 1 : 0;
            String key = HEX.formatHex(p);
            int topLen = LmsVerify.lmsSigLen(s, 4);
            if (topLen < 0) {
                continue;
            }
            int top = LmsVerify.u32(s, 4);
            // The top signature and the bottom public key it signs: the same bytes for every signature of that tree.
            String upper = HEX.formatHex(Arrays.copyOfRange(s, 4, Math.min(s.length, 4 + topLen + 56)));
            repeats += used.computeIfAbsent(key, x -> new HashSet<>()).add(indexOf(s)) ? 0 : 1;
            String earlier = topSigned.computeIfAbsent(key, x -> new HashMap<>()).putIfAbsent(top, upper);
            conflicts += earlier != null && !earlier.equals(upper) ? 1 : 0;
        }
        // next never goes down while the key stays the same; a new key starts again at 0.
        int downs = 0;
        for (int k = 1; k < nexts.size(); k++) {
            if (nexts.get(k) < nexts.get(k - 1) && nexts.get(k) != 0) {
                downs++;
            }
        }
        check("ledger: " + sig.size() + " signatures under " + used.size() + " key(s), every one verifies",
                verified == sig.size() && !sig.isEmpty(), verified);
        check("ledger: no (tree, leaf) pair released twice for a key", repeats == 0, repeats);
        check("ledger: each top leaf carries one top signature over one bottom public key", conflicts == 0, conflicts);
        check("ledger: next never went down (except to 0 for a new key), over " + nexts.size() + " values", downs == 0, downs);
    }

    public static void main(String[] args) throws Exception {
        List<String> a = new ArrayList<>(Arrays.asList(args));
        String reader = null, ledgerFile = null;
        boolean sim = false;
        int chunk = 240;
        for (int k = 0; k < a.size(); ) {
            switch (a.get(k)) {
                case "--reader" -> {
                    reader = a.get(k + 1);
                    a.subList(k, k + 2).clear();
                }
                case "--ledger" -> {
                    ledgerFile = a.get(k + 1);
                    a.subList(k, k + 2).clear();
                }
                case "--chunk" -> {
                    chunk = Integer.parseInt(a.get(k + 1));
                    a.subList(k, k + 2).clear();
                }
                case "--sim" -> {
                    sim = true;
                    a.remove(k);
                }
                default -> k++;
            }
        }
        if (a.isEmpty() || !a.equals(List.of("check")) && (reader == null) == !sim || chunk < 1 || chunk > 240) {
            System.err.println("usage: LmsCardRun (--reader <part of the reader's name> | --sim) [--ledger file] [--chunk n]"
                    + " <step> [+ <step> ...]");
            System.exit(2);
        }
        List<List<String>> steps = new ArrayList<>();
        steps.add(new ArrayList<>());
        for (String w : a) {
            if (w.equals("+")) {
                steps.add(new ArrayList<>());
            } else {
                steps.get(steps.size() - 1).add(w);
            }
        }
        boolean cardless = steps.size() == 1 && steps.get(0).get(0).equals("check");
        Transport t = cardless ? null : sim ? (Transport) Class.forName("org.hidhop.lms.SimTransport").getConstructor().newInstance()
                : new PcscTransport(reader);
        try (PrintWriter ledger = ledgerFile == null ? new PrintWriter(java.io.Writer.nullWriter())
                : new PrintWriter(new FileWriter(ledgerFile, StandardCharsets.UTF_8, true))) {
            LmsCardRun run = new LmsCardRun(t, ledger);
            run.chunk = chunk;
            if (t != null) {
                System.out.println("talking to " + t.describe());
                run.select();
                if (run.status().keyState == 3) {
                    run.knownKey = run.publicKeys()[0];
                }
            }
            for (List<String> step : steps) {
                System.out.println("== " + String.join(" ", step));
                switch (step.get(0)) {
                    case "status" -> run.statusStep();
                    case "keygen" -> run.keygen(step.contains("--replace"),
                            step.contains("--leaves") ? Integer.parseInt(step.get(step.indexOf("--leaves") + 1)) : 2);
                    case "sign" -> run.signMany(Integer.parseInt(step.get(1)), step.contains("--p256"));
                    case "refusals" -> run.refusals();
                    case "pulls" -> run.pulls(step.get(1), Integer.parseInt(step.get(2)));
                    case "drawpull" -> run.drawPull();
                    case "check" -> {
                        if (ledgerFile == null) {
                            throw new IllegalArgumentException("check needs --ledger");
                        }
                        ledger.flush();
                        run.checkLedger(Path.of(ledgerFile));
                    }
                    default -> throw new IllegalArgumentException("unknown step " + step.get(0));
                }
            }
            for (String note : new java.util.LinkedHashSet<>(run.notes)) {
                System.out.println("note: " + note);
            }
            System.out.println("failures: " + run.failures);
            if (t != null) {
                t.close();
            }
            System.exit(run.failures == 0 ? 0 : 1);
        }
    }
}
