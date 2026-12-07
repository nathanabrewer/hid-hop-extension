// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms;

import com.licel.jcardsim.base.Simulator;
import java.io.PrintWriter;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javacard.framework.AID;
import org.hidhop.lms.host.LmsVerify;

/**
 * The LMS signer applet in jCardSim (DESIGN.md section 6, desk part):
 * the simulator canary first, then RFC 8554 Test Case 2 byte for byte, then
 * the card's parameters through tears, faults, sessions, bounds and every
 * one of a key's 1,024 signatures, each checked by this project's verifier.
 * Every signature is also written to a file for Bouncy Castle's verifier
 * (BcCrossCheck). Invented messages and simulator keys only; no card.
 *
 *     java -cp ... org.hidhop.lms.LmsDeskTest rfc-vectors.txt signatures-out.txt
 */
public final class LmsDeskTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final AID APPLET = aid("F0484944484F504C4D01");
    private static final AID OTHER = aid("F0484944484F504C4D02");
    private static final int OK = 0x9000, ORDER = 0x6985, USED_UP = 0x6984, NO_KEY = 0x6A88,
            CHECK_FAILED = 0x6F00, UNSUPPORTED = 0x6A81, WRONG_P1P2 = 0x6B00;
    private static final int HSS_LEN = 4756;

    private static int failures;
    private static Simulator sim;
    private static PrintWriter out;
    private static int cases;

    private static AID aid(String hex) {
        byte[] b = HEX.parseHex(hex);
        return new AID(b, (short) 0, (byte) b.length);
    }

    static void check(String name, boolean ok, Object detail) {
        System.out.println((ok ? "ok   " : "FAIL ") + name + (ok ? "" : "  (" + detail + ")"));
        if (!ok) {
            failures++;
        }
    }

    static void info(String line) {
        System.out.println("info " + line);
    }

    // ---------------------------------------------------------------- transport

    /** One command; a desk tear (an exception out of the applet) comes back as null. */
    static byte[] raw(int ins, int p1, int p2, byte[] data, int le) {
        byte[] apdu;
        if (data == null) {
            apdu = new byte[] {(byte) 0x80, (byte) ins, (byte) p1, (byte) p2, (byte) le};
        } else {
            apdu = new byte[5 + data.length];
            apdu[0] = (byte) 0x80;
            apdu[1] = (byte) ins;
            apdu[2] = (byte) p1;
            apdu[3] = (byte) p2;
            apdu[4] = (byte) data.length;
            System.arraycopy(data, 0, apdu, 5, data.length);
        }
        try {
            return sim.transmitCommand(apdu);
        } catch (LmsDeskApplet.Tear t) {
            return null;
        }
    }

    /** Whether the armed tear point was reached by the command that answered r. */
    static boolean torn(byte[] r) {
        return LmsDeskApplet.fired;
    }

    static int sw(byte[] r) {
        return r == null ? -1 : ((r[r.length - 2] & 0xFF) << 8) | (r[r.length - 1] & 0xFF);
    }

    static byte[] body(byte[] r) {
        return Arrays.copyOf(r, r.length - 2);
    }

    static byte[] ok(int ins, int p1, int p2, byte[] data) {
        byte[] r = raw(ins, p1, p2, data, 0);
        if (sw(r) != OK) {
            throw new IllegalStateException(String.format("INS %02X: status %04X", ins, sw(r)));
        }
        return body(r);
    }

    static void install(Class<?> cls) {
        sim = new Simulator();
        sim.installApplet(APPLET, cls);
        sim.installApplet(OTHER, CanaryApplet.class);
        sim.selectApplet(APPLET);
    }

    /** A power cycle, as a card does it (DeskCard): what a card pull and putting the card back do. */
    static void powerCycle() {
        DeskCard.powerCycle(sim, APPLET);
    }

    // ---------------------------------------------------------------- the applet

    record Status(int keyState, int next, int left, int owed, int tree, int progress, int leaves, int generator,
                  int p256, int session, int total, int currentTree, int bottomTree) {
    }

    static int s16(byte[] b, int o) {
        return (short) (((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF));
    }

    static int u32(byte[] b, int o) {
        return ((b[o] & 0xFF) << 24) | ((b[o + 1] & 0xFF) << 16) | ((b[o + 2] & 0xFF) << 8) | (b[o + 3] & 0xFF);
    }

    static Status status() {
        byte[] b = ok(0x78, 0, 0, null);
        return new Status(b[0], s16(b, 1), s16(b, 3), b[5], s16(b, 6), s16(b, 8), s16(b, 10), b[16] & 0xFF, b[17],
                b[18], s16(b, 23) & 0xFFFF, s16(b, 25), s16(b, 27));
    }

    /** 0x71 until no tree is owed. */
    static void buildAll(int perStep) {
        while (status().owed != 0) {
            ok(0x71, perStep, 0, null);
        }
    }

    static byte[] publicKey() {
        return Arrays.copyOf(ok(0x72, 0, 0, null), 60);
    }

    static byte[] message(int k) {
        byte[] m = ("invented desk message " + k + " ").repeat(1 + k % 23).getBytes(StandardCharsets.US_ASCII);
        return m;
    }

    static void sendMessage(byte[] m) {
        for (int at = 0; at < m.length; at += 240) {
            ok(0x74, 0, 0, Arrays.copyOfRange(m, at, Math.min(m.length, at + 240)));
        }
    }

    static byte[] readSignature(int len) {
        byte[] sig = new byte[len];
        for (int at = 0; at < len; at += 240) {
            byte[] r = ok(0x76, at >> 8, at & 0xFF, null);
            System.arraycopy(r, 0, sig, at, r.length);
        }
        return sig;
    }

    /** A whole signature: 0x73, 0x74 ..., 0x75, 0x76 .... */
    static byte[] sign(byte[] m) {
        ok(0x73, 0, 0, null);
        sendMessage(m);
        int len = s16(ok(0x75, 0, 0, null), 0) & 0xFFFF;
        return readSignature(len);
    }

    static Object field(String name) {
        try {
            Field f = LmsApplet.class.getDeclaredField(name);
            f.setAccessible(true);
            return f.get(LmsDeskApplet.last);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    static boolean allZero(byte[] b) {
        for (byte x : b) {
            if (x != 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * What a key has released: every (top leaf, bottom leaf) once, each top
     * leaf over one bottom public key, `next` never down; every signature
     * checked by this project's verifier and written out for Bouncy Castle's.
     */
    static final class Ledger {
        final byte[] pub;
        final Set<Integer> used = new HashSet<>();
        final Map<Integer, String> topSigned = new HashMap<>();
        int lastNext = -1;
        int signatures;
        boolean repeats, conflicts, wentDown, rejected;

        Ledger(byte[] pub) {
            this.pub = pub;
        }

        void next(int n) {
            wentDown |= n < lastNext;
            lastNext = Math.max(lastNext, n);
        }

        /** Records a released signature; returns its index over the key (top * 32 + bottom). */
        int add(byte[] msg, byte[] sig, int lmsLen0) {
            int top = u32(sig, 4);
            String bottomPub = HEX.formatHex(Arrays.copyOfRange(sig, 4 + lmsLen0, 4 + lmsLen0 + 56));
            int bottom = u32(sig, 4 + lmsLen0 + 56);
            int index = top * 32 + bottom;
            repeats |= !used.add(index);
            String before = topSigned.putIfAbsent(top, bottomPub);
            conflicts |= before != null && !before.equals(bottomPub);
            boolean good = LmsVerify.hssVerify(pub, msg, sig);
            rejected |= !good;
            signatures++;
            cases++;
            out.println("pub d" + cases + " " + HEX.formatHex(pub));
            out.println("msg d" + cases + " " + HEX.formatHex(msg));
            out.println("sig d" + cases + " " + HEX.formatHex(sig));
            return index;
        }

        void report(String name) {
            check(name + ": every released signature verifies (" + signatures + ")", !rejected && signatures > 0, signatures);
            check(name + ": no (tree, leaf) pair repeats", !repeats, used.size());
            check(name + ": each top leaf signs one bottom public key", !conflicts, topSigned.size());
            check(name + ": next never went down", !wentDown, lastNext);
        }
    }

    static final int LMS_LEN_CARD = 4 + 2180 + 4 + 5 * 32;

    /** A fresh desk applet with the card's parameters and a ready key, from a fixed draw seed. */
    static Ledger freshKey(int seed) {
        LmsDeskApplet.seed = Arrays.copyOf(new byte[] {(byte) seed, 0x5e, 0x5e}, 32);
        LmsDeskApplet.arm((byte) 0, 0);
        LmsDeskApplet.armFault((byte) 0, 0);
        install(LmsDeskApplet.class);
        ok(0x70, 0, 0, null);
        buildAll(64);
        return new Ledger(publicKey());
    }

    /** Signs message k and records it; returns the signature. */
    static byte[] signRecord(Ledger l, int k) {
        byte[] m = message(k);
        byte[] s = sign(m);
        l.add(m, s, LMS_LEN_CARD);
        l.next(status().next);
        return s;
    }

    // ---------------------------------------------------------------- the tests

    /**
     * The simulator's own behaviour (reported), then the desk's model of a
     * card's reset, deselect and rollback (checked) before any test relies on it.
     */
    static boolean canary() {
        sim = new Simulator();
        sim.installApplet(APPLET, CanaryApplet.class);
        sim.installApplet(OTHER, CanaryApplet.class);
        sim.selectApplet(APPLET);
        ok(0x01, 5, 0, null);
        sim.reset();
        sim.selectApplet(APPLET);
        int keptOnReset = ok(0x02, 0, 0, null)[0];
        ok(0x04, 1, 0, null);
        byte[] r = raw(0x03, 9, 0, null, 0);
        byte[] noReset = ok(0x02, 0, 0, null);
        sim.reset();
        sim.selectApplet(APPLET);
        byte[] afterReset = ok(0x02, 0, 0, null);
        info(String.format("jCardSim 2.2.2 alone: after a reset a clear-on-deselect byte reads %d (a card: 0); after an"
                + " exception inside a transaction it answers %s with depth %d, and after a reset the value written"
                + " in it reads %d (a card: rolled back to 1). So the desk models a card's reset (DeskCard).",
                keptOnReset, r == null ? "an exception" : String.format("%04X", sw(r)), noReset[2], afterReset[1]));

        sim = new Simulator();
        sim.installApplet(APPLET, CanaryApplet.class);
        sim.installApplet(OTHER, CanaryApplet.class);
        sim.selectApplet(APPLET);
        ok(0x01, 5, 0, null);
        boolean set = ok(0x02, 0, 0, null)[0] == 5;
        powerCycle();
        boolean resetClears = ok(0x02, 0, 0, null)[0] == 0;
        ok(0x01, 7, 0, null);
        DeskCard.select(sim, OTHER);
        DeskCard.select(sim, APPLET);
        boolean deselectClears = ok(0x02, 0, 0, null)[0] == 0;
        ok(0x04, 1, 0, null);
        raw(0x03, 9, 0, null, 0);
        powerCycle();
        byte[] rolled = ok(0x02, 0, 0, null);
        boolean rolledBack = rolled[1] == 1 && rolled[2] == 0;
        ok(0x04, 2, 0, null);
        powerCycle();
        boolean kept = ok(0x02, 0, 0, null)[1] == 2;
        check("canary: a transient byte holds while selected", set, null);
        check("canary (desk card model): a reset clears clear-on-deselect memory", resetClears, null);
        check("canary (desk card model): a deselect clears clear-on-deselect memory", deselectClears, null);
        check("canary (desk card model): a transaction a tear left open is rolled back at the reset", rolledBack,
                HEX.formatHex(rolled));
        check("canary (desk card model): a write outside a transaction survives the reset", kept, null);
        return set && resetClears && deselectClears && rolledBack && kept;
    }

    /** RFC 8554 Test Case 2, byte for byte, through the applet's commands. */
    static void knownAnswer(Path vectors) throws Exception {
        Map<String, byte[]> v = new HashMap<>();
        byte[][] seeds = new byte[2][], ids = new byte[2][];
        for (String line : Files.readAllLines(vectors)) {
            String[] f = line.trim().split(" ");
            if (f.length == 3 && f[1].equals("2")) {
                v.put(f[0], HEX.parseHex(f[2]));
            } else if (f.length == 5 && f[0].equals("seed") && f[1].equals("2")) {
                int level = Integer.parseInt(f[2]);
                seeds[level] = HEX.parseHex(f[3]);
                ids[level] = HEX.parseHex(f[4]);
            }
        }
        byte[] pub = v.get("pub"), msg = v.get("msg"), sig = v.get("sig");
        int topLms = 4 + 2180 + 4 + 10 * 32;      // q, the W4 one-time signature (with its type), type, path
        LmsKatApplet.topSeed = seeds[0];
        LmsKatApplet.topI = ids[0];
        LmsKatApplet.bottomSeed = seeds[1];
        LmsKatApplet.bottomI = ids[1];
        LmsKatApplet.topC = Arrays.copyOfRange(sig, 12, 44);
        LmsKatApplet.bottomC = Arrays.copyOfRange(sig, 4 + topLms + 56 + 8, 4 + topLms + 56 + 40);
        install(LmsKatApplet.class);
        long t0 = System.nanoTime();
        ok(0x70, 0, 0, null);
        buildAll(255);
        int burnt = 0;
        while (burnt < 100) {
            byte[] r = raw(0x73, 0, 0, null, 0);
            if (sw(r) == ORDER) {
                buildAll(32);
                continue;
            }
            if (sw(r) != OK) {
                throw new IllegalStateException(String.format("burn: %04X", sw(r)));
            }
            burnt++;
        }
        buildAll(32);
        byte[] begin = ok(0x73, 0, 0, null);
        sendMessage(msg);
        int len = s16(ok(0x75, 0, 0, null), 0) & 0xFFFF;
        byte[] got = readSignature(len);
        byte[] gotPub = publicKey();
        info(String.format("known-answer run: %.1f s in the simulator", (System.nanoTime() - t0) / 1e9));
        check("RFC 8554 test case 2: the leaf used is the RFC's (top 3, bottom 4: index 100)", s16(begin, 0) == 100, s16(begin, 0));
        check("RFC 8554 test case 2: the public key, byte for byte", Arrays.equals(gotPub, pub), HEX.formatHex(gotPub));
        check("RFC 8554 test case 2: the signature, byte for byte (" + sig.length + " bytes)", Arrays.equals(got, sig),
                got.length + " bytes, first difference at " + Arrays.mismatch(got, sig));
        check("RFC 8554 test case 2: this project's verifier accepts the applet's signature", LmsVerify.hssVerify(gotPub, msg, got), null);
        cases++;
        out.println("pub kat " + HEX.formatHex(gotPub));
        out.println("msg kat " + HEX.formatHex(msg));
        out.println("sig kat " + HEX.formatHex(got));
    }

    /** Tears in 0x73 (DESIGN.md 6.3) and in 0x75 (6.4). */
    static void tearsInSigning(Ledger l) {
        byte[][] points = {{LmsApplet.T_BEGIN_BEFORE_WRITE, 0}, {LmsApplet.T_BEGIN_AFTER_WRITE, 1},
            {LmsApplet.T_BEGIN_AFTER_RECORD, 1}, {LmsApplet.T_BEGIN_AFTER_C, 1}};
        for (byte[] p : points) {
            int before = status().next;
            LmsDeskApplet.arm(p[0], 0);
            boolean torn = torn(raw(0x73, 0, 0, null, 0));
            powerCycle();
            Status s = status();
            l.next(s.next);
            int finish = sw(raw(0x75, 0, 0, null, 0));
            byte[] sig = signRecord(l, 1000 + p[0]);
            int leaf = u32(sig, 4) * 32 + u32(sig, 4 + LMS_LEN_CARD + 56);
            check("tear in 0x73 at point " + p[0] + ": next is " + (p[1] == 0 ? "unchanged" : "taken")
                    + ", no session after the reset, the next signature takes a new leaf",
                    torn && s.next == before + p[1] && s.session == 0 && finish == ORDER && leaf == s.next,
                    List.of(torn, before, s.next, s.session, Integer.toHexString(finish), leaf));
        }
        byte[] finishPoints = {LmsApplet.T_FINISH_ENTRY, LmsApplet.T_FINISH_MID_CHAINS, LmsApplet.T_FINISH_AFTER_CHECK,
            LmsApplet.T_FINISH_AFTER_READABLE};
        for (byte p : finishPoints) {
            for (boolean reset : new boolean[] {true, false}) {
                ok(0x73, 0, 0, null);
                byte[] m = message(2000 + p);
                sendMessage(m);
                LmsDeskApplet.arm(p, 0);
                boolean torn = torn(raw(0x75, 0, 0, null, 0));
                if (reset) {
                    powerCycle();
                }
                int again = sw(raw(0x75, 0, 0, null, 0));
                byte[] read = raw(0x76, 0, 0, null, 240);
                boolean readable = sw(read) == OK;
                if (readable) {
                    // Only past READABLE with no reset: the checked signature may be read once more.
                    l.add(m, readSignature(HSS_LEN), LMS_LEN_CARD);
                }
                boolean wantReadable = !reset && p == LmsApplet.T_FINISH_AFTER_READABLE;
                byte[] otsSig = (byte[]) field("otsSig");     // read before any other command
                check("tear in 0x75 at point " + p + (reset ? ", then a reset" : ", no reset")
                        + ": a second 0x75 is refused, " + (wantReadable ? "the checked signature stays readable"
                        : "nothing is readable and the signature buffer is empty"),
                        torn && again == ORDER && readable == wantReadable && (wantReadable || allZero(otsSig)),
                        List.of(torn, Integer.toHexString(again), readable));
                l.next(status().next);
            }
        }
    }

    /** Injected faults (6.9): nothing released, the buffer wiped, the leaf not reused. */
    static void faults(Ledger l) {
        byte[] points = {LmsApplet.F_CHAIN, LmsApplet.F_DIGIT, LmsApplet.F_Q, LmsApplet.F_LEAF};
        for (byte p : points) {
            Status s0 = status();
            ok(0x73, 0, 0, null);
            sendMessage(message(3000 + p));
            LmsDeskApplet.armFault(p, 0);
            int finish = sw(raw(0x75, 0, 0, null, 0));
            int read = sw(raw(0x76, 0, 0, null, 240));
            boolean wiped = allZero((byte[]) field("otsSig"));
            byte[] sig = signRecord(l, 3100 + p);
            int leaf = u32(sig, 4) * 32 + u32(sig, 4 + LMS_LEN_CARD + 56);
            check("fault " + p + " in 0x75: refused (6F00), nothing readable, the buffer wiped, the next signature takes the next leaf",
                    finish == CHECK_FAILED && read == ORDER && wiped && leaf == s0.next + 1,
                    List.of(Integer.toHexString(finish), Integer.toHexString(read), wiped, s0.next, leaf));
        }
    }

    /**
     * The buffer 0x76 reads and the buffer seeds are drawn into hold nothing
     * after key generation and after every kind of 0x71 step (a leaf, a draw,
     * a root signature), and after a root signature its check refused.
     */
    static void wipes() {
        LmsDeskApplet.seed = Arrays.copyOf(new byte[] {7, 0x5e, 0x5e}, 32);
        LmsDeskApplet.arm((byte) 0, 0);
        LmsDeskApplet.armFault((byte) 0, 0);
        install(LmsDeskApplet.class);
        ok(0x70, 0, 0, null);
        boolean clean = allZero((byte[]) field("otsSig")) && allZero((byte[]) field("seeds"));
        int steps = 0;
        while (status().owed != 0) {
            ok(0x71, 1, 0, null);
            steps++;
            clean &= allZero((byte[]) field("otsSig")) && allZero((byte[]) field("seeds"));
        }
        check("after 0x70 and each of " + steps + " single 0x71 steps (top leaves, the draw, bottom leaves, the root "
                + "signature): the 0x76 buffer and the seed buffer are all zero", clean && steps == 32 + 1 + 32 + 1, steps);

        Ledger l = new Ledger(publicKey());
        for (int k = 0; k < 32; k++) {
            signRecord(l, 5000 + k);
        }
        Status s = status();
        ok(0x71, 1, 0, null);
        boolean drawClean = allZero((byte[]) field("otsSig")) && allZero((byte[]) field("seeds"));
        Status d = status();
        check("after the step that draws bottom tree 1's SEED, I and C: both buffers all zero",
                s.owed == 2 && s.tree == 1 && d.bottomTree == 1 && drawClean, List.of(s, d.bottomTree));
        while (status().progress < 32) {
            ok(0x71, 8, 0, null);
        }
        LmsDeskApplet.armFault(LmsApplet.F_LEAF, 0);
        int refused = sw(raw(0x71, 1, 0, null, 0));
        boolean refusedClean = allZero((byte[]) field("otsSig")) && allZero((byte[]) field("seeds"));
        Status after = status();
        check("a root signature refused by its check (6F00): both buffers all zero, tree 1 still owed and not current",
                refused == CHECK_FAILED && refusedClean && after.owed == 2 && after.currentTree == 0,
                List.of(Integer.toHexString(refused), refusedClean, after));
        buildAll(1);
        signRecord(l, 5100);
        l.report("the key whose buffers were checked");
    }

    /** Sessions (6.8) and 0x76 bounds (6.10), and the P-256 path the simulator lacks. */
    static void sessions(Ledger l) {
        ok(0x73, 0, 0, null);
        sendMessage(message(4000));
        DeskCard.select(sim, OTHER);
        DeskCard.select(sim, APPLET);
        int msg = sw(raw(0x74, 0, 0, Arrays.copyOf(message(4001), 200), 0));
        int fin = sw(raw(0x75, 0, 0, null, 0));
        check("a deselect and re-select mid-session end it: 0x74 and 0x75 refused", msg == ORDER && fin == ORDER,
                List.of(Integer.toHexString(msg), Integer.toHexString(fin)));
        l.next(status().next);

        int before = status().next;
        ok(0x73, 0, 0, null);
        sendMessage(message(4002));
        byte[] sig = signRecord(l, 4003);
        int leaf = u32(sig, 4) * 32 + u32(sig, 4 + LMS_LEN_CARD + 56);
        check("a second 0x73 mid-session ends the first: its leaf stays used and the new signature takes the next",
                leaf == before + 1 && status().next == before + 2, List.of(before, leaf));

        byte[] channel = sim.transmitCommand(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01});
        info(String.format("a second logical channel: MANAGE CHANNEL answers %04X in the simulator%s", sw(channel),
                sw(channel) == OK ? "" : "; the select on a second channel is left to the card sitting"));
        if (sw(channel) == OK) {
            ok(0x73, 0, 0, null);
            byte[] sel = new byte[5 + 10];
            sel[0] = 0x01;
            sel[1] = (byte) 0xA4;
            sel[2] = 0x04;
            sel[4] = 10;
            System.arraycopy(HEX.parseHex("F0484944484F504C4D01"), 0, sel, 5, 10);
            int s = sw(sim.transmitCommand(sel));
            check("a select on a second logical channel is refused (not multiselectable)", s != OK, Integer.toHexString(s));
        }

        buildAll(8);
        signRecord(l, 4004);
        boolean bounds = true;
        List<String> seen = new ArrayList<>();
        for (int off : new int[] {4756, 4757, 0x7FFF, 0xFFFF}) {
            int s = sw(raw(0x76, off >> 8, off & 0xFF, null, 240));
            seen.add(Integer.toHexString(s));
            bounds &= s == WRONG_P1P2;
        }
        byte[] last = raw(0x76, 4755 >> 8, 4755 & 0xFF, null, 240);
        check("0x76 refuses offsets 4,756, 4,757, 0x7FFF and 0xFFFF, and gives one byte at 4,755",
                bounds && sw(last) == OK && last.length == 3, seen);
        buildAll(8);                      // the signature above may have taken a tree's last leaf
        int p256 = sw(raw(0x73, 1, 0, null, 0));
        int p256read = sw(raw(0x77, 0, 0, null, 0));
        check("the simulator has no ECDSA with SHA-256: 0x73 with P1 = 01 is refused (6A81), 0x77 gives nothing",
                p256 == UNSUPPORTED && p256read == ORDER && status().p256 == 0,
                List.of(Integer.toHexString(p256), Integer.toHexString(p256read)));
        info("the P-256 signature (P1 = 01, 0x77) is tested at the card sitting only");
        l.next(status().next);
    }

    /** Tears in 0x71 (6.6), each against an uninterrupted run from the same draw seed. */
    static void tearsInTrees() {
        // The reference: key, burn leaves 0 to 31, build tree 1, sign leaf 32.
        Ledger ref = freshKey(7);
        burn(32);
        buildAll(8);
        byte[] refSig = signRecord(ref, 5000);
        byte[] refPub = ref.pub;

        // A tear while the top tree is built: the same public key.
        LmsDeskApplet.seed = Arrays.copyOf(new byte[] {7, 0x5e, 0x5e}, 32);
        install(LmsDeskApplet.class);
        ok(0x70, 0, 0, null);
        boolean allSame = true;
        for (byte[] p : new byte[][] {{LmsApplet.T_TREE_MID_LEAF, 3}, {LmsApplet.T_TREE_BETWEEN_NODES, 15},
            {LmsApplet.T_TREE_BEFORE_PROGRESS, 8}}) {
            LmsDeskApplet.arm(p[0], p[1]);
            boolean torn = false;
            while (!torn && status().owed == 1) {
                torn = torn(raw(0x71, 64, 0, null, 0));
            }
            LmsDeskApplet.arm((byte) 0, 0);
            powerCycle();
            allSame &= torn;
        }
        buildAll(64);
        check("tears while the top tree is built (mid-leaf, between nodes, before the count): the same public key",
                allSame && Arrays.equals(publicKey(), refPub), null);

        byte[][] same = {{LmsApplet.T_TREE_MID_LEAF, 5}, {LmsApplet.T_TREE_BETWEEN_NODES, 7},
            {LmsApplet.T_TREE_BEFORE_PROGRESS, 7}, {LmsApplet.T_TREE_BEFORE_ROOT_SIGNATURE, 0},
            {LmsApplet.T_FINISH_MID_CHAINS, 0}, {LmsApplet.T_TREE_MID_ROOT_STORE, 0},
            {LmsApplet.T_TREE_AFTER_ROOT_STORE, 0}, {LmsApplet.T_TREE_AFTER_CURRENT, 0}};
        for (byte[] p : same) {
            Ledger l = freshKey(7);
            burn(32);
            LmsDeskApplet.arm(p[0], p[1]);
            boolean torn = false;
            while (!torn && status().owed != 0) {
                torn = torn(raw(0x71, 8, 0, null, 0));
            }
            LmsDeskApplet.arm((byte) 0, 0);
            powerCycle();
            Status s = status();
            buildAll(8);
            byte[] sig = signRecord(l, 5000);
            boolean current = p[0] != LmsApplet.T_TREE_AFTER_CURRENT || s.owed == 0 && s.currentTree == 1;
            check("tear in 0x71 at point " + p[0] + " while tree 1 is built: the signature at leaf 32 is byte-identical"
                    + " to the uninterrupted run's", torn && current && Arrays.equals(sig, refSig), List.of(torn, s));
        }

        // Tears before the draw is stored: new values are drawn, nothing is signed with the old ones.
        for (byte p : new byte[] {LmsApplet.T_TREE_DRAWN, LmsApplet.T_TREE_IN_DRAW_TRANSACTION}) {
            Ledger l = freshKey(7);
            burn(32);
            int draws = LmsDeskApplet.draws.size();
            LmsDeskApplet.arm(p, 0);
            boolean torn = torn(raw(0x71, 8, 0, null, 0));
            powerCycle();
            Status s = status();
            ok(0x71, 8, 0, null);
            Status s2 = status();
            buildAll(8);
            byte[] sig = signRecord(l, 5000);
            check("tear in 0x71 at point " + p + ": the tree is still unclaimed (bottomTree 0), the next step draws anew,"
                    + " and the signature verifies under the one key",
                    torn && s.bottomTree == 0 && s.currentTree == 0 && s2.bottomTree == 1
                    && LmsDeskApplet.draws.size() == draws + 6 + 1 && !Arrays.equals(sig, refSig),
                    List.of(torn, s, s2, LmsDeskApplet.draws.size() - draws));
            l.report("after tear point " + p);
        }

        // Right after tree 0 is committed, tree 1 is not owed; once it is, the first step draws and never signs.
        freshKey(7);
        int refused = sw(raw(0x71, 8, 0, null, 0));
        burn(32);
        byte[] storedBefore = ((byte[]) field("topSignature")).clone();
        int draws = LmsDeskApplet.draws.size();
        ok(0x71, 8, 0, null);
        Status s = status();
        boolean drew = LmsDeskApplet.draws.size() == draws + 3
                && (byte) LmsDeskApplet.draws.get(draws)[0] == LmsApplet.DRAW_TREE_SEED;
        check("after tree 0's commit: 0x71 is refused until leaf 32 is due; then its first step draws tree 1's values"
                + " and signs nothing", refused == ORDER && drew && s.bottomTree == 1 && s.currentTree == 0
                && s.progress == 0 && Arrays.equals((byte[]) field("topSignature"), storedBefore), List.of(s, drew));
    }

    static void burn(int n) {
        for (int k = 0; k < n; k++) {
            ok(0x73, 0, 0, null);
        }
    }

    /** Tears in 0x70 (6.5): no path pairs a new seed with old trees or an old seed with a reset next. */
    static void tearsInKeygen() {
        for (byte p : new byte[] {LmsApplet.T_KEYGEN_AFTER_GENERATING, LmsApplet.T_KEYGEN_AFTER_P256,
            LmsApplet.T_KEYGEN_IN_TRANSACTION, LmsApplet.T_KEYGEN_AFTER_COMMIT}) {
            Ledger l = freshKey(11);
            for (int k = 0; k < 3; k++) {
                signRecord(l, 6000 + k);
            }
            byte[] oldSeed = ((byte[]) field("topSeed")).clone();
            int oldNext = status().next;
            LmsDeskApplet.arm(p, 0);
            boolean torn = torn(raw(0x70, 1, 0, null, 0));
            powerCycle();
            Status s = status();
            byte[] seedNow = (byte[]) field("topSeed");
            int tree = sw(raw(0x71, 8, 0, null, 0));
            int pub = sw(raw(0x72, 0, 0, null, 0));
            int begin = sw(raw(0x73, 0, 0, null, 0));
            boolean ok;
            String what;
            if (p == LmsApplet.T_KEYGEN_AFTER_COMMIT) {
                what = "SEEDED with a new seed, next 0 and no trees; 0x72 and 0x73 refused, 0x71 builds";
                ok = s.keyState == 2 && !Arrays.equals(seedNow, oldSeed) && s.next == 0 && s.currentTree == -1
                        && s.bottomTree == -1 && tree == OK && pub == ORDER && begin == ORDER;
            } else {
                what = "GENERATING with the old seed and the old next; 0x71, 0x72 and 0x73 refused";
                ok = s.keyState == 1 && Arrays.equals(seedNow, oldSeed) && s.next == oldNext && tree == ORDER
                        && pub == ORDER && begin == ORDER;
            }
            int noReplace = sw(raw(0x70, 0, 0, null, 0));
            ok(0x70, 1, 0, null);
            buildAll(64);
            byte[] newPub = publicKey();
            Status s2 = status();
            check("tear in 0x70 at point " + p + ": " + what + "; 0x70 without P1 = 01 refused; a new 0x70 makes"
                    + " a new key from next 0", torn && ok && noReplace == ORDER && !Arrays.equals(newPub, l.pub)
                    && s2.next == 0 && s2.keyState == 3, List.of(torn, s, Integer.toHexString(tree),
                    Integer.toHexString(pub), Integer.toHexString(begin)));
        }
    }

    /** Boundaries (6.7) and every signature of one key. */
    static void boundaries() {
        Ledger l = freshKey(13);
        int noTree = sw(raw(0x71, 8, 0, null, 0));
        check("0x71 when no tree is owed is refused", noTree == ORDER, Integer.toHexString(noTree));
        burn(31);
        ok(0x73, 0, 0, null);            // leaf 31
        sendMessage(message(7000));
        ok(0x71, 8, 0, null);            // tree 1 is owed: the step ends the session
        int fin = sw(raw(0x75, 0, 0, null, 0));
        check("leaf 31 reserved, then 0x71: the session ended, 0x75 refused", fin == ORDER, Integer.toHexString(fin));
        buildAll(8);
        long t0 = System.nanoTime();
        int k = 0;
        while (status().next < 1024) {
            if (status().owed != 0) {
                buildAll(8);
                continue;
            }
            signRecord(l, 8000 + k++);
        }
        info(String.format("%d signatures and %d tree builds in %.1f s in the simulator", k, 31,
                (System.nanoTime() - t0) / 1e9));
        int[] after = {sw(raw(0x73, 0, 0, null, 0)), sw(raw(0x73, 0, 0, null, 0)), sw(raw(0x71, 8, 0, null, 0))};
        Status s = status();
        check("after 1,024 signatures: 0x73 refused twice (6984), 0x71 refused, none left",
                after[0] == USED_UP && after[1] == USED_UP && after[2] == ORDER && s.left == 0 && s.next == 1024,
                Arrays.toString(after));
        check("all 1,024 leaves accounted for: " + l.signatures + " signed and checked, 32 reserved and dropped",
                l.signatures == 1024 - 32, l.signatures);
        l.report("one key to the end");
    }

    /** Refusals before there is a key, and the parameters the applet reports. */
    static void beforeKey() {
        LmsDeskApplet.seed = Arrays.copyOf(new byte[] {17}, 32);
        install(LmsDeskApplet.class);
        int[] r = {sw(raw(0x71, 1, 0, null, 0)), sw(raw(0x72, 0, 0, null, 0)), sw(raw(0x73, 0, 0, null, 0)),
            sw(raw(0x75, 0, 0, null, 0)), sw(raw(0x76, 0, 0, null, 240))};
        Status s = status();
        check("with no key: 0x71, 0x72 and 0x73 answer 6A88; 0x75 and 0x76 6985",
                r[0] == NO_KEY && r[1] == NO_KEY && r[2] == NO_KEY && r[3] == ORDER && r[4] == ORDER, Arrays.toString(r));
        check("status: no key, H5/W4 at both levels, 1,024 signatures", s.keyState == 0 && s.total == 1024,
                s);
        ok(0x70, 0, 0, null);
        int again = sw(raw(0x70, 0, 0, null, 0));
        check("0x70 again without P1 = 01 is refused", again == ORDER, Integer.toHexString(again));
        int cla = sw(sim.transmitCommand(new byte[] {0x00, 0x78, 0, 0, 0}));
        check("another class byte is refused", cla == 0x6E00, Integer.toHexString(cla));
    }

    public static void main(String[] args) throws Exception {
        try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(Path.of(args[1])))) {
            out = w;
            if (!canary()) {
                System.out.println("the simulator doesn't behave as the tests assume; stopping");
                System.exit(1);
            }
            knownAnswer(Path.of(args[0]));
            beforeKey();
            Ledger l = freshKey(3);
            for (int k = 0; k < 5; k++) {
                signRecord(l, k);
            }
            tearsInSigning(l);
            faults(l);
            sessions(l);
            l.report("tears, faults and sessions on one key");
            wipes();
            tearsInKeygen();
            tearsInTrees();
            boundaries();
        }
        System.out.println("signatures for Bouncy Castle's check: " + cases + " in " + args[1]);
        System.out.println("failures: " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }
}
