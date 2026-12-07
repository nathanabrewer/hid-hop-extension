// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms;

import com.licel.jcardsim.base.Simulator;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Random;
import javacard.framework.AID;
import org.hidhop.lms.host.Transport;

/**
 * The card runner's transport to LmsDeskApplet in jCardSim, so the runner
 * itself can be tried at the desk before a card sitting. Desk only.
 *
 * With -Dlms.sim.pulls=<probability>, while the runner expects pulls, a
 * command that works (0x70, 0x71, 0x73, 0x75) is "pulled" with that
 * probability, by arming one of its tear points at a random pass, and a
 * short one with a twentieth of it, the card going before the command; the
 * runner sees the card gone, and reconnect() is DeskCard's power cycle.
 * -Dlms.sim.seed=<hex> repeats a run (the draws and the pulls).
 */
public final class SimTransport implements Transport {
    private static final byte[] AID_BYTES = HexFormat.of().parseHex("F0484944484F504C4D01");
    private final Simulator sim = new Simulator();
    private final AID aid = new AID(AID_BYTES, (short) 0, (byte) AID_BYTES.length);
    private final double pulls = Double.parseDouble(System.getProperty("lms.sim.pulls", "0"));
    private final byte[] seed;
    private final Random random;
    private boolean expected;
    private boolean pullNext;

    public SimTransport() {
        String s = System.getProperty("lms.sim.seed");
        seed = s != null ? HexFormat.of().parseHex(s) : new SecureRandom().generateSeed(16);
        random = new Random(new java.math.BigInteger(1, seed).longValue());
        LmsDeskApplet.seed = java.util.Arrays.copyOf(seed, 32);
        sim.installApplet(aid, LmsDeskApplet.class);
    }

    /** The tear points of each command (LmsApplet's T_ constants). */
    private static byte[] points(byte ins) {
        switch (ins) {
            case 0x70: return new byte[] {1, 2, 3, 4, 5};
            case 0x71: return new byte[] {9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19};
            case 0x73: return new byte[] {20, 21, 22, 23};
            case 0x75: return new byte[] {30, 31, 32, 33};
            default: return new byte[0];
        }
    }

    @Override
    public byte[] transmit(byte[] apdu) throws Exception {
        if (apdu[0] == 0x00 && apdu[1] == (byte) 0xA4) {
            // jCardSim 2.2.2's runtime sends every APDU to the applet already selected; a
            // card's runtime handles SELECT itself. The runner selects only its own applet.
            boolean ours = apdu.length == 5 + AID_BYTES.length
                    && java.util.Arrays.equals(java.util.Arrays.copyOfRange(apdu, 5, apdu.length), AID_BYTES);
            return ours && sim.selectApplet(aid) ? new byte[] {(byte) 0x90, 0x00} : new byte[] {0x6A, (byte) 0x82};
        }
        if (pullNext && apdu[0] == (byte) 0x80) {
            pullNext = false;
            throw new CardGone("pulled before INS " + String.format("%02X", apdu[1]));
        }
        // A card spends its time in the commands that work (0x70, 0x71, 0x73, 0x75), so a pull
        // by hand mostly lands in one of those; between the short ones it is rarer.
        byte[] p = points(apdu[1]);
        double rate = p.length > 0 ? pulls : pulls / 20;
        boolean pull = expected && apdu[0] == (byte) 0x80 && random.nextDouble() < rate;
        if (pull && p.length == 0) {
            throw new CardGone("pulled before INS " + String.format("%02X", apdu[1]));
        }
        if (pull) {
            LmsDeskApplet.arm(p[random.nextInt(p.length)], random.nextInt(3));
        }
        try {
            byte[] r = sim.transmitCommand(apdu);
            if (LmsDeskApplet.fired) {
                throw new CardGone("pulled during INS " + String.format("%02X", apdu[1]));
            }
            return r;
        } catch (LmsDeskApplet.Tear t) {
            throw new CardGone("pulled during INS " + String.format("%02X", apdu[1]));
        } finally {
            LmsDeskApplet.tearAt = 0;
            LmsDeskApplet.fired = false;
        }
    }

    @Override
    public void pullsExpected(boolean on) {
        expected = on;
    }

    @Override
    public void operatorPull() {
        pullNext = true;
    }

    @Override
    public boolean reconnect(long timeoutMs) {
        DeskCard.powerCycle(sim, aid);
        return true;
    }

    @Override
    public String describe() {
        return "LmsDeskApplet in jCardSim (seed " + HexFormat.of().formatHex(seed) + ", pulls " + pulls + ")";
    }

    @Override
    public void close() {
    }
}
