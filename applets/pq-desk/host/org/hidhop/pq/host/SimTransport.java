// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq.host;

import com.licel.jcardsim.base.Simulator;
import javacard.framework.AID;
import org.hidhop.pq.PqDeskApplet;

/** The applet in jCardSim, for desk runs of the timing runner. Its times say nothing about a card. */
final class SimTransport implements Transport {
    private final Simulator sim = new Simulator();

    SimTransport(byte[] appletAid) {
        sim.installApplet(new AID(appletAid, (short) 0, (byte) appletAid.length), PqDeskApplet.class);
    }

    @Override
    public byte[] transmit(byte[] apdu) {
        // jCardSim 2.2.2 passes every command to the selected applet and does
        // not process SELECT itself, so a SELECT by AID is done here.
        if (apdu.length >= 5 && apdu[0] == 0x00 && apdu[1] == (byte) 0xA4 && apdu[2] == 0x04
                && apdu.length == 5 + (apdu[4] & 0xFF)) {
            boolean ok = sim.selectApplet(new AID(apdu, (short) 5, apdu[4]));
            return ok ? new byte[] {(byte) 0x90, 0x00} : new byte[] {0x6A, (byte) 0x82};
        }
        return sim.transmitCommand(apdu);
    }

    @Override
    public String describe() {
        return "jCardSim on this computer (desk run: the times are not card figures)";
    }

    @Override
    public void close() {
    }
}
