// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms.host;

import java.util.HexFormat;

/** The card runner's command guard: it sends SELECT of its own applet and the applet's commands, nothing else. */
public final class LmsCardRunTest {
    private static int failures;

    private static void check(String name, boolean good) {
        System.out.println((good ? "ok   " : "FAIL ") + name);
        if (!good) {
            failures++;
        }
    }

    private static byte[] hex(String s) {
        return HexFormat.of().parseHex(s.replace(" ", ""));
    }

    public static void main(String[] args) {
        String aid = "F0484944484F504C4D01";
        check("guard: SELECT of the applet is sent", LmsCardRun.allowed(hex("00A404000A" + aid), false));
        check("guard: SELECT of another AID is refused", !LmsCardRun.allowed(hex("00A404000A F0484944484F504C4D02"), false));
        check("guard: SELECT of the card manager is refused", !LmsCardRun.allowed(hex("00A4040008 A000000151000000"), false));
        check("guard: SELECT of the package AID is refused", !LmsCardRun.allowed(hex("00A4040009 F0484944484F504C4D"), false));
        check("guard: SELECT with a trailing byte is refused", !LmsCardRun.allowed(hex("00A404000A" + aid + "00"), false));
        check("guard: SELECT by partial name (P2 02) is refused", !LmsCardRun.allowed(hex("00A404020A" + aid), false));
        boolean all = true;
        for (int ins = 0x70; ins <= 0x78; ins++) {
            all &= LmsCardRun.allowed(new byte[] {(byte) 0x80, (byte) ins, 0, 0, 0}, true);
            all &= !LmsCardRun.allowed(new byte[] {(byte) 0x80, (byte) ins, 0, 0, 0}, false);
        }
        check("guard: CLA 80 INS 70 to 78 only after the applet is selected", all);
        boolean none = true;
        for (int ins = 0; ins < 256; ins++) {
            if (ins >= 0x70 && ins <= 0x78) {
                continue;
            }
            none &= !LmsCardRun.allowed(new byte[] {(byte) 0x80, (byte) ins, 0, 0, 0}, true);
        }
        check("guard: every other CLA 80 instruction is refused (INSTALL E6, DELETE E4, SET STATUS F0, PUT KEY D8, "
                + "INITIALIZE UPDATE 50 among them)", none);
        boolean otherCla = true;
        for (int cla : new int[] {0x00, 0x84, 0x81, 0x04, 0xC0, 0xE0}) {
            for (int ins = 0x70; ins <= 0x78; ins++) {
                otherCla &= !LmsCardRun.allowed(new byte[] {(byte) cla, (byte) ins, 0, 0, 0}, true);
            }
        }
        check("guard: the applet's instructions under any other class byte (secure messaging, other channels) are refused",
                otherCla);
        check("guard: a short command is refused", !LmsCardRun.allowed(new byte[] {(byte) 0x80, 0x78}, true));
        check("guard: MANAGE CHANNEL to open one channel (the card picks it) is sent", LmsCardRun.allowed(hex("0070000001"), true));
        check("guard: MANAGE CHANNEL to close channel 1 to 3 is sent", LmsCardRun.allowed(hex("00708001"), true)
                && LmsCardRun.allowed(hex("00708003"), true));
        check("guard: other MANAGE CHANNEL forms are refused (open a named channel, close the basic one or channel 4)",
                !LmsCardRun.allowed(hex("0070000100"), true) && !LmsCardRun.allowed(hex("00708000"), true)
                        && !LmsCardRun.allowed(hex("00708004"), true) && !LmsCardRun.allowed(hex("007080010000"), true));
        check("guard: SELECT of the applet on channel 1 to 3 is sent", LmsCardRun.allowed(hex("01A404000A" + aid), true)
                && LmsCardRun.allowed(hex("03A404000A" + aid), true));
        check("guard: SELECT of the card manager on another channel, or on channel 4 and up, is refused",
                !LmsCardRun.allowed(hex("01A4040008 A000000151000000"), true)
                        && !LmsCardRun.allowed(hex("40A404000A" + aid), true) && !LmsCardRun.allowed(hex("04A404000A" + aid), true));

        byte[] message = LmsCardRun.apdu(0x74, 0, 0, new byte[] {1, 2, 3}, 0);
        check("0x74 goes as case 3 (data, no Le)", message.length == 8 && message[4] == 3);
        byte[] read = LmsCardRun.apdu(0x76, 0x12, 0x34, null, 0xF0);
        check("0x76 goes as case 2 with Le", read.length == 5 && read[2] == 0x12 && read[3] == 0x34 && (read[4] & 0xFF) == 0xF0);

        System.out.println("failures: " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }
}
