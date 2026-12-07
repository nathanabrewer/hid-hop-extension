// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms.host;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.TerminalFactory;

/** A card on a PC/SC reader, chosen by a part of the reader's name; it may be taken off and put back. */
final class PcscTransport implements Transport {
    private final CardTerminal terminal;
    private Card card;
    private CardChannel channel;

    PcscTransport(String readerPart) throws Exception {
        List<CardTerminal> match = new ArrayList<>();
        for (CardTerminal t : readers()) {
            if (t.getName().toLowerCase(Locale.ROOT).contains(readerPart.toLowerCase(Locale.ROOT))) {
                match.add(t);
            }
        }
        if (match.size() != 1) {
            throw new IllegalArgumentException(match.size() + " readers match \"" + readerPart + "\"; readers: " + names());
        }
        terminal = match.get(0);
        if (!terminal.isCardPresent()) {
            throw new IllegalStateException("no card on " + terminal.getName());
        }
        connect();
    }

    private void connect() throws CardException {
        card = terminal.connect("*");
        channel = card.getBasicChannel();
    }

    static List<CardTerminal> readers() throws Exception {
        if (System.getProperty("os.name", "").startsWith("Mac")
                && System.getProperty("sun.security.smartcardio.library") == null) {
            // The JDK doesn't find macOS's PC/SC library by itself on recent macOS.
            System.setProperty("sun.security.smartcardio.library",
                    "/System/Library/Frameworks/PCSC.framework/Versions/Current/PCSC");
        }
        return TerminalFactory.getDefault().terminals().list();
    }

    static String names() throws Exception {
        List<String> n = new ArrayList<>();
        for (CardTerminal t : readers()) {
            n.add(t.getName());
        }
        return n.toString();
    }

    @Override
    public byte[] transmit(byte[] apdu) throws Exception {
        try {
            return channel.transmit(new CommandAPDU(apdu)).getBytes();
        } catch (CardException | IllegalStateException e) {
            // The card left the reader, or left and came back (a reset): either way the
            // command got no answer and the card has lost power since the last one.
            boolean present;
            try {
                present = terminal.isCardPresent();
            } catch (CardException e2) {
                present = false;
            }
            throw new CardGone((present ? "card reset: " : "card removed: ") + e.getMessage());
        }
    }

    @Override
    public boolean reconnect(long timeoutMs) throws Exception {
        try {
            card.disconnect(false);
        } catch (Exception ignored) {
            // the card is gone already
        }
        if (!terminal.waitForCardPresent(timeoutMs)) {
            return false;
        }
        // A card just put back on the reader may not answer the first connect yet.
        for (int tries = 0; ; tries++) {
            try {
                connect();
                return true;
            } catch (CardException e) {
                if (tries == 4) {
                    throw e;
                }
                Thread.sleep(300);
            }
        }
    }

    @Override
    public String describe() {
        return "the card on " + terminal.getName() + " (protocol " + card.getProtocol() + ", ATR "
                + java.util.HexFormat.of().formatHex(card.getATR().getBytes()) + ")";
    }

    @Override
    public void close() throws Exception {
        card.disconnect(false);
    }
}
