// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq.host;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.TerminalFactory;

/** A card on a PC/SC reader, chosen by a part of the reader's name. */
final class PcscTransport implements Transport {
    private final Card card;
    private final CardChannel channel;
    private final String name;

    PcscTransport(String readerPart) throws Exception {
        List<CardTerminal> match = new ArrayList<>();
        for (CardTerminal t : readers()) {
            if (t.getName().toLowerCase(Locale.ROOT).contains(readerPart.toLowerCase(Locale.ROOT))) {
                match.add(t);
            }
        }
        if (match.size() != 1) {
            throw new IllegalArgumentException(match.size() + " readers match \"" + readerPart
                    + "\"; readers: " + names());
        }
        CardTerminal t = match.get(0);
        if (!t.isCardPresent()) {
            throw new IllegalStateException("no card on " + t.getName());
        }
        name = t.getName();
        card = t.connect("*");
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
        return channel.transmit(new CommandAPDU(apdu)).getBytes();
    }

    @Override
    public String describe() {
        return "the card on " + name + " (protocol " + card.getProtocol() + ", ATR "
                + java.util.HexFormat.of().formatHex(card.getATR().getBytes()) + ")";
    }

    @Override
    public void close() throws Exception {
        card.disconnect(false);
    }
}
