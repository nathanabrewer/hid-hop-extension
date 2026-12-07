// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms.host;

/** Sends one command APDU and returns the response, data followed by the two status bytes. */
public interface Transport extends AutoCloseable {
    /** Thrown when the card left the reader during a command. */
    final class CardGone extends Exception {
        public CardGone(String why) {
            super(why);
        }
    }

    byte[] transmit(byte[] apdu) throws Exception;

    /** Waits up to timeoutMs for the card to be back and connects to it again; false if it isn't. */
    boolean reconnect(long timeoutMs) throws Exception;

    /** Whether the card may be pulled from now on (a desk transport emulates pulls only then). */
    default void pullsExpected(boolean expected) {
    }

    /** The operator has been asked to pull the card now (a desk transport does it at the next command). */
    default void operatorPull() {
    }

    /** What the commands go to, for the output. */
    String describe();

    @Override
    void close() throws Exception;
}
