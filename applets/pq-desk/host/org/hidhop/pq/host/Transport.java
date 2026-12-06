// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq.host;

/** Sends one command APDU and returns the response, data followed by the two status bytes. */
interface Transport extends AutoCloseable {
    byte[] transmit(byte[] apdu) throws Exception;

    /** What the commands go to, for the output. */
    String describe();

    @Override
    void close() throws Exception;
}
