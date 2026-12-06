// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package javacardx.framework.util.intx;

/**
 * Desk stand-in for the Java Card 3.0.4+ class of the same name, which
 * jCardSim 2.2.2 doesn't provide. Used on the test classpath only: on a card
 * the platform's own class is used. Transient arrays become plain arrays here;
 * the applet counts the transient bytes it asks for itself.
 */
public final class JCint {
    private JCint() {
    }

    public static int[] makeTransientIntArray(short length, byte event) {
        return new int[length];
    }
}
