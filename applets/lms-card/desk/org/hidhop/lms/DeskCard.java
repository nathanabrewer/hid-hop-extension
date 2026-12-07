// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.lms;

import com.licel.jcardsim.base.Simulator;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import javacard.framework.AID;
import javacard.framework.Applet;
import javacard.framework.JCSystem;

/**
 * What a card does at power-up and on a deselect, which jCardSim 2.2.2 does
 * not: it keeps lists of transient arrays but never clears them, and its
 * abortTransaction only resets the depth, with no rollback. Desk tests only.
 *
 * - On a reset, every desk applet's transient arrays are cleared; on a
 *   deselect, the deselected applet's clear-on-deselect arrays (each desk
 *   applet does that itself after its own deselect()).
 * - A transaction a tear left open is rolled back: the applet calls its
 *   tear hook at a named point just before each beginTransaction, where the
 *   desk applet saves its persistent state (every field the applet's classes
 *   declare, below Applet, that isn't a transient array or a crypto object);
 *   a reset with a transaction still open puts that state back. Between that
 *   point and the commit the applet writes persistent memory only through
 *   transactional writes, so this is the rollback a card does.
 *
 * The canary in LmsDeskTest checks this model before any test relies on it.
 */
final class DeskCard {
    private static Object saved;
    private static final List<Object[]> state = new ArrayList<>();

    private DeskCard() {
    }

    /** Saves the applet's persistent state: called just before it begins a transaction. */
    static void beforeTransaction(Applet applet) {
        state.clear();
        saved = applet;
        for (Class<?> c = applet.getClass(); c != Applet.class; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers())) {
                    continue;
                }
                f.setAccessible(true);
                try {
                    Object v = f.get(applet);
                    if (f.getType().isPrimitive()) {
                        state.add(new Object[] {f, v});
                    } else if (v != null && v.getClass().isArray() && JCSystem.isTransient(v) == JCSystem.NOT_A_TRANSIENT_OBJECT) {
                        state.add(new Object[] {f, deepCopy(v)});
                    }
                } catch (IllegalAccessException e) {
                    throw new IllegalStateException(e);
                }
            }
        }
    }

    private static Object deepCopy(Object array) {
        int n = Array.getLength(array);
        Object copy = Array.newInstance(array.getClass().getComponentType(), n);
        for (int k = 0; k < n; k++) {
            Object e = Array.get(array, k);
            Array.set(copy, k, e != null && e.getClass().isArray() ? deepCopy(e) : e);
        }
        return copy;
    }

    /** Copies the saved contents back into the same arrays (the applet keeps its references). */
    private static void restoreInto(Object array, Object copy) {
        int n = Array.getLength(array);
        for (int k = 0; k < n; k++) {
            Object e = Array.get(copy, k);
            if (e != null && e.getClass().isArray()) {
                restoreInto(Array.get(array, k), e);
            } else {
                Array.set(array, k, e);
            }
        }
    }

    private static void rollBack() {
        for (Object[] s : state) {
            Field f = (Field) s[0];
            try {
                if (f.getType().isPrimitive()) {
                    if (Modifier.isFinal(f.getModifiers())) {
                        continue;
                    }
                    f.set(saved, s[1]);
                } else {
                    restoreInto(f.get(saved), s[1]);
                }
            } catch (IllegalAccessException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /** The desk applets installed, whose transient memory a reset clears. */
    private static final List<Applet> applets = new ArrayList<>();

    static void register(Applet applet) {
        applets.add(applet);
    }

    /**
     * Zeroes the applet's own transient arrays of the given kinds (only the
     * arrays its fields hold: the simulator keeps its own runtime state in
     * transient arrays too, which a test must not touch).
     */
    static void clearTransient(Applet applet, boolean deselectOnly) {
        for (Class<?> c = applet.getClass(); c != Applet.class; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers()) || !f.getType().isArray()) {
                    continue;
                }
                f.setAccessible(true);
                try {
                    Object a = f.get(applet);
                    byte kind = a == null ? JCSystem.NOT_A_TRANSIENT_OBJECT : JCSystem.isTransient(a);
                    if (kind == JCSystem.CLEAR_ON_DESELECT || kind == JCSystem.CLEAR_ON_RESET && !deselectOnly) {
                        int n = Array.getLength(a);
                        Object zero = a instanceof boolean[] ? (Object) Boolean.FALSE : a instanceof Object[] ? null
                                : a instanceof short[] ? (Object) (short) 0 : (Object) (byte) 0;
                        for (int k = 0; k < n; k++) {
                            Array.set(a, k, zero);
                        }
                    }
                } catch (IllegalAccessException e) {
                    throw new IllegalStateException(e);
                }
            }
        }
    }

    /** The card loses power and comes back: an open transaction is rolled back, transient memory cleared. */
    static void powerCycle(Simulator sim, AID applet) {
        if (JCSystem.getTransactionDepth() != 0) {
            rollBack();
            while (JCSystem.getTransactionDepth() != 0) {
                JCSystem.abortTransaction();
            }
        }
        for (Applet a : applets) {
            clearTransient(a, false);
        }
        sim.reset();
        sim.selectApplet(applet);
    }

    /** Selects an applet; the desk applets clear their own clear-on-deselect memory when deselected. */
    static void select(Simulator sim, AID applet) {
        sim.selectApplet(applet);
    }
}
