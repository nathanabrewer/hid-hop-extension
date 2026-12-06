// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq.host;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The card's own cryptography, for signing besides FIDO2: P-256 ECDSA with a
 * key made on the card, AES-256 (a key made on the card, and known-answer
 * tests with invented keys), SHA-256 per 64-byte block, RSA-2048, and a sweep
 * of the algorithm ids the card accepts. Each result is checked here against
 * the JDK or a published vector. A capability test on a test card; every key
 * is made on the card or invented, and only public keys leave the card.
 */
final class CardCapabilities {
    private static final HexFormat HEX = HexFormat.of();
    private final CardTiming ct;
    private final Random rnd = new Random(20261206L);   // invented data only
    private final List<String> refused = new ArrayList<>();

    CardCapabilities(CardTiming ct) {
        this.ct = ct;
    }

    /** What a status word 6F1r or 6F2r means. */
    static String reason(int sw) {
        int r = sw & 0x0F;
        if ((sw & 0xFFF0) == 0x6F10) {
            String[] n = {"?", "ILLEGAL_VALUE", "UNINITIALIZED_KEY", "NO_SUCH_ALGORITHM", "INVALID_INIT", "ILLEGAL_USE"};
            return "CryptoException " + (r < n.length ? n[r] : Integer.toString(r));
        }
        if ((sw & 0xFFF0) == 0x6F20) {
            String[] n = {"?", "ILLEGAL_VALUE", "NO_TRANSIENT_SPACE", "ILLEGAL_TRANSIENT", "ILLEGAL_AID", "NO_RESOURCE",
                "ILLEGAL_USE"};
            return "SystemException " + (r < n.length ? n[r] : Integer.toString(r));
        }
        return String.format("status %04X", sw);
    }

    /** Sends one command; a refusal of the algorithm (6F1x, 6F2x) is recorded and returns null. */
    private byte[] tryOne(String what, byte[] apdu, long[] nanos) throws Exception {
        long s = System.nanoTime();
        byte[] r = ct.send(apdu);
        if (nanos != null) {
            nanos[0] = System.nanoTime() - s;
        }
        int sw = CardTiming.sw(r);
        if ((sw & 0xFFE0) == 0x6F00) {
            refused.add(what + ": " + reason(sw));
            System.out.println("     " + what + ": refused by the card, " + reason(sw));
            return null;
        }
        return ct.ok(r, what);
    }

    void run(int reps, int permReps, boolean skipRsa) throws Exception {
        System.out.println();
        System.out.println("-- the card's own cryptography (capability test)");
        ct.section("P-256", () -> p256(reps));
        ct.section("AES", () -> aes(reps));
        ct.section("SHA-256 slope", () -> sha256(permReps));
        if (skipRsa) {
            System.out.println("RSA-2048: skipped (--skip-rsa)");
        } else {
            ct.section("RSA-2048", () -> rsa(reps));
        }
        ct.section("algorithm sweep", this::sweep);
        System.out.println(refused.isEmpty() ? "refused by the card: nothing asked for above"
                : "refused by the card: " + String.join("; ", refused));
    }

    /** The host's own P-256 path, on a key and signature the JDK makes. */
    private static boolean p256SelfTest() throws Exception {
        java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        java.security.KeyPair kp = g.generateKeyPair();
        ECPoint q = ((java.security.interfaces.ECPublicKey) kp.getPublic()).getW();
        byte[] w = new byte[65];
        w[0] = 0x04;
        byte[] x = q.getAffineX().toByteArray(), y = q.getAffineY().toByteArray();
        System.arraycopy(x, Math.max(0, x.length - 32), w, 1 + Math.max(0, 32 - x.length), Math.min(32, x.length));
        System.arraycopy(y, Math.max(0, y.length - 32), w, 33 + Math.max(0, 32 - y.length), Math.min(32, y.length));
        byte[] msg = "an invented message".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(kp.getPrivate());
        s.update(msg);
        byte[] sig = s.sign();
        byte[] other = msg.clone();
        other[0] ^= 1;
        PublicKey pub = p256Key(w);
        return verify("SHA256withECDSA", pub, msg, sig) && !verify("SHA256withECDSA", pub, other, sig);
    }

    private void p256(int reps) throws Exception {
        ct.check("the host's P-256 import and ECDSA check work on a key the JDK made", p256SelfTest(), "");
        List<Long> keygen = new ArrayList<>(), sign = new ArrayList<>();
        long[] t = new long[1];
        byte[] w = null;
        for (int i = 0; i < reps; i++) {
            w = tryOne("P-256 key generation", CardTiming.apdu(0x30, 0, 0, new byte[0], 0, 0), t);
            if (w == null) {
                return;
            }
            keygen.add(t[0]);
        }
        ct.check("P-256: the card's public point is 65 bytes, uncompressed", w.length == 65 && w[0] == 0x04,
                HEX.formatHex(w));
        PublicKey pub = p256Key(w);
        byte[] msg = new byte[200];
        rnd.nextBytes(msg);
        boolean allGood = true;
        for (int i = 0; i < reps; i++) {
            byte[] sig = tryOne("ECDSA with SHA-256", CardTiming.apdu(0x31, 0, 0, msg, 0, msg.length), t);
            if (sig == null) {
                return;
            }
            sign.add(t[0]);
            allGood &= verify("SHA256withECDSA", pub, msg, sig);
        }
        ct.check("ECDSA P-256 with SHA-256 on the card: the JDK verifies every signature against the exported key",
                allGood, "");
        // A message over several commands: the card hashes as it goes.
        byte[] longMsg = new byte[600];
        rnd.nextBytes(longMsg);
        byte[] sig = null;
        for (int off = 0; off < longMsg.length; off += CardTiming.CHUNK) {
            int len = Math.min(CardTiming.CHUNK, longMsg.length - off);
            boolean last = off + len == longMsg.length;
            sig = ct.ok(ct.send(CardTiming.apdu(0x31, (off > 0 ? 0x02 : 0) | (last ? 0 : 0x01), 0, longMsg, off, len)),
                    "ECDSA over several commands");
        }
        ct.check("ECDSA over a 600-byte message in three commands verifies", verify("SHA256withECDSA", pub, longMsg, sig),
                "");
        byte[] other = msg.clone();
        other[0] ^= 1;
        ct.check("and a changed message does not", !verify("SHA256withECDSA", pub, other, sig), "");
        System.out.println("P-256 key generation on the card: " + CardTiming.spread(keygen));
        System.out.println("ECDSA P-256 sign, 200-byte message, hashed on the card: " + CardTiming.spread(sign));
    }

    private static PublicKey p256Key(byte[] w) throws Exception {
        AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
        ap.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
        ECPoint q = new ECPoint(new BigInteger(1, Arrays.copyOfRange(w, 1, 33)), new BigInteger(1, Arrays.copyOfRange(w, 33, 65)));
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(q, spec));
    }

    private static boolean verify(String alg, PublicKey pub, byte[] msg, byte[] sig) {
        try {
            Signature v = Signature.getInstance(alg);
            v.initVerify(pub);
            v.update(msg);
            return v.verify(sig);
        } catch (Exception e) {
            return false;
        }
    }

    private void aes(int reps) throws Exception {
        long[] t = new long[1];
        List<Long> keygen = new ArrayList<>();
        for (int i = 0; i < reps; i++) {
            if (tryOne("AES-256 key from the card's random generator", CardTiming.apdu(0x40, 0, 0, new byte[0], 0, 0), t)
                    == null) {
                return;
            }
            keygen.add(t[0]);
        }
        System.out.println("AES-256 key made on the card: " + CardTiming.spread(keygen));
        byte[] plain = new byte[240];
        rnd.nextBytes(plain);
        for (int mode = 0; mode < 2; mode++) {
            String name = mode == 0 ? "ECB" : "CBC";
            List<Long> enc = new ArrayList<>(), dec = new ArrayList<>();
            boolean round = true;
            for (int i = 0; i < reps; i++) {
                byte[] c = tryOne("AES-256-" + name + " encrypt", CardTiming.apdu(0x41, mode, 0, plain, 0, plain.length), t);
                if (c == null) {
                    break;
                }
                enc.add(t[0]);
                byte[] p = tryOne("AES-256-" + name + " decrypt", CardTiming.apdu(0x41, mode, 1, c, 0, c.length), t);
                if (p == null) {
                    break;
                }
                dec.add(t[0]);
                round &= Arrays.equals(p, plain) && !Arrays.equals(c, plain);
            }
            if (!enc.isEmpty()) {
                ct.check("AES-256-" + name + " with the card's own key: 240 bytes encrypt and decrypt back", round, "");
                System.out.println("AES-256-" + name + ", 240 bytes, encrypt: " + CardTiming.spread(enc));
                System.out.println("AES-256-" + name + ", 240 bytes, decrypt: " + CardTiming.spread(dec));
            }
        }

        // Known answers, with an invented key the host also holds.
        byte[] key = new byte[32];
        rnd.nextBytes(key);
        ct.ok(ct.send(CardTiming.apdu(0x42, 0, 0, key, 0, key.length)), "loading an invented AES-256 key");
        for (int mode = 0; mode < 2; mode++) {
            String name = mode == 0 ? "ECB" : "CBC";
            byte[] c = tryOne("AES-256-" + name + " known answer", CardTiming.apdu(0x43, mode, 0, plain, 0, plain.length), null);
            if (c != null) {
                ct.check("AES-256-" + name + " encryption matches the JDK's, with an invented key",
                        Arrays.equals(c, jdkAes(name, Cipher.ENCRYPT_MODE, key, plain)), HEX.formatHex(c, 0, 16));
                byte[] p = ct.ok(ct.send(CardTiming.apdu(0x43, mode, 1, c, 0, c.length)), "AES-256-" + name + " decrypt");
                ct.check("AES-256-" + name + " decryption gives the data back", Arrays.equals(p, plain), "");
            }
        }
        cmac(key, reps);
    }

    private static byte[] jdkAes(String mode, int dir, byte[] key, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/" + mode + "/NoPadding");
        if (mode.equals("CBC")) {
            c.init(dir, new SecretKeySpec(key, "AES"), new IvParameterSpec(new byte[16]));
        } else {
            c.init(dir, new SecretKeySpec(key, "AES"));
        }
        return c.doFinal(data);
    }

    // RFC 4493's examples (AES-128), for the host's own CMAC and then the card's.
    private static final byte[] RFC4493_KEY = HEX.parseHex("2b7e151628aed2a6abf7158809cf4f3c");
    private static final byte[] RFC4493_MSG = HEX.parseHex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            + "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    private static final int[] RFC4493_LEN = {0, 16, 40, 64};
    private static final String[] RFC4493_MAC = {
        "bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c",
        "dfa66747de9ae63030ca32611497c827", "51f0bebf7e3b9d92fc49741779363cfe"};

    /** AES-CMAC (RFC 4493) over the JDK's AES. */
    static byte[] cmac(byte[] key, byte[] msg) throws Exception {
        Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        byte[] k1 = dbl(aes.doFinal(new byte[16]));
        byte[] k2 = dbl(k1);
        int n = Math.max(1, (msg.length + 15) / 16);
        boolean complete = msg.length > 0 && msg.length % 16 == 0;
        byte[] last = new byte[16];
        int lastOff = (n - 1) * 16;
        if (complete) {
            for (int i = 0; i < 16; i++) {
                last[i] = (byte) (msg[lastOff + i] ^ k1[i]);
            }
        } else {
            int rem = msg.length - lastOff;
            for (int i = 0; i < 16; i++) {
                byte b = i < rem ? msg[lastOff + i] : (i == rem ? (byte) 0x80 : 0);
                last[i] = (byte) (b ^ k2[i]);
            }
        }
        byte[] x = new byte[16];
        for (int blk = 0; blk < n - 1; blk++) {
            for (int i = 0; i < 16; i++) {
                x[i] ^= msg[blk * 16 + i];
            }
            x = aes.doFinal(x);
        }
        for (int i = 0; i < 16; i++) {
            x[i] ^= last[i];
        }
        return aes.doFinal(x);
    }

    private static byte[] dbl(byte[] l) {
        byte[] k = new byte[16];
        for (int i = 0; i < 16; i++) {
            k[i] = (byte) ((l[i] << 1) | (i < 15 ? (l[i + 1] & 0xFF) >>> 7 : 0));
        }
        if ((l[0] & 0x80) != 0) {
            k[15] ^= (byte) 0x87;
        }
        return k;
    }

    private void cmac(byte[] key256, int reps) throws Exception {
        boolean self = true;
        for (int i = 0; i < 4; i++) {
            self &= HEX.formatHex(cmac(RFC4493_KEY, Arrays.copyOf(RFC4493_MSG, RFC4493_LEN[i]))).equals(RFC4493_MAC[i]);
        }
        ct.check("the host's AES-CMAC gives RFC 4493's four example MACs", self, "");
        byte[] msg = new byte[100];
        rnd.nextBytes(msg);
        long[] t = new long[1];
        byte[] mac = tryOne("AES-CMAC", CardTiming.apdu(0x43, 2, 0, msg, 0, msg.length), t);
        if (mac == null) {
            return;
        }
        ct.check("AES-256-CMAC on the card matches the host's, with an invented key", Arrays.equals(mac, cmac(key256, msg)),
                HEX.formatHex(mac));
        List<Long> times = new ArrayList<>();
        for (int i = 0; i < reps; i++) {
            long s = System.nanoTime();
            ct.ok(ct.send(CardTiming.apdu(0x43, 2, 0, msg, 0, msg.length)), "AES-CMAC");
            times.add(System.nanoTime() - s);
        }
        System.out.println("AES-256-CMAC, 100 bytes: " + CardTiming.spread(times));
        ct.ok(ct.send(CardTiming.apdu(0x42, 0, 0, RFC4493_KEY, 0, 16)), "loading RFC 4493's example key");
        boolean rfc = true;
        for (int i = 0; i < 4; i++) {
            byte[] m = ct.ok(ct.send(CardTiming.apdu(0x43, 2, 0, RFC4493_MSG, 0, RFC4493_LEN[i])), "AES-CMAC example");
            rfc &= HEX.formatHex(m).equals(RFC4493_MAC[i]);
        }
        ct.check("AES-128-CMAC on the card gives RFC 4493's four example MACs", rfc, "");
    }

    private void sha256(int permReps) throws Exception {
        byte[] block = new byte[64];
        rnd.nextBytes(block);
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        for (int i = 0; i < 16; i++) {
            md.update(block);
        }
        byte[] want = md.digest();
        byte[] got = tryOne("SHA-256", CardTiming.apdu(0x44, 16, 0, block, 0, 64), null);
        if (got == null) {
            return;
        }
        ct.check("SHA-256 on the card over 16 blocks matches the JDK", Arrays.equals(got, want), HEX.formatHex(got));
        int[] counts = {1, 16, 64, 255};
        List<double[]> points = new ArrayList<>();
        List<Long> ones = null, last = null;
        for (int n : counts) {
            List<Long> times = new ArrayList<>();
            for (int i = 0; i < permReps; i++) {
                long s = System.nanoTime();
                ct.ok(ct.send(CardTiming.apdu(0x44, n, 0, block, 0, 64)), "SHA-256 blocks");
                long d = System.nanoTime() - s;
                times.add(d);
                points.add(new double[] {n, d});
            }
            System.out.println("     SHA-256 of " + n + " blocks: " + CardTiming.spread(times));
            if (n == 1) {
                ones = times;
            }
            last = times;
        }
        double slope = CardTiming.slope(points);
        System.out.println("SHA-256 on the card, one 64-byte block: " + CardTiming.ms(slope) + " (least-squares slope over "
                + points.size() + " commands)");
        double base = CardTiming.median(ones);
        List<Double> per = new ArrayList<>();
        for (long d : last) {
            per.add((d - base) / 254.0);
        }
        System.out.println("SHA-256 on the card, one 64-byte block, per 255-block command: " + CardTiming.spread(per));
    }

    private void rsa(int reps) throws Exception {
        long[] t = new long[1];
        List<Long> keygen = new ArrayList<>();
        for (int i = 0; i < reps; i++) {
            if (tryOne("RSA-2048 key generation", CardTiming.apdu(0x58, 0, 0, new byte[0], 0, 0), t) == null) {
                return;
            }
            keygen.add(t[0]);
        }
        byte[] n = new byte[256];
        System.arraycopy(ct.ok(ct.send(CardTiming.apdu(0x5A, 0, 0, new byte[0], 0, 0)), "modulus"), 0, n, 0, 128);
        System.arraycopy(ct.ok(ct.send(CardTiming.apdu(0x5A, 1, 0, new byte[0], 0, 0)), "modulus"), 0, n, 128, 128);
        byte[] e = ct.ok(ct.send(CardTiming.apdu(0x5A, 2, 0, new byte[0], 0, 0)), "exponent");
        BigInteger modulus = new BigInteger(1, n);
        ct.check("RSA-2048: the card's modulus has 2,048 bits", modulus.bitLength() == 2048, modulus.bitLength() + " bits");
        System.out.println("RSA-2048 (CRT) key generation on the card: " + CardTiming.spread(keygen)
                + ", public exponent " + new BigInteger(1, e));
        PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, new BigInteger(1, e)));
        byte[] msg = new byte[200];
        rnd.nextBytes(msg);
        List<Long> sign = new ArrayList<>();
        boolean good = true;
        for (int i = 0; i < reps; i++) {
            if (tryOne("RSA-2048 PKCS#1 v1.5 with SHA-256", CardTiming.apdu(0x59, 0, 0, msg, 0, msg.length), t) == null) {
                return;
            }
            sign.add(t[0]);
            byte[] sig = new byte[256];
            System.arraycopy(ct.ok(ct.send(CardTiming.apdu(0x5A, 3, 0, new byte[0], 0, 0)), "signature"), 0, sig, 0, 128);
            System.arraycopy(ct.ok(ct.send(CardTiming.apdu(0x5A, 4, 0, new byte[0], 0, 0)), "signature"), 0, sig, 128, 128);
            good &= verify("SHA256withRSA", pub, msg, sig);
        }
        ct.check("RSA-2048 with SHA-256 on the card: the JDK verifies every signature against the exported key", good, "");
        System.out.println("RSA-2048 sign, 200-byte message, hashed on the card: " + CardTiming.spread(sign));
    }

    /** One probe: its name and the four bytes sent. */
    private record Probe(String name, int kind, int a, int b, int c) {
    }

    private static List<Probe> probes() {
        List<Probe> p = new ArrayList<>();
        String[][] md = {{"SHA-1", "1"}, {"SHA-224", "7"}, {"SHA-256", "4"}, {"SHA-384", "5"}, {"SHA-512", "6"},
            {"SHA3-224", "8"}, {"SHA3-256", "9"}, {"SHA3-384", "10"}, {"SHA3-512", "11"}};
        for (String[] m : md) {
            p.add(new Probe("MessageDigest " + m[0], 1, Integer.parseInt(m[1]), 0, 0));
        }
        String[][] sig = {{"ECDSA_SHA", "17"}, {"ECDSA_SHA_224", "37"}, {"ECDSA_SHA_256", "33"}, {"ECDSA_SHA_384", "34"},
            {"ECDSA_SHA_512", "38"}, {"RSA_SHA_PKCS1", "10"}, {"RSA_SHA_256_PKCS1", "40"}, {"RSA_SHA_384_PKCS1", "41"},
            {"RSA_SHA_512_PKCS1", "42"}, {"RSA_SHA_PKCS1_PSS", "21"}, {"RSA_SHA_256_PKCS1_PSS", "44"},
            {"AES_MAC_128_NOPAD", "18"}, {"AES_MAC_256_NOPAD", "36"}, {"AES_CMAC_128", "49"}, {"HMAC_SHA1", "24"},
            {"HMAC_SHA_256", "25"}, {"HMAC_SHA_384", "26"}, {"HMAC_SHA_512", "27"}};
        for (String[] s : sig) {
            p.add(new Probe("Signature " + s[0], 2, Integer.parseInt(s[1]), 0, 0));
        }
        String[][] ci = {{"AES_BLOCK_128_CBC_NOPAD", "13"}, {"AES_BLOCK_128_ECB_NOPAD", "14"}, {"AES_CBC_ISO9797_M2", "23"},
            {"AES_CBC_PKCS5", "24"}, {"AES_ECB_PKCS5", "27"}, {"AES_CTR", "-16"}, {"RSA_PKCS1", "10"}, {"RSA_NOPAD", "12"},
            {"RSA_PKCS1_OAEP", "15"}};
        for (String[] c : ci) {
            p.add(new Probe("Cipher " + c[0], 3, Integer.parseInt(c[1]), 0, 0));
        }
        String[][] ka = {{"EC_SVDP_DH", "1"}, {"EC_SVDP_DHC", "2"}, {"EC_SVDP_DH_PLAIN", "3"}, {"EC_SVDP_DHC_PLAIN", "4"},
            {"EC_PACE_GM", "5"}, {"EC_SVDP_DH_PLAIN_XY", "6"}, {"DH_PLAIN", "7"}, {"XDH", "8"}};
        for (String[] k : ka) {
            p.add(new Probe("KeyAgreement " + k[0], 4, Integer.parseInt(k[1]), 0, 0));
        }
        int[][] kb = {{15, 128}, {15, 192}, {15, 256}, {14, 256}, {12, 224}, {12, 256}, {12, 384}, {12, 521}, {11, 256},
            {6, 2048}, {6, 3072}, {6, 4096}, {4, 2048}, {4, 4096}, {21, 64}};
        String[] kbName = {"AES 128", "AES 192", "AES 256", "AES 256 in RAM (deselect)", "EC FP private 224",
            "EC FP private 256", "EC FP private 384", "EC FP private 521", "EC FP public 256", "RSA CRT private 2048",
            "RSA CRT private 3072", "RSA CRT private 4096", "RSA public 2048", "RSA public 4096", "HMAC 64-byte"};
        for (int i = 0; i < kb.length; i++) {
            p.add(new Probe("KeyBuilder " + kbName[i], 5, kb[i][0], kb[i][1] >> 8, kb[i][1] & 0xFF));
        }
        String[][] rd = {{"PSEUDO_RANDOM", "1"}, {"SECURE_RANDOM", "2"}, {"TRNG", "3"}, {"PRESEEDED_DRBG", "4"},
            {"FAST", "5"}, {"KEYGENERATION", "6"}};
        for (String[] r : rd) {
            p.add(new Probe("RandomData " + r[0], 6, Integer.parseInt(r[1]), 0, 0));
        }
        return p;
    }

    private void sweep() throws Exception {
        List<Probe> all = probes();
        byte[] res = new byte[all.size()];
        for (int off = 0; off < all.size(); off += 60) {
            int n = Math.min(60, all.size() - off);
            byte[] data = new byte[4 * n];
            for (int i = 0; i < n; i++) {
                Probe p = all.get(off + i);
                data[4 * i] = (byte) p.kind();
                data[4 * i + 1] = (byte) p.a();
                data[4 * i + 2] = (byte) p.b();
                data[4 * i + 3] = (byte) p.c();
            }
            boolean last = off + n == all.size();
            byte[] r = ct.ok(ct.send(CardTiming.apdu(0x60, last ? 0 : 1, 0, data, 0, data.length)), "algorithm sweep");
            if (r.length != n) {
                throw new IllegalStateException("sweep answered " + r.length + " bytes for " + n + " probes");
            }
            System.arraycopy(r, 0, res, off, n);
        }
        List<String> yes = new ArrayList<>(), no = new ArrayList<>();
        for (int i = 0; i < all.size(); i++) {
            int v = res[i] & 0xFF;
            if (v == 0) {
                yes.add(all.get(i).name());
            } else {
                no.add(all.get(i).name() + " (" + sweepReason(v) + ")");
            }
        }
        System.out.println("algorithm sweep, " + all.size() + " ids asked:");
        System.out.println("  available: " + String.join(", ", yes));
        System.out.println("  not available: " + (no.isEmpty() ? "none" : String.join(", ", no)));
        int sw = CardTiming.sw(ct.send(CardTiming.apdu(0x60, 0, 0, new byte[4], 0, 4)));
        ct.check("a second sweep is refused (6985): it runs once per install", sw == 0x6985, String.format("%04X", sw));
    }

    private static String sweepReason(int v) {
        if (v == 0xFD) {
            return "unknown probe kind";
        }
        if (v == 0xFE) {
            return "another exception";
        }
        if ((v & 0xF0) == 0x10) {
            return reason(0x6F10 | (v & 0x0F)).replace("CryptoException ", "");
        }
        if ((v & 0xF0) == 0x20) {
            return reason(0x6F20 | (v & 0x0F));
        }
        return String.format("card exception, reason %d", v & 0x0F);
    }
}
