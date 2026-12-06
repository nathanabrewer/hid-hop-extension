// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

package org.hidhop.pq;

import javacard.framework.APDU;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.ECKey;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.RSAPublicKey;
import javacard.security.RandomData;
import javacard.security.Signature;
import javacardx.crypto.Cipher;

/**
 * What the card's own cryptography can do, for signing besides FIDO2: a
 * capability test on a test card, not a product path. Every key is made on
 * the card or is invented by the host; only public keys leave the card.
 *
 * Every object is made on first use, so the applet's install never depends
 * on an algorithm the card may lack. An algorithm the card refuses is
 * answered with its reason: 0x6F10 + CryptoException's reason (0x6F13 is
 * NO_SUCH_ALGORITHM), 0x6F20 + SystemException's.
 *
 * Commands (CLA 0x80; no INS that GlobalPlatform's card manager uses, such
 * as 0x50 INITIALIZE UPDATE, so the timing runner's guard stays exact):
 *   0x30 make a P-256 key pair; returns its public point W (65 bytes).
 *   0x31 ECDSA with SHA-256 (the card takes the hash) over the data, which
 *        may span commands (P1 0x01 more follows, 0x02 continues); the last
 *        command returns the DER signature.
 *   0x40 make an AES-256 key from the card's random generator (never sent).
 *   0x41 AES with that key: P1 0 ECB, 1 CBC (zero IV), P2 0 encrypt, 1 decrypt;
 *        data a multiple of 16 bytes, up to 240.
 *   0x42 load an invented AES key (16 or 32 bytes) for known-answer tests.
 *   0x43 AES with the invented key: P1 0 ECB, 1 CBC, 2 AES-CMAC (16-byte MAC
 *        of any data up to 255 bytes); P2 0 encrypt, 1 decrypt.
 *   0x44 SHA-256 of the 64-byte block in the data, repeated P1 times
 *        (1..255); returns the digest. The time per block is the slope.
 *   0x58 make an RSA-2048 (CRT) key pair.
 *   0x59 RSA-2048 PKCS#1 v1.5 with SHA-256 over the data (one command); the
 *        signature is kept for 0x5A.
 *   0x5A read: P1 0 and 1 the modulus's halves, 2 the public exponent, 3 and
 *        4 the last RSA signature's halves (128 bytes each).
 *   0x60 algorithm sweep: the data is a list of 4-byte probes (kind, then
 *        three bytes); the answer is one byte per probe: 0 supported, 0x1r
 *        CryptoException reason r, 0x2r SystemException reason r, 0x3r
 *        another card exception, 0xFE anything else, 0xFD an unknown kind.
 *        Kinds: 1 MessageDigest(id), 2 Signature(id), 3 Cipher(id),
 *        4 KeyAgreement(id), 5 KeyBuilder(type, length high, length low),
 *        6 RandomData(id). P1 0x01: the sweep goes on in the next command.
 *        A sweep runs once per install (6985 after that): each probe may
 *        leave an object in persistent memory, which is handed to the
 *        card's object deletion after every command.
 */
final class Capabilities {
    static final byte INS_EC_KEYGEN = 0x30;
    static final byte INS_EC_SIGN = 0x31;
    static final byte INS_AES_KEYGEN = 0x40;
    static final byte INS_AES_CARD = 0x41;
    static final byte INS_AES_KAT_KEY = 0x42;
    static final byte INS_AES_KAT = 0x43;
    static final byte INS_SHA256_BLOCKS = 0x44;
    static final byte INS_RSA_KEYGEN = 0x58;
    static final byte INS_RSA_SIGN = 0x59;
    static final byte INS_RSA_READ = 0x5A;
    static final byte INS_SWEEP = 0x60;

    // Algorithm ids newer than the desk simulator's API (Java Card 2.2.2), as
    // numbers, so the same source builds for the desk and for a 3.0.5 card.
    private static final byte SIG_ECDSA_SHA_256 = 33;
    private static final byte SIG_RSA_SHA_256_PKCS1 = 40;
    private static final byte SIG_AES_CMAC_128 = 49;
    private static final short LENGTH_EC_FP_256 = 256;

    private static final byte P1_MORE = 0x01;
    private static final byte P1_CONTINUE = 0x02;
    private static final short SW_CRYPTO = 0x6F10;
    private static final short SW_SYSTEM = 0x6F20;

    // secp256r1 (FIPS 186-4 D.1.2.3; SEC 2), set on the keys before they are made.
    private static final byte[] P256_P = {
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
    private static final byte[] P256_A = {
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFC};
    private static final byte[] P256_B = {
        0x5A, (byte) 0xC6, 0x35, (byte) 0xD8, (byte) 0xAA, 0x3A, (byte) 0x93, (byte) 0xE7,
        (byte) 0xB3, (byte) 0xEB, (byte) 0xBD, 0x55, 0x76, (byte) 0x98, (byte) 0x86, (byte) 0xBC,
        0x65, 0x1D, 0x06, (byte) 0xB0, (byte) 0xCC, 0x53, (byte) 0xB0, (byte) 0xF6,
        0x3B, (byte) 0xCE, 0x3C, 0x3E, 0x27, (byte) 0xD2, 0x60, 0x4B};
    private static final byte[] P256_G = {
        0x04,
        0x6B, 0x17, (byte) 0xD1, (byte) 0xF2, (byte) 0xE1, 0x2C, 0x42, 0x47,
        (byte) 0xF8, (byte) 0xBC, (byte) 0xE6, (byte) 0xE5, 0x63, (byte) 0xA4, 0x40, (byte) 0xF2,
        0x77, 0x03, 0x7D, (byte) 0x81, 0x2D, (byte) 0xEB, 0x33, (byte) 0xA0,
        (byte) 0xF4, (byte) 0xA1, 0x39, 0x45, (byte) 0xD8, (byte) 0x98, (byte) 0xC2, (byte) 0x96,
        0x4F, (byte) 0xE3, 0x42, (byte) 0xE2, (byte) 0xFE, 0x1A, 0x7F, (byte) 0x9B,
        (byte) 0x8E, (byte) 0xE7, (byte) 0xEB, 0x4A, 0x7C, 0x0F, (byte) 0x9E, 0x16,
        0x2B, (byte) 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, (byte) 0xCE,
        (byte) 0xCB, (byte) 0xB6, 0x40, 0x68, 0x37, (byte) 0xBF, 0x51, (byte) 0xF5};
    private static final byte[] P256_N = {
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x00, 0x00, 0x00, 0x00,
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
        (byte) 0xBC, (byte) 0xE6, (byte) 0xFA, (byte) 0xAD, (byte) 0xA7, 0x17, (byte) 0x9E, (byte) 0x84,
        (byte) 0xF3, (byte) 0xB9, (byte) 0xCA, (byte) 0xC2, (byte) 0xFC, 0x63, 0x25, 0x51};

    private KeyPair ec;
    private boolean ecReady;
    private Signature ecdsa;
    private AESKey aesCard;
    private boolean aesCardReady;
    private AESKey aesKat128;
    private AESKey aesKat256;
    private AESKey aesKat;              // the invented key last loaded
    private Cipher aesEcb;
    private Cipher aesCbc;
    private Signature aesCmac;
    private RandomData random;
    private MessageDigest sha256;
    private KeyPair rsa;
    private boolean rsaReady;
    private Signature rsaSig;
    private byte[] rsaOut;              // the last RSA signature, read with 0x5A
    private byte[] rsaMod;              // the modulus, read with 0x5A in halves
    private boolean rsaSigned;
    private boolean sweepDone;

    static boolean handles(byte ins) {
        return ins == INS_EC_KEYGEN || ins == INS_EC_SIGN || ins == INS_AES_KEYGEN || ins == INS_AES_CARD
                || ins == INS_AES_KAT_KEY || ins == INS_AES_KAT || ins == INS_SHA256_BLOCKS
                || ins == INS_RSA_KEYGEN || ins == INS_RSA_SIGN || ins == INS_RSA_READ || ins == INS_SWEEP;
    }

    void process(APDU apdu, byte[] buf, byte ins) {
        try {
            dispatch(apdu, buf, ins);
        } catch (CryptoException e) {
            ISOException.throwIt((short) (SW_CRYPTO | (e.getReason() & 0x0F)));
        } catch (SystemException e) {
            ISOException.throwIt((short) (SW_SYSTEM | (e.getReason() & 0x0F)));
        }
    }

    private void dispatch(APDU apdu, byte[] buf, byte ins) {
        byte p1 = buf[ISO7816.OFFSET_P1];
        byte p2 = buf[ISO7816.OFFSET_P2];
        if (ins == INS_EC_KEYGEN) {
            ecKeygen(apdu, buf);
        } else if (ins == INS_EC_SIGN) {
            ecSign(apdu, buf, p1);
        } else if (ins == INS_AES_KEYGEN) {
            aesKeygen(apdu, buf);
        } else if (ins == INS_AES_CARD) {
            if (!aesCardReady) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }
            aes(apdu, buf, aesCard, p1, p2);
        } else if (ins == INS_AES_KAT_KEY) {
            aesKatKey(apdu, buf);
        } else if (ins == INS_AES_KAT) {
            if (aesKat == null) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }
            aes(apdu, buf, aesKat, p1, p2);
        } else if (ins == INS_SHA256_BLOCKS) {
            sha256Blocks(apdu, buf, p1);
        } else if (ins == INS_RSA_KEYGEN) {
            rsaKeygen();
        } else if (ins == INS_RSA_SIGN) {
            rsaSign(apdu, buf);
        } else if (ins == INS_RSA_READ) {
            rsaRead(apdu, buf, p1);
        } else {
            sweep(apdu, buf, p1);
        }
    }

    private void ecKeygen(APDU apdu, byte[] buf) {
        if (ec == null) {
            // Keys built first and given the curve, then paired: the portable
            // way, since a card need not have a default curve.
            ECPublicKey pub = (ECPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC, LENGTH_EC_FP_256, false);
            ECPrivateKey priv = (ECPrivateKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE, LENGTH_EC_FP_256, false);
            setP256(pub);
            setP256(priv);
            ec = new KeyPair(pub, priv);
        }
        ECPublicKey pub = (ECPublicKey) ec.getPublic();
        ecReady = false;
        ec.genKeyPair();
        ecReady = true;
        short len = pub.getW(buf, (short) 0);
        apdu.setOutgoingAndSend((short) 0, len);
    }

    private static void setP256(ECKey k) {
        k.setFieldFP(P256_P, (short) 0, (short) P256_P.length);
        k.setA(P256_A, (short) 0, (short) P256_A.length);
        k.setB(P256_B, (short) 0, (short) P256_B.length);
        k.setG(P256_G, (short) 0, (short) P256_G.length);
        k.setR(P256_N, (short) 0, (short) P256_N.length);
        k.setK((short) 1);
    }

    private void ecSign(APDU apdu, byte[] buf, byte p1) {
        if (!ecReady) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (ecdsa == null) {
            ecdsa = Signature.getInstance(SIG_ECDSA_SHA_256, false);
        }
        if ((p1 & P1_CONTINUE) == 0) {
            ecdsa.init(ec.getPrivate(), Signature.MODE_SIGN);
        }
        short len = apdu.setIncomingAndReceive();
        if ((p1 & P1_MORE) != 0) {
            ecdsa.update(buf, ISO7816.OFFSET_CDATA, len);
            return;
        }
        short sigLen = ecdsa.sign(buf, ISO7816.OFFSET_CDATA, len, buf, (short) 0);
        apdu.setOutgoingAndSend((short) 0, sigLen);
    }

    private RandomData random() {
        if (random == null) {
            random = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        }
        return random;
    }

    private void aesKeygen(APDU apdu, byte[] buf) {
        if (aesCard == null) {
            aesCard = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_256, false);
        }
        aesCardReady = false;
        random().generateData(buf, (short) 0, (short) 32);
        aesCard.setKey(buf, (short) 0);
        Util.arrayFillNonAtomic(buf, (short) 0, (short) 32, (byte) 0);
        aesCardReady = true;
    }

    private void aesKatKey(APDU apdu, byte[] buf) {
        short len = apdu.setIncomingAndReceive();
        if (len == 16) {
            if (aesKat128 == null) {
                aesKat128 = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
            }
            aesKat = aesKat128;
        } else if (len == 32) {
            if (aesKat256 == null) {
                aesKat256 = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_256, false);
            }
            aesKat = aesKat256;
        } else {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        aesKat.setKey(buf, ISO7816.OFFSET_CDATA);
    }

    private void aes(APDU apdu, byte[] buf, AESKey key, byte mode, byte dir) {
        short len = apdu.setIncomingAndReceive();
        if (mode == 2) {
            if (aesCmac == null) {
                aesCmac = Signature.getInstance(SIG_AES_CMAC_128, false);
            }
            aesCmac.init(key, Signature.MODE_SIGN);
            short macLen = aesCmac.sign(buf, ISO7816.OFFSET_CDATA, len, buf, (short) 0);
            apdu.setOutgoingAndSend((short) 0, macLen);
            return;
        }
        if ((mode != 0 && mode != 1) || (dir != 0 && dir != 1)) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        if (len == 0 || (len & 0x0F) != 0 || len > 240) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        Cipher c;
        if (mode == 0) {
            if (aesEcb == null) {
                aesEcb = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
            }
            c = aesEcb;
        } else {
            if (aesCbc == null) {
                aesCbc = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
            }
            c = aesCbc;
        }
        c.init(key, dir == 0 ? Cipher.MODE_ENCRYPT : Cipher.MODE_DECRYPT);   // CBC: a zero IV
        short out = c.doFinal(buf, ISO7816.OFFSET_CDATA, len, buf, (short) 0);
        apdu.setOutgoingAndSend((short) 0, out);
    }

    private void sha256Blocks(APDU apdu, byte[] buf, byte p1) {
        short n = (short) (p1 & 0xFF);
        if (n == 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        short len = apdu.setIncomingAndReceive();
        if (len != 64) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (sha256 == null) {
            sha256 = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        }
        sha256.reset();
        for (short i = 1; i < n; i++) {
            sha256.update(buf, ISO7816.OFFSET_CDATA, (short) 64);
        }
        // The digest goes after the block, then to the start: no overlap.
        sha256.doFinal(buf, ISO7816.OFFSET_CDATA, (short) 64, buf, (short) (ISO7816.OFFSET_CDATA + 64));
        Util.arrayCopyNonAtomic(buf, (short) (ISO7816.OFFSET_CDATA + 64), buf, (short) 0, (short) 32);
        apdu.setOutgoingAndSend((short) 0, (short) 32);
    }

    private void rsaKeygen() {
        if (rsa == null) {
            rsa = new KeyPair(KeyPair.ALG_RSA_CRT, KeyBuilder.LENGTH_RSA_2048);
        }
        rsaReady = false;
        rsaSigned = false;
        rsa.genKeyPair();
        rsaReady = true;
    }

    private void rsaSign(APDU apdu, byte[] buf) {
        if (!rsaReady) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (rsaSig == null) {
            rsaSig = Signature.getInstance(SIG_RSA_SHA_256_PKCS1, false);
        }
        if (rsaOut == null) {
            rsaOut = new byte[256];
        }
        short len = apdu.setIncomingAndReceive();
        rsaSig.init(rsa.getPrivate(), Signature.MODE_SIGN);
        rsaSigned = false;
        rsaSig.sign(buf, ISO7816.OFFSET_CDATA, len, rsaOut, (short) 0);
        rsaSigned = true;
    }

    private void rsaRead(APDU apdu, byte[] buf, byte what) {
        if (!rsaReady) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        RSAPublicKey pub = (RSAPublicKey) rsa.getPublic();
        if (what == 0 || what == 1) {
            // 256 bytes: read out half at a time, so a small APDU buffer will
            // do. The buffer has room for a leading zero byte, which some
            // implementations (the desk simulator) put before the modulus.
            if (rsaMod == null) {
                rsaMod = new byte[260];
            }
            short len = pub.getModulus(rsaMod, (short) 0);
            if (len < 256) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            Util.arrayCopyNonAtomic(rsaMod, (short) (len - 256 + what * 128), buf, (short) 0, (short) 128);
            apdu.setOutgoingAndSend((short) 0, (short) 128);
        } else if (what == 2) {
            short len = pub.getExponent(buf, (short) 0);
            apdu.setOutgoingAndSend((short) 0, len);
        } else if (what == 3 || what == 4) {
            if (!rsaSigned) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }
            Util.arrayCopyNonAtomic(rsaOut, (short) ((what - 3) * 128), buf, (short) 0, (short) 128);
            apdu.setOutgoingAndSend((short) 0, (short) 128);
        } else {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }

    private void sweep(APDU apdu, byte[] buf, byte p1) {
        if (sweepDone) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        short len = apdu.setIncomingAndReceive();
        if ((len & 3) != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        short n = (short) (len >> 2);
        for (short i = 0; i < n; i++) {
            short at = (short) (ISO7816.OFFSET_CDATA + (short) (i << 2));
            // Results go to the front of the buffer, behind the probes still to read.
            buf[i] = probe(buf[at], buf[(short) (at + 1)], buf[(short) (at + 2)], buf[(short) (at + 3)]);
        }
        if ((p1 & P1_MORE) == 0) {
            sweepDone = true;
        }
        if (JCSystem.isObjectDeletionSupported()) {
            JCSystem.requestObjectDeletion();
        }
        apdu.setOutgoingAndSend((short) 0, n);
    }

    private static byte probe(byte kind, byte a, byte b, byte c) {
        try {
            if (kind == 1) {
                MessageDigest.getInstance(a, false);
            } else if (kind == 2) {
                Signature.getInstance(a, false);
            } else if (kind == 3) {
                Cipher.getInstance(a, false);
            } else if (kind == 4) {
                KeyAgreement.getInstance(a, false);
            } else if (kind == 5) {
                KeyBuilder.buildKey(a, Util.makeShort(b, c), false);
            } else if (kind == 6) {
                RandomData.getInstance(a);
            } else {
                return (byte) 0xFD;
            }
            return 0;
        } catch (CryptoException e) {
            return (byte) (0x10 | (e.getReason() & 0x0F));
        } catch (SystemException e) {
            return (byte) (0x20 | (e.getReason() & 0x0F));
        } catch (CardRuntimeException e) {
            return (byte) (0x30 | (e.getReason() & 0x0F));
        } catch (Exception e) {
            return (byte) 0xFE;
        }
    }
}
