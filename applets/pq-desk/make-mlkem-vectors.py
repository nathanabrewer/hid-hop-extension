#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""ML-KEM-512 test vectors for the desk test, one per line:

    decap <source> <dk hex> <c hex> <k hex>
    keycheck <source> <dk hex> <1 if the key must be accepted, else 0>

    python3 -I make-mlkem-vectors.py acvp internalProjection.json
    python3 -I make-mlkem-vectors.py openssl [count]
    python3 -I make-mlkem-vectors.py openssl-ct [count]

acvp: NIST's published FIPS 203 vectors (the ACVP-Server project's
ML-KEM-encapDecap-FIPS203 internalProjection.json, public domain): its
ML-KEM-512 encapsulation cases (dk, c, k), its decapsulation cases (valid
and modified ciphertexts), and its decapsulation-key checks.

openssl: fresh keys from OpenSSL (3.5 or newer), an independent
implementation: each key's encapsulation, and the same ciphertext with one
bit flipped, whose key must be the implicit-rejection key J(z || c). That
key is computed here with hashlib and checked against OpenSSL's own
decapsulation. All keys are throwaway test keys.

openssl-ct: one fresh key and many ciphertexts for it, for the timing runs
(CardTiming --ct): count encapsulations (default 8), and from each a copy
with one bit of its first byte flipped (in the u part) and a copy with one
bit of its last byte flipped (in the v part). A comparison that stopped at
the first differing byte would take longest on the last.
"""
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile

DK_LEN, CT_LEN = 1632, 768


def rejection_key(dk, c):
    return hashlib.shake_256(dk[DK_LEN - 32:] + c).digest(32)


def acvp(path):
    data = json.load(open(path))
    for g in data["testGroups"]:
        if g["parameterSet"] != "ML-KEM-512":
            continue
        for t in g["tests"]:
            src = f"acvp-{g['tgId']}-{t['tcId']}"
            if g["function"] in ("encapsulation", "decapsulation"):
                dk, c, k = (bytes.fromhex(t[x]) for x in ("dk", "c", "k"))
                if g["function"] == "decapsulation" and not t["testPassed"]:
                    # A modified ciphertext: the key is the implicit-rejection key.
                    assert k == rejection_key(dk, c), src
                print("decap", src, dk.hex(), c.hex(), k.hex())
            elif g["function"] == "decapsulationKeyCheck":
                print("keycheck", src, t["dk"].lower(), 1 if t["testPassed"] else 0)


class OpenSSL:
    """OpenSSL's ML-KEM-512 in a temporary folder that holds the throwaway key."""

    def __init__(self, d):
        self.exe = os.environ.get("OPENSSL", "openssl")
        self.d = d

    def run(self, *args):
        subprocess.run([self.exe, *args], check=True, capture_output=True, cwd=self.d)

    def read(self, name):
        with open(os.path.join(self.d, name), "rb") as f:
            return f.read()

    def new_key(self):
        """A new key in k.pem (its public key in pub.pem); returns dk."""
        self.run("genpkey", "-algorithm", "ML-KEM-512", "-out", "k.pem")
        text = subprocess.run([self.exe, "pkey", "-in", "k.pem", "-text", "-noout"], check=True,
                              capture_output=True, text=True, cwd=self.d).stdout
        m = re.search(r"^dk:\n((?:\s+[0-9a-f:]+\n)+)", text, re.M)
        dk = bytes.fromhex(re.sub(r"[\s:]", "", m.group(1)))
        assert len(dk) == DK_LEN
        self.run("pkey", "-in", "k.pem", "-pubout", "-out", "pub.pem")
        return dk

    def encap(self):
        self.run("pkeyutl", "-encap", "-pubin", "-inkey", "pub.pem", "-out", "ct.bin", "-secret", "ss.bin")
        return self.read("ct.bin"), self.read("ss.bin")

    def flipped(self, dk, c, at):
        """c with one random bit of byte `at` flipped, and its key: J(z || c), checked against OpenSSL."""
        bad = bytearray(c)
        bad[at] ^= 1 << random.randrange(8)
        with open(os.path.join(self.d, "bad.bin"), "wb") as f:
            f.write(bad)
        self.run("pkeyutl", "-decap", "-inkey", "k.pem", "-in", "bad.bin", "-secret", "ss-bad.bin")
        kb = self.read("ss-bad.bin")
        assert kb == rejection_key(dk, bytes(bad)), "OpenSSL and J(z || c) disagree"
        return bytes(bad), kb


def openssl(count):
    with tempfile.TemporaryDirectory() as d:
        o = OpenSSL(d)
        for n in range(count):
            dk = o.new_key()
            c, k = o.encap()
            print("decap", f"openssl-{n}", dk.hex(), c.hex(), k.hex())
            bad, kb = o.flipped(dk, c, random.randrange(CT_LEN))
            print("decap", f"openssl-{n}-flipped", dk.hex(), bad.hex(), kb.hex())


def openssl_ct(count):
    with tempfile.TemporaryDirectory() as d:
        o = OpenSSL(d)
        dk = o.new_key()
        for n in range(count):
            c, k = o.encap()
            print("decap", f"openssl-ct-{n}", dk.hex(), c.hex(), k.hex())
            for where, at in (("first", 0), ("last", CT_LEN - 1)):
                bad, kb = o.flipped(dk, c, at)
                print("decap", f"openssl-ct-{n}-{where}-byte-flipped", dk.hex(), bad.hex(), kb.hex())


if __name__ == "__main__":
    if sys.argv[1:2] == ["acvp"]:
        acvp(sys.argv[2])
    elif sys.argv[1:2] == ["openssl"]:
        openssl(int(sys.argv[2]) if len(sys.argv) > 2 else 8)
    elif sys.argv[1:2] == ["openssl-ct"]:
        openssl_ct(int(sys.argv[2]) if len(sys.argv) > 2 else 8)
    else:
        sys.exit(__doc__)
