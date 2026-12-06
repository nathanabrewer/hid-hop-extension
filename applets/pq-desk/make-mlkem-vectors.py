#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""ML-KEM-512 test vectors for the desk test, one per line:

    decap <source> <dk hex> <c hex> <k hex>
    keycheck <source> <dk hex> <1 if the key must be accepted, else 0>

    python3 -I make-mlkem-vectors.py acvp internalProjection.json
    python3 -I make-mlkem-vectors.py openssl [count]

acvp: NIST's published FIPS 203 vectors (the ACVP-Server project's
ML-KEM-encapDecap-FIPS203 internalProjection.json, public domain): its
ML-KEM-512 encapsulation cases (dk, c, k), its decapsulation cases (valid
and modified ciphertexts), and its decapsulation-key checks.

openssl: fresh keys from OpenSSL (3.5 or newer), an independent
implementation: each key's encapsulation, and the same ciphertext with one
bit flipped, whose key must be the implicit-rejection key J(z || c). That
key is computed here with hashlib and checked against OpenSSL's own
decapsulation. All keys are throwaway test keys.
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


def openssl(count):
    exe = os.environ.get("OPENSSL", "openssl")
    with tempfile.TemporaryDirectory() as d:
        def run(*args):
            subprocess.run([exe, *args], check=True, capture_output=True, cwd=d)

        for n in range(count):
            run("genpkey", "-algorithm", "ML-KEM-512", "-out", "k.pem")
            text = subprocess.run([exe, "pkey", "-in", "k.pem", "-text", "-noout"], check=True,
                                  capture_output=True, text=True, cwd=d).stdout
            m = re.search(r"^dk:\n((?:\s+[0-9a-f:]+\n)+)", text, re.M)
            dk = bytes.fromhex(re.sub(r"[\s:]", "", m.group(1)))
            assert len(dk) == DK_LEN
            run("pkey", "-in", "k.pem", "-pubout", "-out", "pub.pem")
            run("pkeyutl", "-encap", "-pubin", "-inkey", "pub.pem", "-out", "ct.bin", "-secret", "ss.bin")
            c, k = (open(os.path.join(d, f), "rb").read() for f in ("ct.bin", "ss.bin"))
            print("decap", f"openssl-{n}", dk.hex(), c.hex(), k.hex())
            bad = bytearray(c)
            bad[random.randrange(CT_LEN)] ^= 1 << random.randrange(8)
            open(os.path.join(d, "bad.bin"), "wb").write(bad)
            run("pkeyutl", "-decap", "-inkey", "k.pem", "-in", "bad.bin", "-secret", "ss-bad.bin")
            kb = open(os.path.join(d, "ss-bad.bin"), "rb").read()
            assert kb == rejection_key(dk, bytes(bad)), "OpenSSL and J(z || c) disagree"
            print("decap", f"openssl-{n}-flipped", dk.hex(), bytes(bad).hex(), kb.hex())


if __name__ == "__main__":
    if sys.argv[1:2] == ["acvp"]:
        acvp(sys.argv[2])
    elif sys.argv[1:2] == ["openssl"]:
        openssl(int(sys.argv[2]) if len(sys.argv) > 2 else 8)
    else:
        sys.exit(__doc__)
