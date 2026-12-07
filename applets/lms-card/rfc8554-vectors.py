#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""RFC 8554's test cases (Appendix F), read from the RFC's text, one per line:

    pub <case> <HSS public key hex>
    msg <case> <message hex>
    sig <case> <HSS signature hex>
    seed <case> <level> <SEED hex> <I hex>      (Test Case 2 gives both levels' private keys)

    python3 -I rfc8554-vectors.py rfc8554.txt

The RFC's text is not kept in this repository: fetch it from the RFC Editor
(https://www.rfc-editor.org/rfc/rfc8554.txt). As the RFC says, the
concatenation of the values listed in a public key or a signature is that
public key or signature.
"""
import re
import sys

HEADER = re.compile(r"^\s+Test Case (\d) (Public Key|Message|Signature|Private Key)\s*$")
PAGE = re.compile(r"^(McGrew, et al\.|RFC 8554 )")
HEX = re.compile(r"^[0-9a-f]+$")


def values(lines):
    """The (label, hex) pairs of a section; a line with hex but no label continues the last one."""
    out = []
    for line in lines:
        if PAGE.match(line) or line.startswith("Appendix") or line.startswith("Authors"):
            continue
        line = re.sub(r"\|.*\|\s*$", "", line)   # a message's text column
        line = re.sub(r"#.*$", "", line)          # a type's name
        tokens = line.split()
        if not tokens or not HEX.match(tokens[-1]) or len(tokens[-1]) % 2:
            continue
        label = " ".join(tokens[:-1])
        if label:
            out.append([label, tokens[-1]])
        elif out:
            out[-1][1] += tokens[-1]
    return out


def main(path):
    text = open(path, encoding="ascii").read().splitlines()
    sections = {}
    current = None
    for line in text:
        m = HEADER.match(line)
        if m:
            current = (m.group(1), m.group(2))
            sections[current] = []
        elif line.startswith("Authors' Addresses"):
            current = None
        elif current:
            sections[current].append(line)
    for case in ("1", "2"):
        print("pub", case, "".join(v for _, v in values(sections[(case, "Public Key")])))
        print("msg", case, "".join(v for _, v in values(sections[(case, "Message")])))
        print("sig", case, "".join(v for _, v in values(sections[(case, "Signature")])))
        if (case, "Private Key") in sections:
            pairs = values(sections[(case, "Private Key")])
            seeds = [v for k, v in pairs if k == "SEED"]
            ids = [v for k, v in pairs if k == "I"]
            assert len(seeds) == len(ids) == 2, pairs
            for level in range(2):
                print("seed", case, level, seeds[level], ids[level])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
