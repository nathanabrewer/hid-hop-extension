# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Strict reading of RFC 9421 Signature-Input and Signature header values.

Both are RFC 8941 structured fields. A verifier has to read them the way the
signer did. The stick and the helpers parse "@signature-params" structurally
and sign the text as given. If a verifier split the same text on ";" instead,
a quoted value such as tag="x;nonce=4000000000" would hand it a nonce and time
the caller chose, while the signature still verified. So this module:

- parses quoted strings by the RFC 8941 rules (escapes, printable ASCII);
- refuses a parameter that appears twice (RFC 8941 would keep the last one,
  and a verifier that keeps the first would disagree);
- refuses parameters RFC 9421 doesn't define, and values of the wrong type;
- accepts exactly one signature per header, and nothing after it.

The values a verifier acts on (created, nonce, keyid, alg) come only from this
parse. The signature base uses the parameter text exactly as received, so it
matches what was signed.
"""
import base64
import re

KEY = re.compile(r"[a-z*][a-z0-9_.*-]*")
INTEGER = re.compile(r"-?[0-9]{1,15}")
SIGNATURE = re.compile(r"([a-z*][a-z0-9_.*-]*)=:([A-Za-z0-9+/]*={0,2}):")
# RFC 9421 section 2.3: the signature parameters and their types.
PARAM_TYPES = {"created": int, "expires": int, "nonce": str, "alg": str, "keyid": str, "tag": str}


class SignatureInputError(ValueError):
    pass


def _skip_sp(s, i):
    while i < len(s) and s[i] == " ":
        i += 1
    return i


def _string(s, i):
    """An sf-string starting at s[i] == '"'; returns (value, index after it)."""
    out = []
    i += 1
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 1
            if i >= len(s) or s[i] not in '"\\':
                raise SignatureInputError("a string has a backslash that escapes nothing")
            out.append(s[i])
        elif c == '"':
            return "".join(out), i + 1
        elif not " " <= c <= "~":
            raise SignatureInputError("a string holds a character outside printable ASCII")
        else:
            out.append(c)
        i += 1
    raise SignatureInputError("a string is not closed")


def _bare_item(s, i):
    if i < len(s) and s[i] == '"':
        return _string(s, i)
    m = INTEGER.match(s, i)
    if m:
        return int(m.group()), m.end()
    raise SignatureInputError("a parameter value is neither a string nor an integer")


def _params(s, i):
    out = {}
    while i < len(s) and s[i] == ";":
        i = _skip_sp(s, i + 1)
        m = KEY.match(s, i)
        if not m:
            raise SignatureInputError("a parameter has no valid name")
        name, i = m.group(), m.end()
        if name in out:
            raise SignatureInputError(f"parameter {name} appears twice")
        if i < len(s) and s[i] == "=":
            value, i = _bare_item(s, i + 1)
        else:
            value = True   # RFC 8941: a bare name is boolean true
        out[name] = value
    return out, i


def _inner_list(s, i):
    if s[i:i + 1] != "(":
        raise SignatureInputError("the covered components must be an inner list in parentheses")
    i += 1
    items = []
    while True:
        i = _skip_sp(s, i)
        if i >= len(s):
            raise SignatureInputError("the list of covered components is not closed")
        if s[i] == ")":
            return items, i + 1
        if s[i] != '"':
            raise SignatureInputError("a covered component is not a string")
        value, i = _string(s, i)
        params, i = _params(s, i)
        if params:
            raise SignatureInputError("component parameters are not supported")
        if value in items:
            raise SignatureInputError(f"component {value} is listed twice")
        items.append(value)
        if i < len(s) and s[i] not in " )":
            raise SignatureInputError("covered components must be separated by spaces")


def parse_signature_input(value):
    """`sig1=("@method" ...);created=...;...` -> (label, params_text, components, params).

    params_text is the member's value exactly as received: the
    "@signature-params" line of the signature base."""
    s = (value or "").strip(" ")   # RFC 8941 drops leading and trailing spaces
    m = KEY.match(s)
    if not m or s[m.end():m.end() + 1] != "=":
        raise SignatureInputError("expected label=(components);parameters")
    label, start = m.group(), m.end() + 1
    components, i = _inner_list(s, start)
    params, i = _params(s, i)
    if i != len(s):
        raise SignatureInputError("only one signature is accepted" if s[i:].lstrip(" ").startswith(",")
                                  else "unexpected text after the parameters")
    for name, v in params.items():
        want = PARAM_TYPES.get(name)
        if want is None:
            raise SignatureInputError(f"unknown parameter {name}")
        if type(v) is not want:
            raise SignatureInputError(f"parameter {name} has the wrong type")
    return label, s[start:], components, params


def parse_signature(value, label):
    """`sig1=:base64:` -> the signature bytes, for the label Signature-Input named."""
    m = SIGNATURE.fullmatch((value or "").strip(" "))
    if not m:
        raise SignatureInputError("Signature must be one label=:base64: member")
    if m.group(1) != label:
        raise SignatureInputError("Signature's label is not the one in Signature-Input")
    try:
        return base64.b64decode(m.group(2), validate=True)
    except ValueError:
        raise SignatureInputError("Signature is not valid base64") from None


def session_fields(value, components):
    """The checks a session verifier makes on Signature-Input: one signature
    over exactly `components`, with created, nonce, keyid and alg each
    present once. Returns (label, params_text, keyid, nonce, created, tag);
    tag is None when the signature has none."""
    label, params_text, covered, p = parse_signature_input(value)
    if tuple(covered) != tuple(components):
        raise SignatureInputError("the covered components are not the ones this server requires")
    for name in ("created", "nonce", "keyid", "alg"):
        if name not in p:
            raise SignatureInputError(f"parameter {name} is missing")
    if p["alg"] != "ecdsa-p256-sha256":
        raise SignatureInputError("alg must be ecdsa-p256-sha256")
    if "expires" in p:
        raise SignatureInputError("expires is not accepted: freshness comes from created")
    if not re.fullmatch(r"0|[1-9][0-9]{0,9}", p["nonce"]):
        raise SignatureInputError("nonce must be a decimal number without leading zeros")
    return label, params_text, p["keyid"], int(p["nonce"]), p["created"], p.get("tag")
