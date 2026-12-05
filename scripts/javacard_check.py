#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Check a Java Card's FIDO applet the way a phone reaches it.

A phone (iPhone Safari, Android Play Services) sends one SELECT for the FIDO
applet ID A0000006472F0001 and gives up if nothing answers, so this starts
there, then asks for CTAP2 GetInfo over short APDUs with chaining (what phone
NFC stacks send) and times each step. It also confirms that payment applets
(PPSE, Visa) still answer, for cards that carry both.

    .venv/bin/python scripts/javacard_check.py              # read-only
    .venv/bin/python scripts/javacard_check.py --roundtrip  # + register and sign in

--roundtrip registers a non-discoverable credential for a throwaway site
(javacard-check.example) and signs in with it. A non-discoverable credential
is not stored on the card (the card hands back a wrapped key), so nothing
accumulates; the card's signature counter goes up. Needs no PIN unless the
card was installed to always require one.
"""
import argparse
import sys
import time

from smartcard.System import readers
from smartcard.util import toHexString

FIDO_AID = "A0000006472F0001"
OTHER_APPLETS = [("PPSE (payment directory)", "325041592E5359532E4444463031"),
                 ("Visa", "A0000000031010"),
                 ("Mastercard", "A0000000041010")]


def card_reader():
    """The first reader with a card on it, connected."""
    for r in readers():
        conn = r.createConnection()
        try:
            conn.connect()
            return r, conn
        except Exception:
            continue
    sys.exit("No card on any reader. Put the card on the reader and run this again.")


def select(conn, aid_hex):
    aid = list(bytes.fromhex(aid_hex))
    data, sw1, sw2 = conn.transmit([0x00, 0xA4, 0x04, 0x00, len(aid)] + aid + [0x00])
    while sw1 == 0x61:
        more, sw1, sw2 = conn.transmit([0x00, 0xC0, 0x00, 0x00, sw2])
        data += more
    return bytes(data), (sw1 << 8) | sw2


def ms(t0):
    return f"{(time.perf_counter() - t0) * 1000:.0f} ms"


def roundtrip(dev):
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent / "helper"))
    import os
    from cryptnox_helper import NeedPin, make_client
    from fido2.webauthn import AuthenticatorData, CollectedClientData

    origin, rp_id = "https://javacard-check.example", "javacard-check.example"
    client = make_client(dev, origin)
    t0 = time.perf_counter()
    try:
        reg = client.make_credential({
            "rp": {"id": rp_id, "name": "Java Card check"},
            "user": {"id": os.urandom(16), "name": "check", "displayName": "check"},
            "challenge": os.urandom(32),
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {"residentKey": "discouraged", "userVerification": "discouraged"},
        })
    except NeedPin:
        print("  register: the card wants its PIN for every operation (installed with always-UV); skipped")
        return False
    cred = reg.response.attestation_object.auth_data.credential_data
    print(f"  register: OK in {ms(t0)}  (attestation format: {reg.response.attestation_object.fmt})")

    challenge = os.urandom(32)
    t0 = time.perf_counter()
    got = client.get_assertion({
        "rpId": rp_id, "challenge": challenge, "userVerification": "discouraged",
        "allowCredentials": [{"type": "public-key", "id": cred.credential_id}],
    }).get_response(0)
    took = ms(t0)
    auth_data = AuthenticatorData(got.response.authenticator_data)
    client_data = CollectedClientData(got.response.client_data)
    cred.public_key.verify(bytes(auth_data) + client_data.hash, got.response.signature)  # raises if bad
    print(f"  sign in:  OK in {took}  (signature verified, counter {auth_data.counter})")
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--roundtrip", action="store_true", help="also register and sign in (stores nothing on the card)")
    args = ap.parse_args()

    reader, conn = card_reader()
    print(f"Reader: {reader.name.strip()}\nATR:    {toHexString(conn.getATR())}")
    hist = bytes(conn.getATR())[4:-1]
    if hist and all(32 <= b < 127 for b in hist):
        print(f"        (card says: {hist.decode()})")

    print("\nFIDO applet (what a phone selects):")
    t0 = time.perf_counter()
    reply, sw = select(conn, FIDO_AID)
    if sw != 0x9000:
        print(f"  NOT FOUND: SELECT {FIDO_AID} -> SW={sw:04X}. A phone will not see a security key on this card.")
        sys.exit(1)
    print(f"  SELECT {FIDO_AID}: {reply.decode(errors='replace')!r} in {ms(t0)}"
          f"  ({'U2F and CTAP2' if reply == b'U2F_V2' else 'CTAP2 only'})")

    print("\nOther applets on the card:")
    for name, aid in OTHER_APPLETS:
        _, sw = select(conn, aid)
        print(f"  {'yes' if sw == 0x9000 else 'no ':3s} {name} ({aid}) SW={sw:04X}")
    conn.disconnect()

    from fido2.ctap2 import Ctap2
    from fido2.pcsc import CtapPcscDevice
    dev = CtapPcscDevice(reader.createConnection(), reader.name)   # short APDUs + chaining, like a phone
    t0 = time.perf_counter()
    info = Ctap2(dev).get_info()
    print(f"\nCTAP2 GetInfo in {ms(t0)}:")
    print(f"  versions:        {', '.join(info.versions)}")
    print(f"  aaguid:          {info.aaguid}")
    print(f"  options:         {dict(info.options)}")
    print(f"  extensions:      {', '.join(info.extensions)}")
    print(f"  algorithms:      {[a.get('alg') for a in info.algorithms or []]}")
    print(f"  max message:     {info.max_msg_size} bytes")
    print(f"  PIN protocols:   {info.pin_uv_protocols}")
    print(f"  min PIN length:  {info.min_pin_length}")
    print(f"  passkey slots:   {info.remaining_disc_creds} free")
    print(f"  firmware:        {info.firmware_version}")
    if info.options.get("clientPin"):
        print("  PIN:             set")
    elif "clientPin" in info.options:
        print("  PIN:             not set (sites that need verification will fail until one is set)")

    if args.roundtrip:
        print("\nRound trip (throwaway site, non-discoverable credential):")
        roundtrip(dev)
    dev.close()


if __name__ == "__main__":
    main()
