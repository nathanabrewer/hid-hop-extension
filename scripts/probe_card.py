#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""First look at a Cryptnox card in a USB (CCID) reader, over PC/SC.

Lists readers, then for each card:
  1. SELECT the FIDO applet (AID A0000006472F0001). If it answers, the card
     speaks CTAP over ISO 7816 (the NFC/smart-card FIDO transport).
  2. If so, CTAP2 GetInfo via python-fido2's PC/SC device (fido2.pcsc),
     printing versions, options, algorithms and AAGUID.
  3. Prints the ATR and the reader name, so the exact hardware is on record.

    python scripts/probe_card.py

Nothing here writes to the card. Results decide which approach the README's
plan takes (FIDO applet vs. a wallet/signing applet with its own APDUs).
"""
import sys

try:
    from smartcard.System import readers
    from smartcard.util import toHexString
except ImportError:
    sys.exit("pyscard missing: pip install -r requirements.txt")

FIDO_AID = [0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01]


def select(conn, aid):
    apdu = [0x00, 0xA4, 0x04, 0x00, len(aid)] + aid + [0x00]
    data, sw1, sw2 = conn.transmit(apdu)
    return bytes(data), (sw1 << 8) | sw2


def main():
    rs = readers()
    if not rs:
        sys.exit("No PC/SC readers. Is the reader plugged in? (macOS: `system_profiler SPSmartCardsDataType`)")
    for r in rs:
        print(f"== Reader: {r}")
        conn = r.createConnection()
        try:
            conn.connect()
        except Exception as e:  # no card, or the card refused
            print(f"   no card / can't connect: {e}")
            continue
        print(f"   ATR: {toHexString(conn.getATR())}")
        data, sw = select(conn, FIDO_AID)
        print(f"   SELECT FIDO applet: SW={sw:04X} data={data!r}")
        if sw != 0x9000:
            print("   -> no FIDO applet answered: look for the card's own applet/APDU set (README, Phase 1b)")
            continue
        print("   -> FIDO applet present (U2F_V2 / FIDO_2_0 in the reply above)")
    try:
        from fido2.pcsc import CtapPcscDevice
        from fido2.ctap2 import Ctap2
    except ImportError as e:
        print(f"fido2.pcsc unavailable: {e}")
        return
    for dev in CtapPcscDevice.list_devices():
        print(f"== CTAP over PC/SC: {dev}")
        try:
            info = Ctap2(dev).get_info()
        except Exception as e:
            print(f"   GetInfo failed: {e}")
            continue
        print(f"   versions:   {info.versions}")
        print(f"   aaguid:     {info.aaguid}")
        print(f"   options:    {info.options}")
        print(f"   algorithms: {info.algorithms}")
        print(f"   transports: {info.transports}")
        print(f"   extensions: {info.extensions}")


if __name__ == "__main__":
    main()
