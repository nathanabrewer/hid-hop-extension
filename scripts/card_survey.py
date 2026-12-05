#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Read-only survey of a smart card on a PC/SC reader: which applets answer,
full CTAP2 GetInfo, and chip data. Nothing is written to the card: only
SELECT, GET DATA and CTAP2 GetInfo / credential counts are sent.

    .venv/bin/python scripts/card_survey.py
"""
import sys

from smartcard.System import readers
from smartcard.util import toHexString

# Well-known applet IDs: (name, AID hex)
AIDS = [
    ("FIDO (U2F/CTAP2)", "A0000006472F0001"),
    ("PIV", "A000000308"),
    ("PIV (full AID)", "A00000030800001000"),
    ("OpenPGP", "D27600012401"),
    ("NDEF (NFC tag type 4)", "D2760000850101"),
    ("Cryptnox wallet (Basic G1)", "A0000010000112"),
    ("Cryptnox (alt)", "A000001000011201"),
    ("Yubico OTP", "A0000005272001"),
    ("OATH (TOTP/HOTP)", "A0000005272101"),
    ("GlobalPlatform ISD (A0000001510000)", "A0000001510000"),
    ("GlobalPlatform ISD (A000000003000000)", "A000000003000000"),
    ("GlobalPlatform ISD (A000000151000000)", "A000000151000000"),
    ("EMV PPSE", "325041592E5359532E4444463031"),
    ("Ledger/BTChip", "B0000000"),
    ("Status Keycard", "A0000008040001"),
    ("SatoChip", "5361746F4368697000"),
    ("Tangem wallet", "D2760000850102"),
    ("Mifare DESFire (ISO wrapped)", "D2760000850100"),
]


def tx(conn, apdu):
    data, sw1, sw2 = conn.transmit(apdu)
    while sw1 == 0x61:  # more data
        more, sw1, sw2 = conn.transmit([0x00, 0xC0, 0x00, 0x00, sw2])
        data += more
    return bytes(data), (sw1 << 8) | sw2


def select(conn, aid_hex):
    aid = list(bytes.fromhex(aid_hex))
    return tx(conn, [0x00, 0xA4, 0x04, 0x00, len(aid)] + aid + [0x00])


def main():
    rs = readers()
    if not rs:
        sys.exit("No reader.")
    for reader in rs:   # the first reader with a card on it
        conn = reader.createConnection()
        try:
            conn.connect()
            break
        except Exception:
            continue
    else:
        sys.exit(f"No card on {', '.join(r.name.strip() for r in rs)}.")
    print(f"Reader: {reader}\nATR:    {toHexString(conn.getATR())}\n")
    print("Applets (SELECT by AID):")
    for name, aid in AIDS:
        data, sw = select(conn, aid)
        mark = "YES" if sw == 0x9000 else "   "
        extra = f"  reply: {data.hex()[:80]}" if sw == 0x9000 and data else ""
        print(f"  {mark} {name:40s} {aid:30s} SW={sw:04X}{extra}")
    # Chip data comes from the card manager, so select it first: after the loop
    # above the last applet that answered (a payment applet, say) is selected
    # and would reject these GET DATA commands.
    for isd in ("A000000151000000", "A000000003000000"):
        if select(conn, isd)[1] == 0x9000:
            break
    for label, apdu in (("CPLC (chip production data)", [0x80, 0xCA, 0x9F, 0x7F, 0x00]),
                        ("Card data (GP 0x66)", [0x80, 0xCA, 0x00, 0x66, 0x00]),
                        ("IIN (GP 0x42)", [0x80, 0xCA, 0x00, 0x42, 0x00])):
        data, sw = tx(conn, apdu)
        print(f"\n{label}: SW={sw:04X} {data.hex() if sw == 0x9000 else ''}")
    conn.disconnect()

    from fido2.ctap2 import Ctap2
    from fido2.pcsc import CtapPcscDevice
    dev = next(CtapPcscDevice.list_devices(), None)
    if dev is None:
        return
    info = Ctap2(dev).get_info()
    print("\nCTAP2 GetInfo:")
    for k, v in sorted(dict(info).items(), key=lambda kv: str(kv[0])):
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
