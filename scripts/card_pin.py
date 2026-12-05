#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Set or change the FIDO2 PIN on a card in a PC/SC (NFC/CCID) reader.

Many sites (banks especially) require user verification, which on a security
key means a PIN. A card without one fails there with "User verification not
configured". This script sets one (or changes it). The PIN is typed here,
hidden, and goes only to the card.

    .venv/bin/python scripts/card_pin.py

Know before setting one: a PIN can be changed but not removed. Removing it
needs a full FIDO reset of the card, which deletes every passkey on it. Too
many wrong PINs block the card's FIDO applet until such a reset.
"""
import getpass
import sys

from fido2.ctap2 import Ctap2
from fido2.ctap2.pin import ClientPin
from fido2.pcsc import CtapPcscDevice


def main():
    dev = next(CtapPcscDevice.list_devices(), None)
    if dev is None:
        sys.exit("No FIDO card found. Put the card on the reader and try again.")
    ctap = Ctap2(dev)
    info = ctap.get_info()
    min_len = info.min_pin_length or 4
    has_pin = bool(info.options.get("clientPin"))
    client_pin = ClientPin(ctap)
    print(f"Card: {dev}  (FIDO {', '.join(info.versions)})")
    if has_pin:
        left = client_pin.get_pin_retries()[0]
        print(f"This card already has a PIN ({left} tries left). Changing it.")
        old = getpass.getpass("Current PIN: ")
    else:
        print("This card has no PIN yet. Once set, a PIN can be changed but only removed by a")
        print("full FIDO reset, which deletes every passkey on the card.")
        if input("Set a PIN now? [y/N] ").strip().lower() != "y":
            sys.exit("No change.")
    while True:
        new = getpass.getpass(f"New PIN ({min_len}-63 characters): ")
        if not min_len <= len(new) <= 63:
            print(f"Must be {min_len} to 63 characters.")
            continue
        if getpass.getpass("New PIN again: ") != new:
            print("They don't match.")
            continue
        break
    if has_pin:
        client_pin.change_pin(old, new)
        print("PIN changed.")
    else:
        client_pin.set_pin(new)
        print("PIN set. Sites that require verification will now ask for it.")


if __name__ == "__main__":
    main()
