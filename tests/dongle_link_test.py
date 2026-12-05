# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""The helper relays one shape of line to the dongle and refuses everything
else, so the extension can never be used to send the dongle a command.

    .venv/bin/python tests/dongle_link_test.py
"""
import os, pty, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "helper"))
master, slave = pty.openpty()
os.environ["HIDHOP_DONGLE_PORT"] = os.ttyname(slave)
import dongle_link  # noqa: E402

import tty  # noqa: E402
tty.setraw(slave)
os.set_blocking(master, False)


def drain(wait=0.3):
    time.sleep(wait)
    try:
        return os.read(master, 65536)
    except BlockingIOError:
        return b""


link = dongle_link.DongleLink()
good = ['{"to":"phone","c":"k02AWr4L5AAAAQScAOcHwODbh67ukLRnTVP6rCJ"}', '{"to":"phone","c":"k12t5llbdc_F_eHDPOGXQXFrB6sNA"}']
r = link.send(good)
assert r == {"ok": True}, r
assert drain().decode() == "\n".join(good) + "\n"

refused = [
    ['{"cmd":"hid_type","text":"rm -rf ~"}'],
    ['{"to":"phone","c":"abc"}\n{"cmd":"hid_type","text":"x"}'],
    ['{"to":"phone","c":"abc","cmd":"reboot"}'],
    ['{"to":"local","c":"abc"}'],
    ['{"to":"phone","c":"a b"}'],
    ['{"to":"phone","c":"' + "a" * 60 + '"}'],
    [good[0]] * 9, [], "nope", None, [1, 2],
]
for bad in refused:
    r = link.send(bad)
    assert r["ok"] is False, (bad, r)
leaked = drain()
assert leaked == b"", leaked
# The port is let go after a few idle seconds, so other tools can use it.
time.sleep(dongle_link.IDLE_CLOSE_S + 1.2)
assert link._port is None, "port still held"
print("dongle_link: relays sealed lines, refuses", len(refused), "other requests, nothing else reached the port")
