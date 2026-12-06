#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Serve the signing console, its API and the helper with a software card,
so the page can be tried in a browser without hardware.

    .venv/bin/python tests/fake_stack.py
    open "http://localhost:18766/"     (the console tells the page its helper is on 18767)

POST /fake/remove and /fake/place on the helper port simulate lifting the
card off the reader and putting it back.
"""
import os
import threading
import time

# The browser tests expect these ports (8766 and 8767 stay free for real use).
os.environ.setdefault("CONSOLE_TEST_PORT", "18766")
os.environ.setdefault("HELPER_TEST_PORT", "18767")
import test_flow as t  # noqa: E402


def main():
    reader = t.FakeReader()
    session = t.helper.Session()
    session.card_present = reader.present.is_set
    card = t.FakeCard(reader)
    Base = t.helper.make_handler(card, session, reader, {t.ORIGIN})

    class Helper(Base):
        def do_POST(self):
            if not self.host_ok():
                return
            if self.path == "/fake/remove":
                reader.present.clear()
                session.close("card removed from the reader")
                return self.send(200, {"card": False})
            if self.path == "/fake/place":
                reader.present.set()
                return self.send(200, {"card": True})
            return super().do_POST()

    t.api.HELPER_PORT = t.HELPER_PORT   # the console writes this into the page
    for srv in (*t.api.bind_loopback(t.API_PORT, t.api.Handler), *t.helper.bind_loopback(t.HELPER_PORT, Helper)):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"console {t.ORIGIN}/ (helper {t.HELPER})", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
