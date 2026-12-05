#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Serve the signing console, its API and the helper with a software card,
so the page can be tried in a browser without hardware.

    .venv/bin/python tests/fake_stack.py
    open "http://localhost:18766/?helper=http://localhost:18767"

POST /fake/remove and /fake/place on the helper port simulate lifting the
card off the reader and putting it back.
"""
import threading
import time
from http.server import ThreadingHTTPServer

import test_flow as t


def main():
    reader = t.FakeReader()
    session = t.helper.Session()
    session.card_present = reader.present.is_set
    card = t.FakeCard(reader)
    Base = t.helper.make_handler(card, session, reader, {t.ORIGIN})

    class Helper(Base):
        def do_POST(self):
            if self.path == "/fake/remove":
                reader.present.clear()
                session.close("card removed from the reader")
                return self.send(200, {"card": False})
            if self.path == "/fake/place":
                reader.present.set()
                return self.send(200, {"card": True})
            return super().do_POST()

    for port, h in ((t.API_PORT, t.api.Handler), (t.HELPER_PORT, Helper)):
        threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", port), h).serve_forever, daemon=True).start()
    print(f"console {t.ORIGIN}/?helper={t.HELPER}", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
