# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Passes lines from the browser extension to the HID-HOP dongle's serial port.

The extension tells the paired phone which login field has focus. The route is
extension -> this helper -> USB serial -> dongle -> Bluetooth -> phone. The
messages are sealed between the extension and the phone; this helper holds no
key and cannot read them. It only moves bytes.

It moves one shape of line and nothing else:

    {"to":"phone","c":"<base64url>"}

The dongle's serial port also accepts commands that type and click. This path
must never become a way to send those, so anything that is not exactly a relay
line is refused here, whatever the extension asks for.

The port is opened for each batch and closed after a few idle seconds, so
other tools that use the same port (the signing console, the test scripts) are
not locked out.
"""
import os
import re
import threading
import time

RELAY_LINE = re.compile(r'^\{"to":"phone","c":"[A-Za-z0-9_-]{3,41}"\}$')
MAX_LINES = 8
IDLE_CLOSE_S = 3.0
# Nordic's vendor id with the HID-HOP product ids, or the product name.
USB_IDS = {(0x1915, 0x520F)}


def find_port():
    """Device path of the first HID-HOP dongle, or None."""
    override = os.environ.get("HIDHOP_DONGLE_PORT")
    if override:
        return override
    from serial.tools import list_ports
    for p in list_ports.comports():
        name = f"{p.manufacturer or ''} {p.product or ''}".upper().replace("_", "-")
        if (p.vid, p.pid) in USB_IDS or "HID-HOP" in name:
            return p.device
    return None


class DongleLink:
    def __init__(self):
        self._lock = threading.Lock()
        self._port = None
        self._last = 0.0
        self._closer = None

    def status(self):
        try:
            return {"dongle": find_port()}
        except Exception as e:
            return {"dongle": None, "error": f"{type(e).__name__}: {e}"}

    def send(self, lines):
        """Write relay lines to the dongle. Returns {"ok": bool, "error": str}."""
        if not isinstance(lines, list) or not 1 <= len(lines) <= MAX_LINES:
            return {"ok": False, "error": "bad request"}
        if not all(isinstance(l, str) and RELAY_LINE.match(l) for l in lines):
            return {"ok": False, "error": "not a relay line"}
        with self._lock:
            try:
                port = self._open()
                if port is None:
                    return {"ok": False, "error": "no dongle"}
                # No flush: waiting for the port to drain can block for ever
                # on a device that has stopped reading. The write itself is
                # bounded by write_timeout.
                port.write(("\n".join(lines) + "\n").encode())
                self._last = time.monotonic()
                self._close_later()
                return {"ok": True}
            except Exception as e:
                self._close()
                return {"ok": False, "error": "busy" if "busy" in str(e).lower() else f"{type(e).__name__}"}

    def _open(self):
        if self._port is not None:
            return self._port
        path = find_port()
        if path is None:
            return None
        import serial
        self._port = serial.Serial(path, 115200, timeout=0, write_timeout=1)
        return self._port

    def _close(self):
        if self._port is not None:
            try:
                self._port.close()
            except Exception:
                pass
            self._port = None

    def _close_later(self):
        if self._closer and self._closer.is_alive():
            return

        def run():
            while True:
                time.sleep(0.5)
                with self._lock:
                    if self._port is None:
                        return
                    if time.monotonic() - self._last >= IDLE_CLOSE_S:
                        self._close()
                        return
        self._closer = threading.Thread(target=run, daemon=True)
        self._closer.start()
