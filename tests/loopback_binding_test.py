#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""The helper and the signing console hold their port on both loopback
addresses, and answer only to localhost.

`localhost` can resolve to ::1 before 127.0.0.1. A server bound to one of
them leaves the other to any local program, which then receives the page's
requests: for the helper, the page secret and the helper's half of the
session handle. Each server here must refuse to start beside a program
holding either address (and leave nothing bound when it refuses), keep both
once started, and answer 421 to any Host but localhost and its port. Ports
are ones the system has free; no card, browser or network.

    .venv/bin/python tests/loopback_binding_test.py
"""
import socket
import sys
import threading
from http.client import HTTPConnection

import test_flow as t

failures = 0


def check(name, ok, detail=""):
    global failures
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"  ({detail})"))
    failures += 0 if ok else 1


def ask(addr, port, method, path, host, origin=None):
    c = HTTPConnection(addr, port, timeout=5)
    headers = {"Host": host, "Content-Type": "application/json"}
    if origin:
        headers["Origin"] = origin
    c.request(method, path, body=b"{}" if method == "POST" else None, headers=headers)
    r = c.getresponse()
    r.read()
    c.close()
    return r.status


def squat_after_start(family, host, port, option):
    """Whether another socket can bind host:port while the server holds it."""
    with socket.socket(family) as s:
        if option:
            s.setsockopt(socket.SOL_SOCKET, option, 1)
        try:
            s.bind((host, port))
        except OSError:
            return False
        return True


def check_binding(name, bind, get_path, post_path, origin=None):
    port = t.free_loopback_port()
    for family, host in ((socket.AF_INET6, "::1"), (socket.AF_INET, "127.0.0.1")):
        with socket.socket(family) as squat:
            squat.bind((host, port))
            squat.listen()
            try:
                bind(port)
            except SystemExit as e:
                check(f"{name}: refuses to start while {host} port is taken", host in str(e) and "Refusing" in str(e), e)
            else:
                check(f"{name}: refuses to start while {host} port is taken", False, "it started")
        # Nothing of a refused start stays bound.
        free = True
        for f, h in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with socket.socket(f) as probe:
                try:
                    probe.bind((h, port))
                except OSError:
                    free = False
        check(f"{name}: a refused start (squat on {host}) leaves nothing bound", free)
    servers = bind(port)
    check(f"{name}: holds the port on 127.0.0.1 and ::1",
          sorted(srv.server_address[0] for srv in servers) == ["127.0.0.1", "::1"],
          [srv.server_address for srv in servers])
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            for option, how in ((None, "plainly"), (socket.SO_REUSEADDR, "with SO_REUSEADDR"),
                                (socket.SO_REUSEPORT, "with SO_REUSEPORT")):
                check(f"{name}: once started, another program can't bind {host} {how}",
                      not squat_after_start(family, host, port, option))
        for addr in ("127.0.0.1", "::1"):
            check(f"{name} on {addr}: Host localhost:<port> is answered",
                  ask(addr, port, "GET", get_path, f"localhost:{port}", origin) == 200)
            for bad in (f"127.0.0.1:{port}", f"[::1]:{port}", f"rebound.example:{port}", "localhost",
                        f"localhost:{port + 1}"):
                got = (ask(addr, port, "GET", get_path, bad, origin), ask(addr, port, "POST", post_path, bad, origin))
                check(f"{name} on {addr}: Host {bad} gets 421", got == (421, 421), got)
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()


check_binding("console", lambda port: t.api.bind_loopback(port), "/api/status", "/api/session/start")
reader = t.FakeReader()
session = t.helper.Session()
handler = t.helper.make_handler(t.FakeCard(reader), session, reader, {t.ORIGIN})
check_binding("helper", lambda port: t.helper.bind_loopback(port, handler), "/status", "/sess", origin=t.ORIGIN)

print(f"failures: {failures}")
sys.exit(1 if failures else 0)
