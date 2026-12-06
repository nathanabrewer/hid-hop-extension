#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Cryptnox card helper: FIDO2 sign-in and RFC 9421 request signing for a
browser page, through a USB NFC/CCID card reader.

Chrome and Safari on macOS only find security keys over USB HID, so a card
in a CCID reader is invisible to `navigator.credentials`. This helper is the
missing link. The page calls it on http://localhost:8767, and it talks to
the card over PC/SC (CryptoTokenKit on macOS, WinSCard on Windows), so no
driver is needed. `localhost` can resolve to 127.0.0.1 or ::1, so the helper
holds its port on both, without sharing it, and refuses to start if either
is taken: a program holding the other address would receive the page's
requests. It answers only requests whose Host is localhost and its port.

  * /webauthn/create, /webauthn/get: the same JSON options the page would
    pass to navigator.credentials. The helper runs CTAP2 on the card's FIDO
    applet and returns a RegistrationResponse / AuthenticationResponse in
    WebAuthn JSON form. The client data origin is the request's Origin
    header. The browser sets that header and page script can't forge it, so
    the origin binding is as strong as the browser's own. Placing the card on
    the reader is the user-presence gesture (as with any NFC FIDO card).

  * /sess: the HID-HOP dongle's signing-session protocol v2, byte for byte
    (reference/continuous-signing-design.md), so the signing console only
    swaps its transport. One FIDO2 sign-in whose challenge commits to a
    fresh P-256 session key and to the server's time opens the session, and
    gives the page a handle that every later message must carry. After that
    the helper signs each RFC 9421 signature base, with the nonce and time
    it issued itself. The session ends when the card leaves the reader, on
    timeout, on close, on any message without its handle, and when the
    computer sleeps or its clock is set.

Trust note: on the card path this helper is the signer. The session key
lives in this process, not on the card, and the session's clock is this
computer's (the server's time at sign-in plus this process's monotonic
clock). The card proves who opened the session and that it is still on the
reader. The per-request signatures are only as safe as this process
(software attackers on the same machine can read its memory). If the card
has an applet that signs arbitrary P-256 digests, the signing step can move
onto the card; see README.

    python helper/cryptnox_helper.py [--allow-origin http://localhost:8766] [--say]
"""
import argparse
import base64
import collections
import errno
import hashlib
import hmac
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

TAG = b"hidhop-session-v2"                  # the sign-in challenge's domain
HANDLE_TAG = b"hidhop-session-v2-handle"    # the session handle's domain
STICK_HALF_TAG = b"hidhop-session-v2-stick"  # this side's half of the handle
HANDLE_LEN = PAGE_SECRET_LEN = 16
ASSERTION_MAX_AGE_S = 60
ISSUED_MAX_AGE_S = 5       # issued nonce and created are signed only this long after issuing
TTL_CAP_S = 8 * 3600
BASE_MAX = 1536            # the stick's limit on a signature base
MAX_COMPONENTS = 16        # the stick's limit on covered components
CLOCK_SLIP_S = 2           # wall and monotonic time may part by this much before a session ends
WATCH_S = 0.5              # how often an open session checks its clocks and time limit
CARD_WAIT_S = 30
SF_INT_MAX = 999_999_999_999_999            # the largest RFC 8941 integer
DRAW_HISTORY = 64          # draws the draw check remembers, across sessions
RECENT_R = 64              # signature r values remembered, across sessions
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# Status codes shared with the dongle (the console's ERR table). 9 is the
# helper's own (the dongle uses it for its log); 10 is the dongle's "issued
# values too old".
(OK, INVALID, NO_SESSION, NOT_AUTHORIZED, EXPIRED, MISMATCH, TOO_LONG, CLOCK, RANDOM, NO_CARD,
 STALE) = range(11)
OP_PREPARE, OP_ACTIVATE, OP_BEGIN, OP_CLOSE, OP_INFO, OP_SIGN = 0x01, 0x02, 0x03, 0x06, 0x07, 0x08
HANDLE_OPS = (OP_BEGIN, 0x04, 0x05, OP_CLOSE, OP_INFO, OP_SIGN)   # 0x04 DATA, 0x05 FINISH

events = []            # recent helper events, for /status
events_lock = threading.Lock()


def note(msg, public=None, owner=None):
    """Log `msg`. /status lists `public` instead when it is given, so a
    session's details stay out of what any local program can read there.
    An event with an `owner` (the page origin it belongs to: its session,
    its sign-in, its failed request) is listed only to that origin, so one
    allowed page can't watch another's sessions open and end."""
    print(time.strftime("%H:%M:%S"), msg, flush=True)
    with events_lock:
        events.append({"t": time.time(), "msg": public or msg, "owner": owner})
        del events[:-50]


def events_for(origin):
    """The recent events an allowed page origin may see: the shared ones
    (the reader, the card, the generator) and its own."""
    with events_lock:
        mine = [{"t": e["t"], "msg": e["msg"]} for e in events if e["owner"] in (None, origin)]
    return mine[-10:]


def say(text, enabled):
    if enabled and sys.platform == "darwin":
        subprocess.Popen(["say", text])


# --------------------------------------------------------------- the reader
class Reader:
    """Watches every PC/SC reader (optionally filtered by name) for card
    placement, and runs CTAP on the card.

    Presence comes from SCardGetStatusChange, so placement and removal are
    seen within ~0.3 s without touching the card. With several readers, the
    first one holding a card is used; readers plugged in or out are picked up
    within a second. `on_removed` fires on every removal; the session uses it
    to end itself.
    """

    def __init__(self, name_filter="", on_removed=None):
        self.name_filter = name_filter
        self.on_removed = on_removed or (lambda: None)
        self.name = None                 # the reader holding the card
        self.readers = []                # all readers being watched
        self.present = threading.Event()
        self.atr = None
        self.lock = threading.Lock()     # one card conversation at a time
        self.info = None                 # CTAP2 GetInfo, cached per placement
        threading.Thread(target=self._watch, daemon=True).start()

    def _list(self, s, ctx):
        hr, names = s.SCardListReaders(ctx, [])
        return sorted(n for n in (names or []) if self.name_filter in n) if hr == s.SCARD_S_SUCCESS else []

    def _watch(self):
        from smartcard import scard as s
        while True:
            try:
                hr, ctx = s.SCardEstablishContext(s.SCARD_SCOPE_USER)
                if hr != s.SCARD_S_SUCCESS:
                    raise OSError(s.SCardGetErrorMessage(hr))
                names = self.readers = self._list(s, ctx)
                if not names:
                    self._set(None, None, False)
                    s.SCardReleaseContext(ctx)
                    time.sleep(1)
                    continue
                states = [(n, s.SCARD_STATE_UNAWARE) for n in names]
                while True:
                    hr, states = s.SCardGetStatusChange(ctx, 300, states)
                    if hr == s.SCARD_E_TIMEOUT:
                        if self._list(s, ctx) != names:
                            break        # a reader was plugged in or out
                        continue
                    if hr != s.SCARD_S_SUCCESS or any(st & s.SCARD_STATE_UNKNOWN for _, st, _ in states):
                        break            # reader unplugged or PC/SC restarted
                    held = [(n, atr) for n, st, atr in states if st & s.SCARD_STATE_PRESENT]
                    if held:
                        self._set(held[0][0], bytes(held[0][1]) if held[0][1] else None, True)
                    else:
                        self._set(None, None, False)
                    states = [(n, st & ~s.SCARD_STATE_CHANGED) for n, st, _ in states]
                s.SCardReleaseContext(ctx)
            except Exception as e:  # keep watching whatever happens
                note(f"reader watch: {type(e).__name__}: {e}")
            self._set(None, None, False)
            time.sleep(1)

    def _set(self, name, atr, present):
        was = self.present.is_set()
        if present and not was:
            self.name, self.atr, self.info = name, atr, None
            self.present.set()
            note(f"card placed on {name.strip()} (ATR {atr.hex() if atr else '?'})")
        elif not present and was:
            self.present.clear()
            self.atr, self.info = None, None
            note(f"card removed from {self.name.strip() if self.name else 'the reader'}")
            self.on_removed()

    def wait(self, timeout, speak=False):
        if not self.present.is_set():
            note("waiting for the card on the reader")
            say("Place the card on the reader", speak)
        return self.present.wait(timeout)

    def ctap(self, fn):
        """Run fn(CtapPcscDevice) with the card, holding the card lock."""
        from fido2.pcsc import CtapPcscDevice
        from smartcard.System import readers
        with self.lock:
            r = next((r for r in readers() if r.name == self.name), None)
            if r is None:
                raise CardError("reader not found")
            try:
                dev = CtapPcscDevice(r.createConnection(), r.name)
            except Exception as e:
                raise CardError(f"no FIDO applet answered on this card ({e})")
            try:
                return fn(dev)
            finally:
                try:
                    dev.close()
                except Exception:
                    pass


class CardError(Exception):
    pass


class NeedPin(Exception):
    pass


# ------------------------------------------------------------ authenticator
def make_client(dev, origin, pin=None):
    """A WebAuthn client for one origin over a card. On NFC the card being
    on the reader is user presence, so there is nothing to prompt for."""
    from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction

    class UI(UserInteraction):
        def prompt_up(self):
            pass

        def request_pin(self, permissions, rp_id):
            if pin is None:
                raise NeedPin()
            return pin

        def request_uv(self, permissions, rp_id):
            return True

    return Fido2Client(dev, DefaultClientDataCollector(origin), user_interaction=UI())


class CardAuthenticator:
    """WebAuthn client over the card: a browser's job, done for one origin."""

    def __init__(self, reader, speak=False):
        self.reader, self.speak = reader, speak

    def _run(self, origin, pin, fn):
        if not self.reader.wait(CARD_WAIT_S, self.speak):
            raise CardError("no card placed on the reader")
        return self.reader.ctap(lambda dev: fn(make_client(dev, origin, pin)))

    def info(self):
        from fido2.ctap2 import Ctap2
        if self.reader.info is None and self.reader.present.is_set():
            gi = self.reader.ctap(lambda dev: Ctap2(dev).get_info())
            self.reader.info = {"versions": list(gi.versions), "aaguid": str(gi.aaguid),
                                "options": dict(gi.options),
                                "algorithms": [a.get("alg") for a in (gi.algorithms or [])]}
        return self.reader.info

    def register(self, options, origin, pin=None):
        resp = self._run(origin, pin, lambda c: c.make_credential(options))
        return dict(resp)

    def sign_in(self, options, origin, pin=None):
        """Returns (AuthenticationResponse JSON, clientDataHash, user present)."""
        sel = self._run(origin, pin, lambda c: c.get_assertion(options))
        resp = sel.get_response(0)
        r = resp.response
        return dict(resp), r.client_data.hash, r.authenticator_data.is_user_present()


# ------------------------------------------------------------------ session
def challenge(server_nonce, session_pub, ttl, server_time):
    """The challenge a session-opening sign-in must carry: SHA-256(TAG ||
    server_nonce || session key (x || y) || ttl u32 BE || server_time u64 BE).
    The frames carry both integers little-endian; the challenge has them
    big-endian, as the dongle and the verifiers compute it."""
    return hashlib.sha256(TAG + server_nonce + session_pub + struct.pack(">IQ", ttl, server_time)).digest()


def make_handle(page_secret, stick_half):
    """The session handle: SHA-256(HANDLE_TAG || page_secret || this side's
    half)[0..16]. The page's secret goes only from the page to the helper,
    so whatever reads ACTIVATE's answer has this side's half and still not
    the handle."""
    return hashlib.sha256(HANDLE_TAG + page_secret + stick_half).digest()[:HANDLE_LEN]


class DrawCheck:
    """A tripwire on the system's generator where the session reads it, as
    the dongle keeps one. Every draw for a session key and for this side's
    half of the handle passes through it, across sessions, for as long as
    the helper runs. A draw whose bytes are all the same, or whose first 16
    bytes repeat one of the last DRAW_HISTORY draws, fails it (by chance,
    with probability below 2^-57 per draw), and after one failure nothing
    more is drawn until the helper restarts. It keeps an 8-byte hash of each
    draw's first 16 bytes, never the bytes. It catches a broken generator or
    driver; it is not a statistical test of the generator."""

    def __init__(self, source=os.urandom):
        self.source = source
        self.prints = collections.deque(maxlen=DRAW_HISTORY)
        self.failed = False

    def draw(self, n=32):
        """n (at least 16) random bytes, or None if the generator or this check fails."""
        if self.failed or n < 16:
            return None
        try:
            out = self.source(n)
        except Exception:   # os.urandom raises when no generator is available
            return None
        stuck = len(set(out)) == 1
        mark = hashlib.sha256(out[:16]).digest()[:8]
        seen = any([hmac.compare_digest(m, mark) for m in self.prints])
        self.prints.append(mark)
        if stuck or seen:
            self.failed = True
            note("the system's random generator repeated itself: no more sessions until the helper restarts")
            return None
        return out


class Session:
    """The dongle's signing-session state machine, protocol v2
    (reference/continuous-signing-design.md), in the helper.

    Python can't promise that no copy of a secret stays in memory; the
    handle's own buffer is overwritten when a session ends, and the key
    object is dropped.

    Every interval (the time limit, the sign-in's 60 s, the issued values'
    5 s, the session clock) runs on the monotonic clock, which a change to
    the computer's clock does not move but which stops while the computer
    sleeps. So each session also keeps the wall clock beside it: when the
    two have moved apart by more than CLOCK_SLIP_S since ACTIVATE (a sleep,
    or the clock set), the session ends, as the stick's does when USB
    suspends. Trusting neither clock alone, it fails closed either way.
    `mono` and `wall` are the two clocks, replaceable for tests."""

    def __init__(self, draws=None, mono=time.monotonic, wall=time.time):
        self.lock = threading.Lock()
        self.mono, self.wall = mono, wall
        self.last_assertion = None   # (clientDataHash, at (mono), at (wall), user_present, origin)
        self.card_present = lambda: True
        self.draws = draws or DrawCheck()
        self.recent_r = collections.deque(maxlen=RECENT_R)
        self.handle = bytearray(HANDLE_LEN)
        self.watch = 0               # the current session's watcher; a new number stops the old one
        self._reset()

    def _reset(self):
        self.handle[:] = bytes(HANDLE_LEN)
        self.key = self.sid = self.pub = None
        self.prepared = self.active = False
        self.origin = None
        self.expires = 0.0           # mono
        self.clock_unix = 0          # the server's time, from ACTIVATE
        self.clock_at = 0.0          # when ACTIVATE fixed it (mono)
        self.wall_at = 0.0           # the same moment on the wall clock
        self.counter = 0
        self.issued = None           # (nonce, created, issued at (mono)) for the next signature
        self.signed = 0
        self.watch += 1

    def _end(self, why):
        """Every way a session ends comes here. Call with the lock held."""
        if self.active:
            note(f"session {self.sid.hex()} ended: {why} ({self.signed} signed)",
                 public=f"session ended: {why}", owner=self.origin)
        self._reset()

    def close(self, why):
        with self.lock:
            self._end(why)

    def _clocks_parted(self, mono_at, wall_at):
        """Whether wall and monotonic time have moved apart since a moment
        taken on both: the computer slept, or its clock was set."""
        return abs((self.wall() - wall_at) - (self.mono() - mono_at)) > CLOCK_SLIP_S

    def _tick(self):
        """End the session if its clocks parted or its time is up. Called
        with the lock held, on every message, by /status and by the watcher."""
        if self.active:
            if self._clocks_parted(self.clock_at, self.wall_at):
                self._end("the computer slept or its clock changed")
            elif self.mono() >= self.expires:
                self._end("expired")

    def _watcher(self, number):
        # Ends the session soon after its time is up, or after a sleep, even
        # when no message comes: the key does not stay in memory meanwhile.
        while True:
            time.sleep(WATCH_S)
            with self.lock:
                if self.watch != number or not self.active:
                    return
                self._tick()

    def saw_assertion(self, cdh, user_present, origin):
        with self.lock:
            self.last_assertion = (cdh, self.mono(), self.wall(), user_present, origin)

    def is_open(self, origin=None):
        """Whether a session is open for `origin`: all /status says about
        it, and only to the page whose origin opened it. Its details go only
        to the page that holds its handle (INFO)."""
        with self.lock:
            self._tick()
            return self.active and origin == self.origin

    def call(self, op, body, origin):
        with self.lock:
            self._tick()
            st, out = self._call(op, body, origin)
            return bytes([st]) + out

    def _call(self, op, body, origin):
        if op == OP_PREPARE:
            return self._prepare()
        if op == OP_ACTIVATE:
            return self._activate(body, origin)
        if op not in HANDLE_OPS:
            return INVALID, b""
        # A session past its time limit has ended already (_tick), so the
        # answer is the one for no session, as on the stick.
        if not self.active:
            return NO_SESSION, b""
        # Every later message starts with the session's handle, compared in
        # constant time. Without it, the sender is not the page that opened
        # the session: the session ends, and the answer is the one given when
        # no session is open, so the sender learns nothing from it.
        if len(body) < HANDLE_LEN or not hmac.compare_digest(body[:HANDLE_LEN], self.handle):
            self._end("a message without its handle")
            return NO_SESSION, b""
        body = body[HANDLE_LEN:]
        # The right handle from another page origin has leaked out of the page
        # that opened the session: refused, and the session ends.
        if origin != self.origin:
            self._end("its handle came from another origin")
            return NOT_AUTHORIZED, b""
        if op == OP_BEGIN:
            # Nothing follows the handle: a page still sending a host time
            # here is refused, not misread.
            if body:
                return INVALID, b""
            return OK, self._issue() + self.sid
        if op == OP_SIGN:
            return self._sign(body)
        if op == OP_CLOSE:
            self._end("closed by the page")
            return OK, b""
        if op == OP_INFO:
            left = max(0, int(self.expires - self.mono()))
            return OK, bytes([1]) + struct.pack("<II", left, min(self.signed, 0xFFFFFFFF)) + self.origin.encode()
        return INVALID, b""   # DATA and FINISH: the helper takes the whole base in SIGN

    def _prepare(self):
        # PREPARE needs no handle: whoever can reach the helper may start
        # over. It ends an open session first; nothing of that session is
        # reused or shown, and the new one opens only with a fresh sign-in.
        self._end("replaced by a new session")
        for _ in range(8):
            draw = self.draws.draw(32)
            if draw is None:
                break
            d = int.from_bytes(draw, "big")
            if 1 <= d < P256_N:
                self.key = ec.derive_private_key(d, ec.SECP256R1())
                n = self.key.public_key().public_numbers()
                self.pub = n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")
                # The id is derived from the key, so a verifier computes it
                # from the key the sign-in vouched for.
                self.sid = hashlib.sha256(self.pub).digest()[:8]
                self.prepared = True
                return OK, self.sid + self.pub
        return RANDOM, b""

    def _activate(self, body, origin):
        if not self.prepared or self.active:
            return NO_SESSION, b""
        nlen = body[0] if body else 0
        if not 16 <= nlen <= 64 or len(body) < 1 + nlen + 12 + PAGE_SECRET_LEN:
            return INVALID, b""
        server_nonce = body[1:1 + nlen]
        ttl, server_time = struct.unpack_from("<IQ", body, 1 + nlen)
        page_secret = body[13 + nlen:13 + nlen + PAGE_SECRET_LEN]
        cdj = body[13 + nlen + PAGE_SECRET_LEN:]
        # A secret of one repeated byte is a page that forgot to fill it.
        if len(set(page_secret)) == 1:
            return INVALID, b""
        # A time no RFC 8941 integer can carry could never be signed.
        if not 1 <= server_time <= SF_INT_MAX:
            return CLOCK, b""
        if not self.card_present():
            return NO_CARD, b""
        la = self.last_assertion
        # Same rule as the dongle: activation needs the client data this
        # helper itself had the card sign, with user presence, just now. A
        # sign-in from before a sleep or a clock change is not "just now".
        if (la is None or not hmac.compare_digest(la[0], hashlib.sha256(cdj).digest()) or not la[3]
                or self.mono() - la[1] > ASSERTION_MAX_AGE_S or self._clocks_parted(la[1], la[2])
                or la[4] != origin):
            return NOT_AUTHORIZED, b""
        try:
            cd = json.loads(cdj)
            ch = cd["challenge"]
            signed_challenge = base64.urlsafe_b64decode(ch + "=" * (-len(ch) % 4))
        except (ValueError, KeyError, TypeError):
            return INVALID, b""
        # The challenge commits to the session key, the ttl asked for and the
        # server's time; the server checks the same, so a host that passes
        # another time here gets a session no server trusts.
        want = challenge(server_nonce, self.pub, ttl, server_time)
        if (cd.get("type") != "webauthn.get" or not hmac.compare_digest(signed_challenge, want)
                or cd.get("origin") != origin or cd.get("crossOrigin") is True or "topOrigin" in cd):
            return NOT_AUTHORIZED, b""
        self.last_assertion = None   # one assertion opens one session, whatever follows
        # This side's half of the handle comes from the same generator as the
        # session key; if it fails, no session opens and the prepared key goes
        # too. The half is a hash of the draw, never the draw itself.
        draw = self.draws.draw(32)
        if draw is None:
            self._end("the random generator failed")
            return RANDOM, b""
        stick_half = hashlib.sha256(STICK_HALF_TAG + draw).digest()[:HANDLE_LEN]
        self.handle[:] = make_handle(page_secret, stick_half)
        ttl = max(1, min(ttl, TTL_CAP_S))
        now = self.mono()
        self.active, self.origin, self.expires = True, origin, now + ttl
        self.clock_unix, self.clock_at, self.wall_at = server_time, now, self.wall()
        threading.Thread(target=self._watcher, args=(self.watch,), daemon=True).start()
        note(f"session {self.sid.hex()} open for {origin}, {ttl} s, while the card stays on the reader",
             public="session opened", owner=origin)
        return OK, struct.pack("<I", ttl) + stick_half + origin.encode()

    def _issue(self):
        """The next nonce, and the session clock's time now: the server's
        time from ACTIVATE plus whole seconds of this process's monotonic
        clock since then. It never goes backwards, and nothing the page sends
        moves it."""
        now = self.mono()
        self.counter = max(1, (self.counter + 1) & 0xFFFFFFFF)
        created = min(self.clock_unix + int(now - self.clock_at), SF_INT_MAX)
        self.issued = (self.counter, created, now)
        return struct.pack("<IQ", self.counter, created)

    def _sign(self, base):
        # Issued values are spent by one attempt, whatever its outcome, as on
        # the dongle; with none issued the answer is the dongle's, "no session".
        issued, self.issued = self.issued, None
        if issued is None:
            return NO_SESSION, b""
        if len(base) > BASE_MAX:
            return TOO_LONG, b""
        # Values issued more than ISSUED_MAX_AGE_S ago are not signed: a page
        # can't hold one back and get a signature whose created is old.
        if self.mono() - issued[2] > ISSUED_MAX_AGE_S:
            return STALE, b""
        code = self._check_base(base, issued[0], issued[1])
        if code:
            return code, b""
        der = self.key.sign(base, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        # The same r twice means the same k twice, which gives the session key
        # away; an r equal to the key's own x means k was the key. Only a
        # failing generator causes either: nothing is signed, the session
        # ends, and no new one opens until the helper restarts.
        if r in self.recent_r or r == int.from_bytes(self.pub[:32], "big") % P256_N:
            self.draws.failed = True
            self._end("the random generator repeated a value")
            return RANDOM, b""
        self.recent_r.append(r)
        s = min(s, P256_N - s)       # low S, as the dongle sends it
        self.signed += 1
        return OK, r.to_bytes(32, "big") + s.to_bytes(32, "big") + self._issue()

    def _check_base(self, base, nonce, created):
        """0 if `base` is a signature base this session signs for the values
        it issued, else the status that refuses it."""
        return check_base(base, nonce, created, self.sid.hex(), self.origin)


# The stick's rules for a signature base (session.rs `check_base`), with
# three that are stricter here: `expires` is refused (freshness comes from
# `created` alone, and the verifiers refuse it too), a tag is at most 64 of
# A-Z a-z 0-9 . _ - (the stick also takes : and /), and the target must
# carry a path after the origin (the stick also takes `origin?query`).
# Structure is refused with 0x01, values other than the issued ones with
# 0x05, and a target off the session's origin with 0x03.
COMPONENT_NAME = re.compile(r"@?[a-z0-9._-]+")
PARAM_KEY = re.compile(r"[a-z0-9_.*-]*")
DIGITS = re.compile(r"[0-9]*")
TAG_VALUE = re.compile(r"[A-Za-z0-9._-]{1,64}")
PARAMS_PREFIX = '"@signature-params": '


def sf_string(s, i):
    """The RFC 8941 string at s[i] (escapes \\\\ and \\" only, printable
    ASCII inside): (its raw content, the index past its closing quote), or
    None."""
    if s[i:i + 1] != '"':
        return None
    j = i + 1
    while j < len(s):
        c = s[j]
        if c == "\\":
            if s[j + 1:j + 2] not in ("\\", '"'):
                return None
            j += 2
        elif c == '"':
            return s[i + 1:j], j + 1
        elif " " <= c <= "~":
            j += 1
        else:
            return None
    return None


def inner_list(s):
    """The covered components at the start of `s`: `(`, plain strings
    separated by spaces, `)`. Each a component name, not "@signature-params",
    listed once, at most MAX_COMPONENTS. Returns (names, index past `)`) or
    None."""
    if s[:1] != "(":
        return None
    i, names = 1, []
    while True:
        while s[i:i + 1] == " ":
            i += 1
        if s[i:i + 1] == ")":
            return names, i + 1
        got = sf_string(s, i)
        if got is None:
            return None
        name, i = got
        # Items are separated by spaces: a parameter on an item, or anything
        # else, is refused.
        if s[i:i + 1] not in (" ", ")") or len(names) == MAX_COMPONENTS or not COMPONENT_NAME.fullmatch(name) \
                or name == "@signature-params" or name in names:
            return None
        names.append(name)


def signature_params(rest):
    """The parameters after the inner list, read structurally: `;key=value`,
    each value an RFC 8941 string or integer. Returns {key: value} if the
    keys are exactly created (an integer), nonce, keyid, alg and an optional
    tag (strings), each once, else None."""
    fields, i = {}, 0
    while i < len(rest):
        if rest[i] != ";":
            return None
        key = PARAM_KEY.match(rest, i + 1).group(0)
        i += 1 + len(key)
        if not key or rest[i:i + 1] != "=" or key in fields:
            return None
        i += 1
        got = sf_string(rest, i)
        if got is not None:
            value, i = got
            is_int = False
        else:
            value = DIGITS.match(rest, i).group(0)
            if not value or len(value) > 15:     # RFC 8941 integers have 1 to 15 digits
                return None
            i += len(value)
            is_int = True
        if key not in ("created", "nonce", "keyid", "alg", "tag") or is_int != (key == "created") \
                or (key == "tag" and not TAG_VALUE.fullmatch(value)):
            return None
        fields[key] = value
    return fields if {"created", "nonce", "keyid", "alg"} <= set(fields) else None


def check_base(base, nonce, created, keyid, origin):
    """0 if `base` is a signature base to sign for the issued `nonce` and
    `created` in session `keyid` on `origin`, else the status refusing it."""
    # Nothing but printable ASCII and the line breaks between lines: no CR,
    # TAB, NUL or text that reads differently to different parsers.
    if any(b != 0x0A and not 0x20 <= b <= 0x7E for b in base):
        return INVALID
    lines = base.decode("ascii").split("\n")
    if not lines[-1].startswith(PARAMS_PREFIX):
        return INVALID
    params = lines[-1][len(PARAMS_PREFIX):]
    got = inner_list(params)
    if got is None:
        return INVALID
    covered, end = got
    fields = signature_params(params[end:])
    if fields is None:
        return INVALID
    if (fields["nonce"] != str(nonce) or fields["created"] != str(created)
            or fields["keyid"] != keyid or fields["alg"] != "ecdsa-p256-sha256"):
        return MISMATCH
    # Exactly one line per covered component, in the listed order, then the
    # parameters (RFC 9421 section 2.5): what is signed is what a verifier
    # rebuilds, and the origin check reads the one "@target-uri" line there is.
    if (not {"@method", "@target-uri"} <= set(covered) or len(lines) != len(covered) + 1
            or any(not ln.startswith(f'"{c}": ') for c, ln in zip(covered, lines))):
        return INVALID
    # Only requests to the origin that opened the session, never with a
    # fragment (a request's target has none).
    target = lines[covered.index("@target-uri")][len('"@target-uri": '):]
    if "#" in target or not target.startswith(origin + "/"):
        return NOT_AUTHORIZED
    return 0


# --------------------------------------------------------------------- HTTP
def make_handler(auth, session, reader, allowed):
    class Handler(BaseHTTPRequestHandler):
        server_version = "cryptnox-helper"

        def log_message(self, *a):
            pass

        def origin(self):
            o = self.headers.get("Origin")
            return o if o in allowed else None

        def host_ok(self):
            """The request must name the helper as localhost and its port: a
            page reaching it under another name (a DNS name rebound to this
            computer, an IP literal) is not talking to it on purpose."""
            if self.headers.get("Host") == f"localhost:{self.server.server_address[1]}":
                return True
            self.send(421, {"error": "the helper answers only to localhost and its port"})
            return False

        def send(self, code, obj):
            data = json.dumps(obj).encode()
            self.send_response(code)
            o = self.origin()
            if o:
                self.send_header("Access-Control-Allow-Origin", o)
                self.send_header("Vary", "Origin")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_OPTIONS(self):
            if not self.host_ok():
                return
            self.send_response(204 if self.origin() else 403)
            if self.origin():
                self.send_header("Access-Control-Allow-Origin", self.origin())
                self.send_header("Access-Control-Allow-Methods", "GET, POST")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Access-Control-Max-Age", "600")
                # Chrome's Private Network Access preflight.
                self.send_header("Access-Control-Allow-Private-Network", "true")
            self.end_headers()

        def do_GET(self):
            if not self.host_ok():
                return
            if self.path != "/status":
                return self.send(404, {"error": "not found"})
            origin = self.origin()
            # The reader, the card, its FIDO details and the recent events
            # (which say when sessions open and end) go only to the pages
            # allowed to use the card; any other caller learns only that the
            # helper runs.
            if not origin:
                return self.send(200, {"running": True})
            info, err = None, None
            try:
                info = auth.info()
            except Exception as e:
                err = str(e)
            recent = events_for(origin)
            card = reader.present.is_set()
            out = {"reader": (reader.name if card else ", ".join(reader.readers)) or None,
                   "readers": reader.readers, "card": card,
                   "atr": reader.atr.hex() if reader.atr else None,
                   "fido": info, "fido_error": err, "events": recent,
                   # Only whether a session is open, and only to the page
                   # origin that opened it. Its details go to the page
                   # holding its handle.
                   "session": session.is_open(origin)}
            self.send(200, out)

        def do_POST(self):
            if not self.host_ok():
                return
            origin = self.origin()
            if not origin:
                return self.send(403, {"error": f"origin {self.headers.get('Origin')!r} not allowed "
                                                "(start the helper with --allow-origin)"})
            n = int(self.headers.get("Content-Length") or 0)
            try:
                req = json.loads(self.rfile.read(n) or b"{}")
                if self.path == "/sess":
                    msg = bytes.fromhex(req["h"])
                    out = session.call(msg[0], msg[1:], origin)
                    return self.send(200, {"h": out.hex()})
                if self.path in ("/webauthn/create", "/webauthn/get"):
                    opts = req["publicKey"]
                    if self.path.endswith("create"):
                        out = auth.register(opts, origin, req.get("pin"))
                        note(f"credential created for {origin}", public="credential created", owner=origin)
                    else:
                        out, cdh, up = auth.sign_in(opts, origin, req.get("pin"))
                        session.saw_assertion(cdh, up, origin)
                        note(f"assertion for {origin} (user present: {up})",
                             public=f"assertion (user present: {up})", owner=origin)
                    return self.send(200, out)
                return self.send(404, {"error": "not found"})
            except NeedPin:
                return self.send(428, {"error": "the card wants its FIDO PIN", "need": "pin"})
            except CardError as e:
                return self.send(409, {"error": str(e)})
            except Exception as e:
                note(f"{self.path}: {type(e).__name__}: {e}", owner=origin)
                return self.send(400, {"error": f"{type(e).__name__}: {e}"})

    return Handler


class _Loopback4(ThreadingHTTPServer):
    # Never share the port: with address or port reuse, another program
    # could hold it beside the helper.
    allow_reuse_address = False
    allow_reuse_port = False


class _Loopback6(_Loopback4):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


def bind_loopback(port, handler, what="the helper"):
    """Bind `port` on 127.0.0.1 and ::1, the two addresses `localhost` can
    resolve to. Refuses (SystemExit) if either is taken, closing what it
    bound: whatever holds it would receive the page's requests. A computer
    with no IPv6 loopback is served on 127.0.0.1 alone, since nothing can
    hold ::1 there either."""
    servers = []
    for cls, host in ((_Loopback4, "127.0.0.1"), (_Loopback6, "::1")):
        try:
            servers.append(cls((host, port), handler))
        except OSError as e:
            if host == "::1" and e.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                note("no IPv6 loopback on this computer: serving 127.0.0.1 alone")
                continue
            for srv in servers:
                srv.server_close()
            raise SystemExit(f"{host} port {port}: {e.strerror}. Refusing to start: whatever holds it "
                             f"would receive the requests meant for {what}. (A copy that stopped a "
                             f"moment ago frees it within a minute.)") from None
    return servers


def serve(servers):
    for srv in servers[1:]:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    servers[0].serve_forever()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8767)
    ap.add_argument("--allow-origin", action="append",
                    help="page origin allowed to use the card (repeatable; default http://localhost:8766)")
    ap.add_argument("--reader", default="", help="reader name filter, e.g. Cryptnox")
    ap.add_argument("--say", action="store_true", help="speak 'place the card' prompts (macOS)")
    a = ap.parse_args()
    allowed = set(a.allow_origin or ["http://localhost:8766"])

    session = Session()
    reader = Reader(a.reader, on_removed=lambda: session.close("card removed from the reader"))
    session.card_present = reader.present.is_set
    auth = CardAuthenticator(reader, a.say)
    servers = bind_loopback(a.port, make_handler(auth, session, reader, allowed))
    note(f"Cryptnox helper on http://localhost:{a.port} (127.0.0.1 and ::1), for {', '.join(sorted(allowed))}")
    serve(servers)


if __name__ == "__main__":
    main()
