# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Software stand-in for a FIDO2 NFC card on a reader: P-256, user presence
always set (as NFC gives it), no PIN. Used by the tests and by the native
host's CRYPTNOX_HOST_FAKE mode."""
import hashlib
import os
import threading

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256
from fido2.webauthn import (AttestationObject, AttestedCredentialData, AuthenticationResponse,
                            AuthenticatorAssertionResponse, AuthenticatorAttestationResponse,
                            AuthenticatorData, CollectedClientData, PublicKeyCredentialCreationOptions,
                            PublicKeyCredentialRequestOptions, RegistrationResponse)

try:
    from cryptnox_helper import CardError as CardAbsent
except ImportError:
    class CardAbsent(Exception):
        pass


class FakeReader:
    name, atr, info = "Fake NFC", b"\x3b", {"versions": ["FIDO_2_0"]}
    readers = ["Fake NFC"]

    def __init__(self):
        self.present = threading.Event()
        self.present.set()


class FakeCard:
    """A P-256 FIDO2 authenticator with UP always set, as an NFC card on a reader."""

    def __init__(self, reader):
        self.reader = reader
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(16)
        self.counter = 0

    def info(self):
        return self.reader.info

    def _auth_data(self, rp_id, cred=None):
        self.counter += 1
        flags = AuthenticatorData.FLAG.UP | (AuthenticatorData.FLAG.AT if cred else 0)
        return AuthenticatorData.create(hashlib.sha256(rp_id.encode()).digest(), flags, self.counter, cred or b"")

    def register(self, options, origin, pin=None):
        o = PublicKeyCredentialCreationOptions.from_dict(options)
        cd = CollectedClientData.create(CollectedClientData.TYPE.CREATE, o.challenge, origin)
        cred = AttestedCredentialData.create(b"\0" * 16, self.cred_id, ES256.from_cryptography_key(self.key.public_key()))
        att = AttestationObject.create("none", self._auth_data(o.rp.id, cred), {})
        return dict(RegistrationResponse(raw_id=self.cred_id, response=AuthenticatorAttestationResponse(
            client_data=cd, attestation_object=att)))

    def sign_in(self, options, origin, pin=None):
        if not self.reader.present.is_set():
            raise CardAbsent("no card placed on the reader")
        o = PublicKeyCredentialRequestOptions.from_dict(options)
        cd = CollectedClientData.create(CollectedClientData.TYPE.GET, o.challenge, origin)
        ad = self._auth_data(o.rp_id)
        sig = self.key.sign(bytes(ad) + cd.hash, ec.ECDSA(hashes.SHA256()))
        resp = AuthenticationResponse(raw_id=self.cred_id, response=AuthenticatorAssertionResponse(
            client_data=cd, authenticator_data=ad, signature=sig))
        return dict(resp), cd.hash, True
