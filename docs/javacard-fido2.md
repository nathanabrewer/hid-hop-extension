# FIDO2 on a blank Java Card (JCOP4)

How a blank NXP JCOP4 card becomes an NFC security key that an iPhone (and
Android, Chrome through the extension, and the helper) can use, next to other
applets such as an EMV payment applet.

## What a phone needs

A phone sends one SELECT for the FIDO applet ID `A0000006472F0001`. If no
applet answers, it reports that the key did not respond and stops. So the
first check on any card is that SELECT:

    .venv/bin/python scripts/javacard_check.py              # read-only
    .venv/bin/python scripts/javacard_check.py --roundtrip  # + register and sign in

`javacard_check.py` also lists the payment applets (PPSE, Visa) it finds and
prints CTAP2 GetInfo, using short APDUs with chaining as phone NFC stacks do.
`--roundtrip` registers a non-discoverable credential for a throwaway site and
signs in with it; nothing is stored on the card.

## Several applets on one card

A GlobalPlatform card holds several applets; each reader selects the one it
wants by ID. A payment terminal selects the payment directory (PPSE) and gets
the payment applet; a phone selects the FIDO ID and gets FIDO2. Installing
FIDO2 does not touch other applets.

## Install

Tools: Java (any recent), GlobalPlatformPro (`gp.jar`), and the prebuilt
`FIDO2.cap` from a FIDO2Applet release
(https://github.com/BryanJacobs/FIDO2Applet/releases; check the SHA-256 that
the release lists).

1. Read the card without logging in: `java -jar gp.jar --info`. It shows the
   chip (CPLC), the secure channel (SCP02/SCP03) and the key version.
2. List what is installed: `java -jar gp.jar --list`. With no key given it
   uses the GlobalPlatform test key `404142…4F`, which blank cards ship with.
   If the card rejects it, GlobalPlatformPro stops and says so: do not try
   other guesses, as repeated failed logins can lock the card for good.
3. Make the install parameters (a CBOR map) with the release's script:
   `python3 get_install_parameters.py --enable-attestation`.
   `--enable-attestation` lets an attestation certificate be loaded later
   (`install_attestation_cert.py`), which turns on U2F/CTAP1; without a
   certificate the applet answers as CTAP2 only (`FIDO_2_0`).
4. Install:
   `java -jar gp.jar --install FIDO2.cap --params <hex> --privs CardReset`.
   `CardReset` makes FIDO2 the applet a reader gets when it selects nothing,
   which Android's built-in security-key support needs (it sends an
   extended-length SELECT that the card manager rejects). Payment terminals
   select PPSE by name, so they are unaffected. GlobalPlatformPro warns that
   the parameters are not TLV; that is expected for this applet.
5. Check with `scripts/javacard_check.py --roundtrip`, then on the phone.

To remove it: `java -jar gp.jar --delete A000000647`.

## Verified (2026-12-02)

JCOP4 P71D321 card (ATR historical bytes `PVJCOP4SID`, GlobalPlatform 2.3,
SCP02, test key) already carrying OpenEMV Visa and PPSE applets. FIDO2Applet
2.5.0 installed with the steps above. On the Cryptnox NFC reader:

- SELECT FIDO: `FIDO_2_0` (349 ms); Visa and PPSE still select.
- GetInfo: FIDO_2_0 / 2.1, ES256, hmac-secret, credBlob, largeBlobs,
  81 passkey slots, no PIN set.
- Register 417 ms, sign in 680 ms, signature verified.

To verify: an iPhone in Safari (webauthn.io, security key).

## Notes

- The applet reports `up: false` in GetInfo: it treats the card being in the
  field as the user being present and does not claim a separate test.
- No PIN is set after install. Sites that require verification need one:
  `scripts/card_pin.py`. A PIN can be changed but removed only by a FIDO
  reset, which deletes every passkey on the card.
