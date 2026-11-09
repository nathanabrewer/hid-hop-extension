# What this Cryptnox card can do

Probed 2026-11-09 on the owner's card in the Cryptnox NFC reader with
`scripts/card_survey.py` (read-only: SELECT, GET DATA, CTAP2 GetInfo) and a
DESFire GetVersion. **V** = verified on this card; **D** = from Cryptnox docs.

## Chip and platform
- NXP JCOP 4, P71D321 (CPLC: fabricator 4790 = NXP, IC type D321). **V**
- GlobalPlatform card manager present (ISD `A000000151000000`); card
  recognition data lists GlobalPlatform, SCP03 and Java Card OIDs. **V** The
  card-manager keys are Cryptnox's, so we can't load our own applets.
  (Inferred: blank keys would be unusual for a retail card.)
- 7-byte NXP UID `04 84 23 02 5F 76 80`, the same on every tap. **V** A
  fixed UID can be read by any NFC reader without a PIN, so the card can be
  recognized (tracked) by anyone who taps it.

## Applets
| Applet | Present | Notes |
|---|---|---|
| FIDO2 / U2F (`A0000006472F0001`) | **V** yes | details below |
| MIFARE DESFire (native, ISO-wrapped) | **V** yes | GetVersion `04 81 00 42 00 18 05`: NXP, DESFire implemented on the JCOP platform, 4 KB. Cryptnox: DESFire EV2 4K, open AES key programmability **D**. For door/badge access. |
| PIV, OpenPGP, OATH, Yubico OTP, NDEF | **V** no | Cryptnox sells a separate FIDO2+PIV+MIFARE card with RSA-4096 PIV **D**; this isn't it |
| Crypto-wallet / generic signing applet | **V** no | no Cryptnox wallet, Keycard, SatoChip or similar AID answered |

## FIDO2 details (CTAP2 GetInfo, **V**)
- FIDO 2.0, 2.1 and U2F (CTAP1); ES256 (P-256) only; packed attestation;
  AAGUID `1d1b4e33-76a1-47fb-97a0-14b10d0933f1`; transport nfc.
- 64 discoverable credentials (passkeys), all 64 free; 8 per request list.
- Extensions: **hmac-secret** (the WebAuthn **PRF** extension in browsers),
  **credProtect**, **credBlob** (64 bytes stored with a passkey),
  **minPinLength**.
- Options: credMgmt (list/delete passkeys on the card), authnrCfg
  (enterprise settings such as always-require-PIN), setMinPINLength,
  pinUvAuthToken; PIN/UV protocols 1 and 2. No PIN set; PIN 4–63
  characters.
- FIDO Certified Level 1, CTAP2.1 and U2F 1.2 **D**.

## What this means for our project
- **No raw signing applet**, so the card can't sign an RFC 9421 base
  directly with `ecdsa-p256-sha256`. Per-request signatures from the card
  itself are only possible as FIDO assertions, where the challenge commits
  to the signature base. That's a non-standard algorithm the server would
  verify the WebAuthn way.
- **hmac-secret / PRF** gives a 32-byte secret derived inside the card, per
  credential and per salt, after a FIDO sign-in. That fits the design doc's
  phase 2 (encryption): a key that can only be re-derived with the card.
- **credBlob** can carry small per-site data (64 B) bound to a passkey.
- **DESFire** is independent of FIDO: door access, transit-style stored
  values, and authenticated file storage under AES keys you set. It's a
  separate key system with nothing to do with passkeys.
