# Virtual USB-HID FIDO2 key on macOS (PC/SC card bridge)

Researched 2026-11-09. Each claim is tagged **[source]** (stated by the cited page) or **[inferred]** (my reading, not stated anywhere). Numbers in brackets refer to the Sources list.

Goal: a macOS app that publishes a CTAPHID device (usage page 0xF1D0) and passes CTAP frames to a Cryptnox FIDO2 card through PC/SC. The PC/SC side already works (`fido2.pcsc`).

## 1. User-space virtual HID (`IOHIDUserDevice` / CoreHID `HIDVirtualDevice`)

- **Entitlement:** `com.apple.developer.hid.virtual.device`. Apple DTS: "This entitlement controls access to the CoreHID virtual device API. This is NOT a DEXT entitlement" [1]. **[source]**
- **It also gates the older C API.** `IOHIDUserDeviceCreateWithProperties` needs the same restricted entitlement [3][4]. **[source]** (swpasskey and OpenLogi both report this.)
- **Restricted, not self-service:**
  - The entitlement has to come from an Apple-issued provisioning profile. If a binary claims it without one, AMFI kills it at exec. An ad-hoc probe was SIGKILLed on macOS 26.7 [4]. **[source]**
  - An unsigned process gets `NULL` back, even when run as root [4]. **[source]**
  - swpasskey: "Ad-hoc `codesign --sign -` is not supported" [3]. **[source]**
- **How to request:** request the "HID Virtual Device" capability in the developer portal (Capability Requests). Apple grants it per team. Once granted, it appears under the App ID's "Additional Capabilities", and a regenerated Developer ID profile then carries it [3][4][6]. **[source]**
  - It cannot be enabled through the App Store Connect API [3]. **[source]**
  - Packaging: embed the profile as `Contents/embedded.provisionprofile` and sign with "Developer ID Application". The entitlements file must also list `com.apple.application-identifier` and `com.apple.developer.team-identifier` [4]. **[source]**
- **macOS versions:**
  - CoreHID `HIDVirtualDevice` is the Swift API. It is generally dated to macOS 15. **[inferred]** Apple's doc page did not render for me, so I could not confirm this [12].
  - The entitlement worked in an app on macOS 13. A sandbox-profile bug crashed sandboxed apps on 12, and Apple fixed it in 13.1 [5]. **[source]**
  - swpasskey's prebuilt app needs macOS 14+ on Apple Silicon [3]. **[source]**
- **Approval experience** (anecdotal):
  - swpasskey: "Apple granted `com.apple.developer.hid.virtual.device`" to the team. The PR was merged 2026-09-30, and no wait time was given [7]. **[source]**
  - OpenLogi asked for it and later merged a PR that signs with the profile, so it appears to have been granted. Timing unknown [4][13]. **[source]** / **[inferred]**
  - One request submitted 2026-06-30 was still "Submitted" about 2.5 months later [6]. **[source]**
  - Expect anything from weeks to several months. **[inferred]**
- **Accessibility prompt:**
  - A FIDO2-over-BLE app built with `HIDVirtualDevice` triggered the macOS Accessibility permission prompt [8]. **[source]**
  - Apple DTS said the prompt is tied to keyboards, mice and touchpads, and that it may reconsider the prompt for virtual HID [8]. **[source]**
  - That same app was rejected from the Mac App Store. DTS said apps that need Accessibility are generally not eligible [8]. **[source]**
  - Plan on Developer ID (outside the App Store) distribution. **[inferred]**
  - The FIDO usage page may or may not trigger the prompt. That is untested. **[inferred]**

## 2. DriverKit route (HIDDriverKit dext)

- **Entitlements:** a HID dext includes the entitlement that matches its kernel IOClass, and no other HID entitlement [1]. **[source]**
  - `AppleUserHIDDevice` needs `com.apple.developer.driverkit.family.hid.device`.
  - `AppleUserHIDEventService` needs `...family.hid.eventservice`.
  - `IOHIDInterface` needs `...driverkit.transport.hid`.
  - The dext also needs `com.apple.developer.driverkit` [2]. **[source]**
- **Defunct entitlement:** `com.apple.developer.driverkit.family.hid.virtual.device` is defunct, "has no function", and should not be included [1]. **[source]**
- **What Karabiner uses:** Karabiner's dext uses `driverkit`, `transport.hid`, `family.hid.device`, `family.hid.eventservice` and `hid.virtual.device` [2]. **[source]**
- **Talking to the dext from an app:** a non-root app that connects to the dext's user client needs `com.apple.developer.driverkit.userclient-access`. Apple grants it individually [2]. **[source]**
- **Host app:** the app that installs the dext needs the System Extension capability [2]. **[source]**
- **Request process:**
  - Development variants of the DriverKit entitlements need no approval, but they do need a paid account and registered devices [9]. **[source]**
  - Distribution entitlements need an Apple grant through the system-extension request form [6][9]. **[source]**
  - One DriverKit request was pending for a month [6]. **[source]**
- **User approval and notarization:**
  - The user approves the extension in System Settings (Login Items & Extensions / Privacy & Security). **[inferred]** This is standard system-extension behaviour, and I did not fetch a specific source for it.
  - The app is notarized and distributed with Developer ID outside the App Store. **[inferred]**
- **Apple's guidance:** "There's no reason to prefer a DEXT-based solution over CoreHID, as the DEXT simply requires more work without significant benefit" [1]. **[source]**
  - For a virtual FIDO key, DriverKit adds work and still needs Apple grants. **[inferred]**

## 3. Will Chrome, Safari and native apps see a virtual HID key?

- **Chrome on macOS:**
  - Chrome talks to HID security keys directly rather than through the system API [10]. **[source]**
  - Chromium's `services/device/hid/hid_service_mac.cc` enumerates with `IOServiceMatching(kIOHIDDeviceKey)` and does not filter by transport [11]. **[source]**
  - Proof it works: swpasskey ran Chrome 153 WebAuthn register and sign-in against an `IOHIDUserDevice` FIDO key, on a host Mac and in a macOS 26.6 VM [3][7]. **[source]**
  - Chrome quirk 1: Chrome sends `authenticatorSelection` to every FIDO_2_1 key and drops keys that answer INVALID_COMMAND [7]. **[source]**
  - Chrome quirk 2: Chrome requires a PIN for discoverable credentials [3]. **[source]**
  - A real card already implements both, so a pass-through bridge should be fine. **[inferred]**
- **Safari / WebKit:**
  - WebKit's `HidService.mm` matches HID devices only on `kIOHIDPrimaryUsagePageKey`/`kIOHIDPrimaryUsageKey` (the CTAPHID page and usage), with no transport filter. It is compiled only under `HAVE(SECURITY_KEY_API)` [14]. **[source]**
  - So Safari should see a virtual key. **[inferred]** No one has published a Safari test.
- **Safari also has a PC/SC path.** WebKit's `CcidService.mm` uses CryptoTokenKit `TKSmartCardSlotManager` to talk CTAP to cards in CCID readers, reporting the transport as NFC for contactless cards [15]. **[source]**
  - Past field reports say it was unreliable. In 2022, Safari 16.2 ignored a CCID NFC reader. It later showed up in Safari Technology Preview but failed with PINs [16]. **[source]**
  - Token2 says FIDO2 over NFC/7816 on macOS is "not fully supported" [17]. **[source]**
  - Worth a 5-minute test with the Cryptnox card in current Safari before building anything. **[inferred]**
- **Native apps (AuthenticationServices security-key provider):** no evidence either way. **[inferred]**
- **libfido2:** its macOS backend lists only devices whose `Transport=USB`. User-space virtual devices report `Virtual`, so `fido2-token -L` misses them. The workaround is to open `ioreg://<RegistryID>` [3]. **[source]**
  - python-fido2 enumerates the device fine [3]. **[source]**
- **SoftU2F (kext):** archived in Dec 2020. Its README lists Chrome, Safari, Firefox and Opera as working [18]. **[source]** Kexts are not a viable shipping route today. **[inferred]**

## 4. Existing bridges

- **token2-fido-bridge:** Linux only, with .deb/.rpm releases. Token2's rationale is that "On Windows and macOS, using a security key in the browser mostly just works" [17][19]. **[source]**
  - That is true for USB keys. It does not cover PC/SC cards in Chrome on macOS. **[inferred]**
- **cryptnox-fido2-bridge:** a Linux UHID Python bridge forked from BryanJacobs/fido2-hid-bridge [20]. **[source]**
  - Cryptnox lists macOS as "not yet supported (but soon)" [16]. **[source]**
- **swpasskey (madeye):**
  - A software CTAP2 authenticator, not a PC/SC bridge, but its macOS `IOHIDUserDevice` + signed-.app setup is exactly the transport layer we need [3]. **[source]**
  - It is the best reference implementation. **[inferred]**
- **ghost-fido-key:** has a CoreHID scaffold that uses the FIDO descriptor. Browser use and an approved entitlement were both unverified when its issue closed [21]. **[source]**
- **FIDO2-over-BLE app** (Apple forum thread [8]): did the same CoreHID trick, relaying over BLE instead of PC/SC. **[source]**
- No macOS PC/SC-to-HID FIDO bridge turned up. **[inferred, absence of evidence]**

## 5. Routes that avoid the restricted entitlement

- **Ad-hoc signing:** does not work. AMFI kills the process, and an unsigned process gets `NULL` even as root [3][4]. **[source]**
- **Development profile:**
  - If the team holds the capability, a development profile could carry it. **[inferred]**
  - There is no published "development-only" variant of `hid.virtual.device`, unlike DriverKit's "(Development)" entitlements [9]. **[inferred]**
- **SIP off (dev box or VM only):**
  - DTS said a locally signed dext runs with SIP disabled, and that disabling AMFI works if SIP-off is not enough [22]. **[source]**
  - DTS warned: "Do not disable SIP on a machine you care about", and suggested a VM [22]. **[source]**
  - Most DriverKit families except USB/PCI transports are expected to work in a VM [22]. **[source]**
  - The same relaxation may let an ad-hoc CoreHID app keep the entitlement. Not verified. **[inferred]**
  - A macOS VM is fine for this because the card reader stays on the host side. **[inferred]**
  - This is good enough for a prototype only.
- **Reusing Karabiner's VirtualHIDDevice:**
  - It exposes only a virtual keyboard and mouse through a root-only daemon socket. No custom report descriptor is documented [2]. **[source]**
  - It cannot present a 0xF1D0 device without modifying and re-signing the dext, which brings back the entitlement problem. **[inferred]**
- **Safari's built-in CCID path:** if it works with the Cryptnox card on current macOS, Safari users need no bridge at all [15]. **[inferred]**
  - Chrome still would not see the card. **[inferred]**

## 6. Bottom line

- **Recommended route:** a small signed, notarized Developer ID macOS app [1][3][4].
  - It publishes a CTAPHID device with CoreHID `HIDVirtualDevice` (Swift, macOS 15+) or `IOHIDUserDevice` (C, older systems).
  - It relays 64-byte HID reports to the existing PC/SC CTAP code.
  - It holds `com.apple.developer.hid.virtual.device` through an embedded provisioning profile.
  - Outside the App Store.
  - No DriverKit.
- **Prerequisites:**
  - A paid Apple Developer Program team.
  - An App ID (e.g. `com.<team>.hidhop.bridge`).
  - The HID Virtual Device capability, granted by Apple. This is the gating item, and grants have taken weeks to months.
  - A Developer ID Application certificate.
  - Notarization.
- **Expected gotchas:**
  - Possible Accessibility prompt [8].
  - libfido2 will not list the device [3].
  - Chrome's `authenticatorSelection` probe [7].
  - User presence happens on the card tap, which the card handles. **[inferred]**
- **Choosing the language:**
  - The PC/SC path is Python. Either embed it, or let a Swift front end and a Python helper talk over a local socket.
  - Recommended: a thin Swift app that owns the HID device and passes raw CTAPHID frames to the existing Python code over a Unix socket. **[inferred]**
- **First concrete step:**
  - Today: in the developer portal, register the App ID and submit the Capability Request for "HID Virtual Device" (`com.apple.developer.hid.virtual.device`). Describe the use case as presenting a FIDO2 PC/SC/NFC card to browsers as a CTAPHID security key.
  - While waiting:
    - Test whether current Safari already uses the card through CryptoTokenKit [15].
    - Prototype the HID side in a SIP-disabled macOS VM [22].

## Sources

1. Apple DTS, "HID Entitlement Configuration Guide": https://developer.apple.com/forums/thread/843327
2. Karabiner-DriverKit-VirtualHIDDevice README: https://github.com/pqrs-org/Karabiner-DriverKit-VirtualHIDDevice
3. swpasskey README: https://github.com/madeye/swpasskey
4. OpenLogi issue #1917: https://github.com/AprilNEA/OpenLogi/issues/1917
5. Apple forums, hid.virtual.device in sandboxed app: https://developer.apple.com/forums/thread/737230
6. Apple forums, HIDDriverKit tag (threads 840311, 845599, 848458): https://developer.apple.com/forums/tags/hiddriverkit , https://developer.apple.com/forums/thread/845599 , https://developer.apple.com/forums/thread/840311
7. swpasskey PR #3: https://github.com/madeye/swpasskey/pull/3
8. Apple forums, HIDVirtualDevice and Mac App Store (FIDO2 over BLE): https://developer.apple.com/forums/thread/822647
9. Apple forums, local DriverKit development entitlements: https://developer.apple.com/forums/thread/776657
10. Yubico, WebAuthn browser support: https://developers.yubico.com/WebAuthn/WebAuthn_Browser_Support/
11. Chromium `hid_service_mac.cc`: https://chromium.googlesource.com/chromium/src/+/main/services/device/hid/hid_service_mac.cc
12. Apple CoreHID `HIDVirtualDevice` docs: https://developer.apple.com/documentation/corehid/hidvirtualdevice
13. OpenLogi PR #1929: https://github.com/AprilNEA/OpenLogi/pull/1929
14. WebKit `HidService.mm`: https://github.com/WebKit/WebKit/blob/main/Source/WebKit/UIProcess/WebAuthentication/Cocoa/HidService.mm
15. WebKit `CcidService.mm`: https://github.com/WebKit/WebKit/blob/main/Source/WebKit/UIProcess/WebAuthentication/Cocoa/CcidService.mm
16. W3C webauthn issue #1835 (WebKit smart-card transport): https://github.com/w3c/webauthn/issues/1835 ; Cryptnox setup guide: https://cryptnox.com/how-to-use-cryptnox-fido2-smartcard/
17. Token2 blog, token2-fido-bridge: https://www.token2.com/site/page/blog?p=posts%2F102 ; Token2 OS/browser matrix: https://www.token2.com/site/page/understanding-fido2-authentication-across-different-operating-systems-and-browsers
18. SoftU2F (archived): https://github.com/github/SoftU2F
19. token2-fido-bridge: https://github.com/token2/token2-fido-bridge
20. cryptnox-fido2-bridge: https://github.com/cryptnox/cryptnox-fido2-bridge
21. ghost-fido-key issue #15: https://github.com/soyuo/ghost-fido-key/issues/15
22. Apple forums, local DriverKit without paid account (SIP/AMFI, VM): https://developer.apple.com/forums/thread/847647
