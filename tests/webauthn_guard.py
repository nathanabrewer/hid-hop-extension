# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Keeps a test browser's own WebAuthn away from real security keys.

When the extension hands a request back, Chromium runs its own WebAuthn, and
that asks every USB security key plugged into the computer, including a
HID-HOP stick, which may in turn ask its paired phone. A test must never do
that. Every page a browser test opens goes through new_page() or guard():
Chromium's DevTools protocol puts the page, and every frame in it, on a
virtual authenticator instead of the computer's own keys. Each page's
DevTools session stays attached for as long as the page is open, because
detaching it gives the page back the real keys.

guard() raises if the virtual authenticator can't be set up, before the page
is used. self_check() then sends one request to the browser's own WebAuthn on
purpose and checks that the virtual authenticator answered it. Every browser
test calls both before its first request.
"""

_sessions = []   # kept for the life of the test: a detached session restores the real keys


def guard(ctx, page, ui=False, **options):
    """ui=True shows the browser's own sign-in sheet, still with only the
    virtual authenticator behind it (for a person to see it in a desktop check).
    options change the virtual authenticator's own (DevTools names), e.g.
    transport="nfc", hasUserVerification=False for a contactless card without a PIN."""
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable", {"enableUI": ui})
    made = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "usb", "hasResidentKey": True, "hasUserVerification": True,
        "isUserVerified": True, "automaticPresenceSimulation": True, **options}})
    _sessions.append((page, cdp, made["authenticatorId"]))
    return page


def new_page(ctx):
    return guard(ctx, ctx.new_page())


def presence(page, on):
    """Whether the page's virtual authenticator answers at once (True) or
    waits, leaving the browser's sheet up until the person cancels it."""
    cdp, authenticator = next((c, a) for p, c, a in _sessions if p is page)
    cdp.send("WebAuthn.setAutomaticPresenceSimulation", {"authenticatorId": authenticator, "enabled": on})


def guarded(page):
    return any(p is page for p, _, _ in _sessions)


def self_check(ctx, sw, url):
    """A request from a guarded page goes to the browser's own WebAuthn (with
    the extension switched off; sw=None for a browser without the extension);
    the virtual authenticator must be the one that makes the key. Raises
    otherwise, and the test stops."""
    page = new_page(ctx)
    page.goto(url)
    if sw:
        sw.evaluate("chrome.storage.local.set({ enabled: false })")
    try:
        got = page.evaluate("""navigator.credentials.create({ publicKey: {
            rp: { name: 'guard check' }, user: { id: new Uint8Array(16).fill(1), name: 'guard', displayName: 'Guard' },
            challenge: new Uint8Array(32).fill(2), pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 5000 } })
            .then(() => 'created', e => 'failed ' + e.name)""")
        cdp, authenticator = next((c, a) for p, c, a in _sessions if p is page)
        made = cdp.send("WebAuthn.getCredentials", {"authenticatorId": authenticator})["credentials"]
    finally:
        if sw:
            sw.evaluate("chrome.storage.local.set({ enabled: true })")
        page.close()
    if got != "created" or len(made) != 1:
        raise SystemExit(f"webauthn_guard: the virtual authenticator did not answer ({got}, {len(made)} keys); stopping")
    print("webauthn_guard: a request handed back to the browser reached the virtual authenticator")
