#!/bin/sh
# Builds the macOS installer for the HID-HOP helper: a universal program,
# signed with a Developer ID, in a signed package, notarized when a notary
# profile is given.
#
#   packaging/build_pkg.sh                 build and sign
#   NOTARY_KEY_ID=... NOTARY_ISSUER=... packaging/build_pkg.sh
#       also notarize and staple, with an App Store Connect API key whose
#       file is ~/.appstoreconnect/private_keys/AuthKey_<key id>.p8
#   NOTARY_PROFILE=name packaging/build_pkg.sh   the same, with a keychain profile
#
# SIGN_APP and SIGN_PKG pick the certificates (a name or a fingerprint). By
# default they are the first "Developer ID Application" and "Developer ID
# Installer" certificates in the keychain whose holder starts with SIGN_NAME;
# with SIGN_NAME unset, the first of each.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SIGN_NAME="${SIGN_NAME:-}"
# By fingerprint, because a keychain may hold two certificates of one name.
pick() { security find-identity -v | awk -v want="$1: $SIGN_NAME" 'index($0, want) { print $2; exit }'; }
SIGN_APP="${SIGN_APP:-$(pick "Developer ID Application")}"
SIGN_PKG="${SIGN_PKG:-$(pick "Developer ID Installer")}"
[ -n "$SIGN_APP" ] && [ -n "$SIGN_PKG" ] || { echo "no Developer ID Application and Installer certificates${SIGN_NAME:+ for $SIGN_NAME}"; exit 1; }
ID="$(tr -d '[:space:]' < "$ROOT/extension/EXTENSION_ID")"
NAME=com.hidhop.cryptnox
OUT="$ROOT/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

cd "$ROOT/helper-swift"
swift build -c release --arch arm64 --arch x86_64
BIN="$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)"
VERSION="$("$BIN/hidhop-host" --version)"

# Everything lives under /Library: one install serves every account on the
# Mac, and nothing sits in a folder macOS keeps browsers' helpers out of.
HOME_DIR="$STAGE/root/Library/Application Support/HID-HOP"
mkdir -p "$HOME_DIR"
cp "$BIN/hidhop-host" "$HOME_DIR/"
cp -R "$BIN/HIDHopHost_HIDHopHostKit.bundle" "$HOME_DIR/"
cp "$ROOT/packaging/uninstall.sh" "$HOME_DIR/"
chmod 755 "$HOME_DIR/hidhop-host" "$HOME_DIR/uninstall.sh"
codesign --force --options runtime --timestamp --identifier com.hidhop.host --sign "$SIGN_APP" "$HOME_DIR/hidhop-host"

# Where each browser looks for helpers installed for the whole Mac.
for dir in "Google/Chrome" "Microsoft/Edge" "Application Support/Chromium" "Application Support/BraveSoftware/Brave-Browser"; do
  d="$STAGE/root/Library/$dir/NativeMessagingHosts"
  mkdir -p "$d"
  cat > "$d/$NAME.json" <<JSON
{
  "name": "$NAME",
  "description": "HID-HOP: FIDO2 cards in a USB reader, for sign-in on web pages",
  "path": "/Library/Application Support/HID-HOP/hidhop-host",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$ID/"]
}
JSON
done

mkdir -p "$OUT"
pkgbuild --root "$STAGE/root" --identifier com.hidhop.host.pkg --version "$VERSION" --install-location / \
         --scripts "$ROOT/packaging/scripts" "$STAGE/unsigned.pkg" >/dev/null
PKG="$OUT/HID-HOP-Helper-$VERSION.pkg"
productsign --timestamp --sign "$SIGN_PKG" "$STAGE/unsigned.pkg" "$PKG" >/dev/null
echo "built $PKG"
if [ -n "$NOTARY_KEY_ID" ] && [ -n "$NOTARY_ISSUER" ]; then
  # An App Store Connect API key, kept where Apple's tools look for one.
  xcrun notarytool submit "$PKG" --key "${NOTARY_KEY:-$HOME/.appstoreconnect/private_keys/AuthKey_$NOTARY_KEY_ID.p8}" \
        --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER" --wait
  xcrun stapler staple "$PKG"
elif [ -n "$NOTARY_PROFILE" ]; then
  xcrun notarytool submit "$PKG" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$PKG"
else
  echo "not notarized: set NOTARY_KEY_ID and NOTARY_ISSUER, or NOTARY_PROFILE"
fi
