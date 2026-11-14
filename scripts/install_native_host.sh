#!/bin/sh
# Installs the Cryptnox Native Messaging host for Chrome, Chromium, Edge and
# Brave on macOS (per user, no admin rights). Only the Cryptnox extension
# (its ID is pinned by the "key" in extension/manifest.json) may start it.
#
# The host is copied to ~/Library/Application Support/Cryptnox/native-host
# with its own venv: macOS privacy protection stops processes the browser
# starts from reading ~/Documents, ~/Desktop or ~/Downloads, so it can't run
# from a checkout there. Re-run after changing helper/*.py.
#
#   scripts/install_native_host.sh            # install / update
#   scripts/install_native_host.sh --remove   # uninstall
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME=com.hidhop.cryptnox
ID="$(tr -d '[:space:]' < "$ROOT/extension/EXTENSION_ID")"
DEST="$HOME/Library/Application Support/Cryptnox/native-host"
BROWSERS="Google/Chrome Chromium Microsoft_Edge BraveSoftware/Brave-Browser"

for app in $BROWSERS; do
  base="$HOME/Library/Application Support/$(echo "$app" | tr _ ' ')"
  [ -d "$base" ] || continue
  dir="$base/NativeMessagingHosts"
  if [ "$1" = "--remove" ]; then
    rm -f "$dir/$NAME.json" && echo "removed: $dir/$NAME.json"
    continue
  fi
  mkdir -p "$dir"
  cat > "$dir/$NAME.json" <<JSON
{
  "name": "$NAME",
  "description": "Cryptnox card for passkeys (PC/SC FIDO2 bridge)",
  "path": "$DEST/native_host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$ID/"]
}
JSON
  echo "registered: $dir/$NAME.json"
done
if [ "$1" = "--remove" ]; then rm -rf "$DEST" && echo "removed: $DEST"; exit 0; fi

mkdir -p "$DEST"
[ -x "$DEST/venv/bin/python" ] || python3 -m venv "$DEST/venv"
"$DEST/venv/bin/pip" install -q --disable-pip-version-check fido2==2.0.0 cryptography pyscard pyserial
cp "$ROOT/helper/cryptnox_helper.py" "$ROOT/helper/native_host.py" "$ROOT/helper/dongle_link.py" "$ROOT/tests/fake_card.py" "$DEST/"
cat > "$DEST/native_host.sh" <<SH
#!/bin/sh
exec "$DEST/venv/bin/python" -I "$DEST/native_host.py" "\$@"
SH
chmod +x "$DEST/native_host.sh"
echo "host installed: $DEST"
