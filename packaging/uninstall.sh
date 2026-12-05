#!/bin/sh
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

# Removes the HID-HOP helper from this Mac:
#   sudo "/Library/Application Support/HID-HOP/uninstall.sh"
# The browser extension is removed in the browser itself. Each person's log,
# ~/Library/Logs/HID-HOP, is theirs to delete.
[ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 1; }
for dir in "Google/Chrome" "Microsoft/Edge" "Application Support/Chromium" "Application Support/BraveSoftware/Brave-Browser"; do
  rm -f "/Library/$dir/NativeMessagingHosts/com.hidhop.host.json" "/Library/$dir/NativeMessagingHosts/com.hidhop.cryptnox.json"
done
rm -rf "/Library/Application Support/HID-HOP"
pkgutil --forget com.hidhop.host.pkg >/dev/null 2>&1
echo "HID-HOP helper removed."
