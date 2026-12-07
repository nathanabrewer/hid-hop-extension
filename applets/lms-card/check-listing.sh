#!/bin/sh
# Checks the converter's listing (JCA) of the card build (DESIGN.md section 4):
#   check-listing.sh <listing.jca> <compiled classes directory>
# - the package holds exactly the expected classes, and no class from desk/;
# - the persistent index `next` is written in exactly two places: the reset
#   in key generation (keygen) and the increment in 0x73 (begin).
set -e
jca=${1:?usage: check-listing.sh <listing.jca> <classes directory>}
classes=${2:?usage: check-listing.sh <listing.jca> <classes directory>}
fail() { echo "check-listing: $*" >&2; exit 1; }

expected="LmsApplet"
declared=$(grep -E '^[[:space:]]*\.class ' "$jca" | sed -E 's/^[[:space:]]*\.class (public |final |abstract )*([A-Za-z0-9_$]+).*/\2/' | sort | tr '\n' ' ' | sed 's/ $//')
[ "$declared" = "$expected" ] || fail "classes in the listing: '$declared', expected '$expected'"
compiled=$(cd "$classes" && find . -name '*.class' | sed 's|^\./||' | sort | tr '\n' ' ' | sed 's/ $//')
[ "$compiled" = "org/hidhop/lms/LmsApplet.class" ] || fail "compiled classes: '$compiled'"
for desk in LmsDeskApplet LmsKatApplet CanaryApplet DeskCard; do
  if grep -q "$desk" "$jca"; then fail "$desk (desk only) appears in the card build"; fi
done

# Every putfield of LmsApplet.next, with the method it is in.
sites=$(awk '/\.method /{m=$0} /putfield.*LmsApplet\.next$/{sub(/^[[:space:]]*\.method[[:space:]]+/, "", m); sub(/[[:space:]]*\{.*/, "", m); print m}' "$jca" | sort | tr '\n' ';')
want="private begin(Ljavacard/framework/APDU;[B)V;private keygen(B)V;"
[ "$sites" = "$want" ] || fail "writes of next: '$sites', expected '$want'"
echo "listing: classes [$declared], no desk classes, next written in keygen and begin only"
