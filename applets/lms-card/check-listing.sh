#!/bin/sh
# Checks the converter's listing (JCA) of the card build (DESIGN.md section 4):
#   check-listing.sh <listing.jca> <compiled classes directory>
# - the package holds exactly the expected classes, and no class from desk/;
# - the persistent index `next` is written in exactly two places: the reset
#   in key generation (keygen) and the increment in 0x73 (begin);
# - the other state the leaf rules rest on is written only where the design
#   says: `currentTree` and `bottomTree` (install, key generation, and the
#   tree step that signs or draws a tree), `keyState` (twice in key
#   generation, once when the first tree is signed);
# - the overridable hooks have the bodies the card needs: the tear and fault
#   points empty, the draw the generator's only, the parameter sets constant.
# Every comparison is exact, so a listing in another format fails.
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

# The methods that write a field of LmsApplet (putfield), one line per write, sorted.
sites() {
  awk -v f="LmsApplet.$1" '/\.method /{m=$0} index($0, "putfield") && $0 ~ (f "$") {
    sub(/^[[:space:]]*\.method[[:space:]]+/, "", m); sub(/[[:space:]]*\{.*/, "", m); sub(/ [0-9]+$/, "", m); print m}' "$jca" |
    sort | tr '\n' ';'
}
# A method's instructions, without labels, token numbers or stack sizes.
body() {
  awk -v sig="$1" 'index($0, ".method") && index($0, " " sig " ") {on=1; next} on && /^[[:space:]]*}/ {exit} on' "$jca" |
    grep -v -E '^[[:space:]]*\.(stack|locals)' | sed -E 's/^[[:space:]]*(L[0-9]+:)?[[:space:]]*//; s/ [0-9]+;/;/' |
    tr -s '\t' ' ' | grep -v '^$' | tr '\n' '|'
}
pin() {
  [ "$2" = "$3" ] || fail "$1: '$2', expected '$3'"
}

pin "writes of next" "$(sites next)" "private begin(Ljavacard/framework/APDU;[B)V;private keygen(B)V;"
pin "writes of currentTree" "$(sites currentTree)" "private keygen(B)V;private signTree(S)V;protected <init>()V;"
pin "writes of bottomTree" "$(sites bottomTree)" "private drawTree(S)V;private keygen(B)V;protected <init>()V;"
pin "writes of keyState" "$(sites keyState)" "private keygen(B)V;private keygen(B)V;private signTree(S)V;"
pin "tear(B)V" "$(body 'tear(B)V')" "return;|"
pin "fault(B[BS)V" "$(body 'fault(B[BS)V')" "return;|"
pin "draw([BSSB)V" "$(body 'draw([BSSB)V')" \
  "getfield_a_this; // reference org/hidhop/lms/LmsApplet.rng|aload_1;|sload_2;|sload_3;|invokevirtual; // generateData([BSS)V|return;|"
pin "lmsTypeOf(B)B" "$(body 'lmsTypeOf(B)B')" "sconst_5;|sreturn;|"
pin "otsTypeOf(B)B" "$(body 'otsTypeOf(B)B')" "sconst_3;|sreturn;|"
echo "listing: classes [$declared], no desk classes; next written in keygen and begin only; currentTree," \
  "bottomTree and keyState only where the design says; tear and fault empty, draw the generator's, H5/W4 constant"
