#!/bin/sh
# Builds the LMS signer applet's CAP file (src/ only) for a Java Card 3.0.5 card (JCOP 4), with
# Oracle's Java Card Development Kit Tools, and checks it with the kit's
# off-card verifier:
#   JCDK_HOME=/path/to/unpacked/kit ./build-cap.sh <output directory>
#
# Written for and run with Java Card Development Kit Tools 26.1 (the zip
# java_card_devkit_tools-bin-v26.1-b_857-02-NOV-2026.zip, from Oracle's Java
# Card downloads page; its licence is accepted at download and the kit is not
# kept in this repository). The Tools ask for JDK 17 or newer.
#
# The kit is treated as a library, not as a program to run: nothing under its
# bin/ is executed. The converter and the verifier are called with java -cp on
# the kit's jars, from a working folder outside the kit, with every path given
# as an argument.
set -e
out_dir=${1:?usage: JCDK_HOME=/path/to/kit build-cap.sh <output directory>}
: "${JCDK_HOME:?set JCDK_HOME to the unpacked Java Card Development Kit Tools}"
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out_dir"
out_dir=$(cd "$out_dir" && pwd)

PKG=org.hidhop.lms
PKG_AID=0xF0:0x48:0x49:0x44:0x48:0x4F:0x50:0x4C:0x4D          # F0 "HIDHOPLM"
APPLET_AID=0xF0:0x48:0x49:0x44:0x48:0x4F:0x50:0x4C:0x4D:0x01  # the package AID, then 01
APPLET_CLASS=org.hidhop.lms.LmsApplet
VERSION=1.0
TARGET=3.0.5

lib=$JCDK_HOME/lib
for f in tools.jar json.jar jctasks_tools.jar commons-cli-1.11.0.jar api_classic-$TARGET.jar; do
  [ -f "$lib/$f" ] || { echo "build-cap: $lib/$f not found (is JCDK_HOME the unpacked Tools 26.1?)" >&2; exit 1; }
done
TOOLS_CP=$lib/tools.jar:$lib/json.jar:$lib/jctasks_tools.jar:$lib/commons-cli-1.11.0.jar
API_JAR=$lib/api_classic-$TARGET.jar

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/classes" "$work/out"
cd "$work"

# Java 8 class files (the converter reads up to version 54), compiled against
# the Java Card API only: its java.lang, not the JDK's.
javac -source 8 -target 8 -Xlint:-options -nowarn -g \
  -bootclasspath "$API_JAR" -classpath "$API_JAR" \
  -d "$work/classes" $(find "$here/src" -name '*.java')

# The platform's export files, for the converter and the verifier. They are
# data inside the kit's tools.jar.
unzip -q "$lib/tools.jar" "api_export_files_$TARGET/*" -d "$work/exp"
EXP=$work/exp/api_export_files_$TARGET

# No -i: the applet uses no 32-bit int, so the card needs no int support.
java -cp "$TOOLS_CP" com.sun.javacard.converter.Main -nobanner -target "$TARGET" \
  -classdir "$work/classes" -exportpath "$EXP" \
  -applet "$APPLET_AID" "$APPLET_CLASS" \
  -out CAP EXP JCA -d "$work/out" \
  "$PKG" "$PKG_AID" "$VERSION"

cap=$(find "$work/out" -name '*.cap')
[ "$(echo "$cap" | wc -l | tr -d ' ')" = 1 ] && [ -f "$cap" ] || { echo "build-cap: expected one CAP file, found: ${cap:-none}" >&2; exit 1; }

# The verifier takes the export files of every package the CAP imports.
java -cp "$TOOLS_CP" com.sun.javacard.offcardverifier.Verifier -nobanner -target "$TARGET" \
  "$EXP/java/lang/javacard/lang.exp" \
  "$EXP/javacard/framework/javacard/framework.exp" \
  "$EXP/javacard/security/javacard/security.exp" \
  "$EXP/javacardx/crypto/javacard/crypto.exp" \
  "$cap"

jca=$(find "$work/out" -name '*.jca')
[ -f "$jca" ] || { echo "build-cap: no JCA listing" >&2; exit 1; }
"$here/check-listing.sh" "$jca" "$work/classes"

cp "$cap" "$out_dir/hidhop-lms-card.cap"
cp "$jca" "$out_dir/hidhop-lms-card.jca"
echo "CAP: $out_dir/hidhop-lms-card.cap ($(wc -c < "$out_dir/hidhop-lms-card.cap" | tr -d ' ') bytes)"
echo "package AID $PKG_AID, applet AID $APPLET_AID, version $VERSION, target $TARGET"
# The hash is kept beside the CAP: the sitting records it, and the load dialog shows the hash of
# the file it loads, which must equal the recorded one.
(cd "$out_dir" && shasum -a 256 hidhop-lms-card.cap > hidhop-lms-card.cap.sha256)
cat "$out_dir/hidhop-lms-card.cap.sha256"
