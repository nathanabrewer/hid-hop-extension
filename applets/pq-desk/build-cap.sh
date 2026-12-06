#!/bin/sh
# Builds the desk applet's CAP file for a Java Card 3.0.5 card (JCOP 4), with
# Oracle's Java Card Development Kit Tools, and checks it with the kit's
# off-card verifier:
#   JCDK_HOME=/path/to/java_card_devkit_tools ./build-cap.sh <output directory>
#
# UNTESTED: written before the kit was on this computer. The kit is Oracle's
# (its licence is accepted at download) and is not kept in this repository.
# Before the first use, confirm against the kit's Tools User Guide:
#   TODO the converter's and the verifier's script names under bin/;
#   TODO where the Java Card 3.0.5 API jar and export files are in the kit
#        (API_JAR and EXPORT_DIR override what this script finds);
#   TODO the converter options used below: -i (int support), -target 3.0.5,
#        -exportpath, -classdir, -applet, -out CAP EXP, -d, and the AID form
#        0xF0:0x48:...;
#   TODO the verifier's arguments (export files, then the CAP) and its
#        -target option;
#   TODO the Java version the Tools need, and the newest class file version
#        the converter reads (this script compiles for Java 8).
set -e
out_dir=${1:?usage: JCDK_HOME=/path/to/kit build-cap.sh <output directory>}
: "${JCDK_HOME:?set JCDK_HOME to the unpacked Java Card Development Kit Tools}"
here=$(cd "$(dirname "$0")" && pwd)

PKG=org.hidhop.pq
PKG_AID=0xF0:0x48:0x49:0x44:0x48:0x4F:0x50:0x50:0x51          # F0 "HIDHOPPQ"
APPLET_AID=0xF0:0x48:0x49:0x44:0x48:0x4F:0x50:0x50:0x51:0x01  # the package AID, then 01
APPLET_CLASS=org.hidhop.pq.PqDeskApplet
VERSION=1.0

one() { # one <what> <candidates...>: exactly one path, else stop
  what=$1; shift
  [ "$#" -eq 1 ] && [ -e "$1" ] && { echo "$1"; return; }
  echo "build-cap: expected one $what in $JCDK_HOME, found: ${*:-none}" >&2
  exit 1
}
converter=$(one "converter script" $(find "$JCDK_HOME/bin" -name 'converter.sh' 2>/dev/null))
verifier=$(one "verifier script" $(find "$JCDK_HOME/bin" -name 'verifycap.sh' 2>/dev/null))
API_JAR=${API_JAR:-$(one "Java Card 3.0.5 API jar" $(find "$JCDK_HOME" -name 'api_classic*3.0.5*.jar' 2>/dev/null))}
EXPORT_DIR=${EXPORT_DIR:-$(one "Java Card 3.0.5 export folder" $(find "$JCDK_HOME" -type d -name '*export*3.0.5*' 2>/dev/null))}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/classes" "$out_dir"

# Java 8 class files, compiled against the Java Card API only (its java.lang, not the JDK's).
javac -source 8 -target 8 -Xlint:-options -nowarn -g \
  -bootclasspath "$API_JAR" -classpath "$API_JAR" \
  -d "$work/classes" $(find "$here/src" -name '*.java')

sh "$converter" -nobanner -i -target 3.0.5 \
  -classdir "$work/classes" -exportpath "$EXPORT_DIR" \
  -applet "$APPLET_AID" "$APPLET_CLASS" \
  -out CAP EXP -d "$work/out" \
  "$PKG" "$PKG_AID" "$VERSION"

cap=$(one "CAP file" $(find "$work/out" -name '*.cap'))
lang=$(one "java.lang export file" $(find "$EXPORT_DIR" -name 'lang.exp'))
framework=$(one "javacard.framework export file" $(find "$EXPORT_DIR" -path '*javacard/framework/*' -name 'framework.exp'))
sh "$verifier" -nobanner -target 3.0.5 "$lang" "$framework" "$cap"

cp "$cap" "$out_dir/hidhop-pq-desk.cap"
echo "CAP: $out_dir/hidhop-pq-desk.cap ($(wc -c < "$out_dir/hidhop-pq-desk.cap" | tr -d ' ') bytes)"
echo "package AID $PKG_AID, applet AID $APPLET_AID, version $VERSION"
shasum -a 256 "$out_dir/hidhop-pq-desk.cap"
