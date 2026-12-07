#!/bin/sh
# Desk tests for the LMS signer, in jCardSim. No card.
#   JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar RFC8554_TXT=/path/to/rfc8554.txt \
#     [BC_JAR=/path/to/bcprov-jdk18on-1.87.jar] ./run-desk-tests.sh
# jCardSim (Apache-2.0) and Bouncy Castle (an MIT-style licence) aren't kept
# in this repository: download jCardSim's 2.2.2 jar from its releases and
# Bouncy Castle's provider jar from bouncycastle.org or Maven Central. The
# RFC's text comes from https://www.rfc-editor.org/rfc/rfc8554.txt.
#
# Runs this project's verifier against RFC 8554's test cases, then the
# applet's desk tests (DESIGN.md section 6), then, with BC_JAR, Bouncy
# Castle's verifier over the RFC's cases and every signature the desk tests
# released.
set -e
: "${JCARDSIM_JAR:?set JCARDSIM_JAR to the jCardSim 2.2.2 jar}"
: "${RFC8554_TXT:?set RFC8554_TXT to RFC 8554 as text}"
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
python3 -I "$here/rfc8554-vectors.py" "$RFC8554_TXT" > "$out/rfc.txt"
javac -nowarn -d "$out/classes" -cp "$JCARDSIM_JAR" \
  $(find "$here/src" "$here/desk" "$here/host" "$here/test" -name '*.java')
java -cp "$out/classes" org.hidhop.lms.host.LmsVerifyTest "$out/rfc.txt"
java -cp "$out/classes:$JCARDSIM_JAR" org.hidhop.lms.LmsDeskTest "$out/rfc.txt" "$out/desk-signatures.txt"
if [ -n "$BC_JAR" ]; then
  javac -nowarn -d "$out/classes" -cp "$out/classes:$BC_JAR" $(find "$here/test-bc" -name '*.java')
  java -cp "$out/classes:$BC_JAR" org.hidhop.lms.host.BcCrossCheck "$out/rfc.txt" "$out/desk-signatures.txt"
else
  echo "Bouncy Castle's cross-check not run: set BC_JAR" >&2
fi
