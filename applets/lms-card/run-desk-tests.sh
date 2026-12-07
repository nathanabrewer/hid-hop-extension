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
# applet's desk tests (DESIGN.md section 6), then the card-sitting runner
# against the applet in jCardSim (its command guard, a whole session, and
# emulated card pulls in each phase), then, with BC_JAR, Bouncy Castle's
# verifier over the RFC's cases and every signature the desk tests and the
# runner released.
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
java -cp "$out/classes" org.hidhop.lms.host.LmsCardRunTest
run() {
  java "$@" -cp "$out/classes:$JCARDSIM_JAR" org.hidhop.lms.host.LmsCardRun --sim --ledger "$out/runner.txt" \
    $runner_steps > "$out/runner.log" 2>&1 || { cat "$out/runner.log"; exit 1; }
  grep -E '^(ok|FAIL) |^failures' "$out/runner.log" | tail -4
}
runner_steps="status + keygen --leaves 1 + sign 12 + refusals + drawpull + sign 40 + check"
echo "runner, a whole session in the simulator: $runner_steps"
run -Dlms.sim.seed=00112233445566778899aabbccddeeff
# Each run is a new simulated card; a seed of its own gives it a key of its own, as a card's
# generator would (two runs with one seed would make one key twice, and the ledger, which spans
# the runs, would rightly count its leaves as used twice).
n=1
for phase in begin finish tree root keygen; do
  runner_steps="keygen + pulls $phase 15 + check"
  echo "runner, 15 emulated pulls during $phase"
  run -Dlms.sim.seed=0a0b0c0d0e0f1011121314151617180$n -Dlms.sim.pulls=0.1
  n=$((n + 1))
done
if [ -n "$BC_JAR" ]; then
  javac -nowarn -d "$out/classes" -cp "$out/classes:$BC_JAR" $(find "$here/test-bc" -name '*.java')
  java -cp "$out/classes:$BC_JAR" org.hidhop.lms.host.BcCrossCheck "$out/rfc.txt" "$out/desk-signatures.txt" "$out/runner.txt"
else
  echo "Bouncy Castle's cross-check not run: set BC_JAR" >&2
fi
