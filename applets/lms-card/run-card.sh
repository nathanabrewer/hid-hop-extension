#!/bin/sh
# The card sitting's runner (SITTING.md) on a card on a PC/SC reader:
#   run-card.sh <part of the reader's name> <ledger file> <step> [+ <step> ...]
# for example
#   run-card.sh Cryptnox /path/to/ledger.txt status + keygen --leaves 1 + sign 30
# It compiles host/ only (no simulator) and talks only to the applet: SELECT
# of its AID and its own commands (LmsCardRun says exactly what it sends).
# Loading, installing and deleting the applet are not done here.
#
# The ledger is appended to, across runs; keep it with the sitting's record.
# With BC_JAR set, Bouncy Castle's verifier then checks every signature in the
# ledger as well.
set -e
reader=${1:?usage: run-card.sh <part of the reader's name> <ledger file> <step> [+ <step> ...]}
ledger=${2:?usage: run-card.sh <part of the reader's name> <ledger file> <step> [+ <step> ...]}
shift 2
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac -nowarn -d "$out/classes" $(find "$here/host" -name '*.java')
status=0
java -cp "$out/classes" org.hidhop.lms.host.LmsCardRun --reader "$reader" --ledger "$ledger" "$@" || status=$?
if [ -n "$BC_JAR" ]; then
  javac -nowarn -d "$out/classes" -cp "$out/classes:$BC_JAR" $(find "$here/test-bc" -name '*.java')
  java -cp "$out/classes:$BC_JAR" org.hidhop.lms.host.BcCrossCheck "$ledger" || status=$?
else
  echo "Bouncy Castle's check of the ledger not run: set BC_JAR" >&2
fi
exit $status
