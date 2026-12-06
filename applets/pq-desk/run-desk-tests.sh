#!/bin/sh
# Desk tests for the post-quantum building blocks, in jCardSim. No card.
#   JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar ./run-desk-tests.sh
# jCardSim (Apache-2.0) isn't kept in this repository: download its 2.2.2 jar
# from the project's releases and point JCARDSIM_JAR at it.
set -e
: "${JCARDSIM_JAR:?set JCARDSIM_JAR to the jCardSim 2.2.2 jar}"
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac -nowarn -d "$out" -cp "$JCARDSIM_JAR" \
  $(find "$here/src" "$here/test-stubs" "$here/test" -name '*.java')
java -cp "$out:$JCARDSIM_JAR" org.hidhop.pq.KeccakDeskTest
