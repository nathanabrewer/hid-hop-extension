#!/bin/sh
# Times the post-quantum desk applet, on a card or in jCardSim:
#   JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar ./run-card-timing.sh --sim vectors.txt [--reps k] [--perm-reps k] [--skip-rsa]
#   JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar ./run-card-timing.sh --reader <part of the reader's name> vectors.txt [--reps k] [--perm-reps k] [--skip-rsa]
#   JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar ./run-card-timing.sh --list
#   JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar ./run-card-timing.sh (--sim | --reader <part of the reader's name>) ct-vectors.txt --ct <runs per class> [--ct-csv file]
# vectors.txt comes from make-mlkem-vectors.py. On a card the applet must
# already be installed; this program only selects it and sends its own
# commands (see host/org/hidhop/pq/host/CardTiming.java). It never
# authenticates to the card manager, installs, deletes or changes keys.
set -e
: "${JCARDSIM_JAR:?set JCARDSIM_JAR to the jCardSim 2.2.2 jar (the --sim run uses it; it is on the class path for all)}"
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac -nowarn -d "$out" -cp "$JCARDSIM_JAR" $(find "$here/src" "$here/host" -name '*.java')
java -cp "$out:$JCARDSIM_JAR" org.hidhop.pq.host.CardTiming "$@"
