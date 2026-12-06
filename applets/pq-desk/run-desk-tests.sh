#!/bin/sh
# Desk tests for the post-quantum building blocks, in jCardSim. No card.
# Also compiles the card timing runner (host/), which run-card-timing.sh runs.
#   JCARDSIM_JAR=/path/to/jcardsim-2.2.2.jar [MLKEM_ACVP_JSON=/path/to/internalProjection.json] ./run-desk-tests.sh
# jCardSim (Apache-2.0) isn't kept in this repository: download its 2.2.2 jar
# from the project's releases and point JCARDSIM_JAR at it.
# ML-KEM-512 vectors: NIST's ACVP-Server ML-KEM-encapDecap-FIPS203
# internalProjection.json (public domain) when MLKEM_ACVP_JSON names it, and
# fresh keys from OpenSSL 3.5 or newer when it is on the PATH (or OPENSSL
# names it). At least one of the two is needed.
set -e
: "${JCARDSIM_JAR:?set JCARDSIM_JAR to the jCardSim 2.2.2 jar}"
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac -nowarn -d "$out" -cp "$JCARDSIM_JAR" \
  $(find "$here/src" "$here/test" "$here/host" -name '*.java')
java -cp "$out:$JCARDSIM_JAR" org.hidhop.pq.KeccakDeskTest

vectors=""
if [ -n "$MLKEM_ACVP_JSON" ]; then
  python3 -I "$here/make-mlkem-vectors.py" acvp "$MLKEM_ACVP_JSON" > "$out/acvp.txt"
  vectors="$out/acvp.txt"
fi
if "${OPENSSL:-openssl}" list -kem-algorithms 2>/dev/null | grep -qi 'ml-kem-512'; then
  python3 -I "$here/make-mlkem-vectors.py" openssl 8 > "$out/openssl.txt"
  vectors="$vectors $out/openssl.txt"
fi
if [ -z "$vectors" ]; then
  echo "no ML-KEM vectors: set MLKEM_ACVP_JSON, or put OpenSSL 3.5 or newer on the PATH" >&2
  exit 1
fi
# shellcheck disable=SC2086
java -cp "$out:$JCARDSIM_JAR" org.hidhop.pq.MlKemDeskTest $vectors

# The constant-time runner (CardTiming --ct), on one OpenSSL key and many
# ciphertexts for it.
if "${OPENSSL:-openssl}" list -kem-algorithms 2>/dev/null | grep -qi 'ml-kem-512'; then
  python3 -I "$here/make-mlkem-vectors.py" openssl-ct 4 > "$out/openssl-ct.txt"
  java -cp "$out:$JCARDSIM_JAR" org.hidhop.pq.host.DecapsTimingDeskTest "$out/openssl-ct.txt"
else
  echo "constant-time runner not tested: it needs OpenSSL 3.5 or newer on the PATH" >&2
fi
