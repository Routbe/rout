#!/usr/bin/env bash
# Verify artefact manifest + signature off-VM.
# Usage: verify-artefacts.sh DIR PUBKEY
set -euo pipefail
DIR="${1:?artefact dir}"; PUB="${2:?public key path}"
cd "$DIR"
sha256sum --check --strict MANIFEST.sha256
if [ -f MANIFEST.sha256.minisig ] && command -v minisign >/dev/null; then
  minisign -V -p "$PUB" -m MANIFEST.sha256 -x MANIFEST.sha256.minisig
elif [ -f MANIFEST.sha256.sig ] && command -v cosign >/dev/null; then
  cosign verify-blob --key "$PUB" \
    --signature MANIFEST.sha256.sig MANIFEST.sha256
elif [ -f MANIFEST.sha256.sig ] && command -v openssl >/dev/null; then
  openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin \
    -in MANIFEST.sha256 -sigfile MANIFEST.sha256.sig
else
  echo "FAIL: geen verifieerbare handtekening gevonden" >&2
  exit 1
fi
echo "OK: manifest + handtekening geverifieerd in $DIR"
