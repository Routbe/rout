#!/usr/bin/env bash
# Build + sign an artefact manifest. Usage: sign-artefacts.sh DIR KEY
# Prefers minisign, falls back to cosign sign-blob, then openssl
# Ed25519. Fails closed when no signer exists: unsigned artefacts
# must never be presented as signed proof.
set -euo pipefail
DIR="${1:?artefact dir}"; KEY="${2:?signing key path}"
cd "$DIR"
find . -type f ! -name 'MANIFEST.sha256*' -print0 | sort -z \
  | xargs -0 sha256sum > MANIFEST.sha256
if command -v minisign >/dev/null; then
  minisign -S -s "$KEY" -m MANIFEST.sha256 -x MANIFEST.sha256.minisig
elif command -v cosign >/dev/null; then
  cosign sign-blob --yes --key "$KEY" \
    --output-signature MANIFEST.sha256.sig MANIFEST.sha256
elif command -v openssl >/dev/null; then
  openssl pkeyutl -sign -inkey "$KEY" -rawin \
    -in MANIFEST.sha256 -out MANIFEST.sha256.sig
else
  echo "FAIL: geen minisign/cosign/openssl signer; artefacten blijven ongetekend" >&2
  exit 1
fi
echo "signed: $DIR/MANIFEST.sha256 (+ signature)"
