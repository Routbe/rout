#!/usr/bin/env bash
# Deploy gate (fail-closed): production nodes pull ONLY from the mirrored
# registry, ONLY by digest, and ONLY after Cosign signature verification
# and CycloneDX SBOM attestation verification for the exact linux/amd64
# digest that will run on the Swiss nodes. Tags are refused.
#
# Usage: ROUT_MIRRORED_REGISTRY=<host> verify-release-images.sh \
#          <image>@sha256:<digest> [...]
# The image path must already point at the mirrored registry host.
set -euo pipefail

: "${ROUT_MIRRORED_REGISTRY:?mirrored registry is required; refusing to deploy from a public registry}"
: "${COSIGN_CERTIFICATE_IDENTITY_REGEXP:?cosign certificate identity regexp is required}"
COSIGN_OIDC_ISSUER="${COSIGN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"
command -v cosign >/dev/null || { echo "cosign binary missing" >&2; exit 1; }
[ "$#" -ge 1 ] || { echo "no images given" >&2; exit 1; }

for ref in "$@"; do
  case "$ref" in
    "$ROUT_MIRRORED_REGISTRY"/*@sha256:*) ;;
    *) echo "refusing non-mirrored or non-digest reference: $ref" >&2; exit 1 ;;
  esac
  cosign verify \
    --certificate-identity-regexp "$COSIGN_CERTIFICATE_IDENTITY_REGEXP" \
    --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" \
    "$ref" >/dev/null
  cosign verify-attestation \
    --type cyclonedx \
    --certificate-identity-regexp "$COSIGN_CERTIFICATE_IDENTITY_REGEXP" \
    --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" \
    "$ref" >/dev/null
  echo "OK cosign+sbom $ref"
done
