#!/bin/sh
set -eu
# Install a digest-pinned, cosign-verified bundle. No tags, no fallback.
BUNDLE_DIR=${1:-/opt/rout/single-sovereign}
: "${ROUT_IMAGE:?digest-pinned ROUT_IMAGE required}"
: "${ROUT_ADMIN_IMAGE:?digest-pinned ROUT_ADMIN_IMAGE required}"
case "$ROUT_IMAGE:$ROUT_ADMIN_IMAGE" in *@sha256:*@sha256:*) ;; *) echo "images must be digest-pinned" >&2; exit 1;; esac
test -f "$BUNDLE_DIR/bundle-manifest.json"
if [ -f "$BUNDLE_DIR/bundle-manifest.sigstore.json" ]; then
  : "${ROUT_COSIGN_CERT_IDENTITY:?cosign identity required}"
  cosign verify-blob --bundle "$BUNDLE_DIR/bundle-manifest.sigstore.json" \
    --certificate-identity "$ROUT_COSIGN_CERT_IDENTITY" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$BUNDLE_DIR/bundle-manifest.json"
else
  echo "unsigned bundle manifest refused" >&2; exit 1
fi
python3 "$BUNDLE_DIR/scripts/verify-bundle.py" "$BUNDLE_DIR"
install -d -m 0700 /run/rout-app /run/rout-admin /run/rout-secrets /var/log/rout
chown rout-app:rout-app /run/rout-app; chown rout-admin:rout-admin /run/rout-admin
chmod 0600 /run/rout-app/runtime.env /run/rout-admin/runtime.env
if grep -Eq '^(ROUT_VAULT_KEK|PSP_ENCRYPTION_KEY|ROUT_EVIDENCE_KEK|ROUT_SUBJECT_MASTER_KEY|CRON_SECRET)=' /run/rout-admin/runtime.env; then
  echo "KEK/cron material forbidden in rout-admin env" >&2; exit 1
fi
swapoff -a || true
systemctl mask swap.target >/dev/null 2>&1 || true
nft -c -f "$BUNDLE_DIR/nftables-single.nft" && nft -f "$BUNDLE_DIR/nftables-single.nft"
cp "$BUNDLE_DIR"/systemd/*.service "$BUNDLE_DIR"/systemd/*.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now rout-single.service rout-ram-sampler.service rout-alert-check.timer
