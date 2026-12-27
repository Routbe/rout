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
command -v sops >/dev/null || { echo "sops required for age/SOPS secret decryption" >&2; exit 1; }
install -d -m 0700 /run/rout-app /run/rout-admin /run/rout-cron /run/rout-secrets /var/log/rout /etc/rout/secrets
chown rout-app:rout-app /run/rout-app; chown rout-admin:rout-admin /run/rout-admin
# Ciphertext + age identity are delivered out of band into
# /etc/rout/secrets (root-only). Plaintext exists only after
# rout-secrets.service decrypts it into tmpfs; install proves that
# path before enabling the app, and rout-secrets.py itself refuses
# forbidden KEK/cron material in the admin env.
python3 "$BUNDLE_DIR/scripts/rout-secrets.py"
swapoff -a || true
systemctl mask swap.target >/dev/null 2>&1 || true
# Persist as /etc/nftables.conf (boot load) -- never the Debian default
# flush+forward-drop ruleset, which blackholes container egress.
install -m 0644 "$BUNDLE_DIR/nftables-single.nft" /etc/nftables.conf
nft -c -f /etc/nftables.conf && nft -f /etc/nftables.conf
cp "$BUNDLE_DIR"/systemd/*.service "$BUNDLE_DIR"/systemd/*.timer /etc/systemd/system/
systemctl daemon-reload
install -d -m 0700 /var/lib/rout/custody
# rout-unbound (validating DNS) then rout-neon-pg before rout-single:
# the nft apply above wiped the
# neon_pg4/neon_pg6 sets, and container 5432 egress is pinned to
# them; the resolver repopulates from DATABASE_URL (last-good on
# DNS failure) before the app starts, the timer refreshes rotation.
systemctl enable --now rout-secrets.service rout-unbound.service rout-neon-pg.service rout-neon-pg.timer rout-single.service rout-ram-sampler.service rout-alert-check.timer rout-custody-export.timer rout-storage-check.timer
# Cron units run as uid 10004; systemd refuses a bare numeric uid
# without a passwd entry (217/USER), so create the system user first.
getent group rout-cron >/dev/null 2>&1 || groupadd --system --gid 10004 rout-cron
id rout-cron >/dev/null 2>&1 || useradd --system --uid 10004 --gid 10004 --no-create-home --shell /usr/sbin/nologin rout-cron
# Cron schedule (15 generated timers + heartbeat): active node only.
# Standby is read from the rendered node env, same switch rout-pull
# syncs on every apply; the marker makes the units skip even if a
# timer is enabled by hand, and the app hard-404s cron on standby.
if grep -qx 'ROUT_STANDBY=true' /etc/rout/single-sovereign.env 2>/dev/null; then
  printf 'standby\n' > /etc/rout/cron-standby
  chmod 0644 /etc/rout/cron-standby
  # shellcheck disable=SC2046
  systemctl disable --now $(cd "$BUNDLE_DIR/systemd" && ls rout-cron-*.timer) || true
else
  if [ -e /etc/rout/cron-standby ] || [ ! -e /var/lib/rout-cron/enabled-at ]; then
    install -d -m 0750 /var/lib/rout-cron
    date +%s > /var/lib/rout-cron/enabled-at
    chmod 0644 /var/lib/rout-cron/enabled-at
  fi
  rm -f /etc/rout/cron-standby
  # shellcheck disable=SC2046
  systemctl enable --now $(cd "$BUNDLE_DIR/systemd" && ls rout-cron-*.timer)
fi
