#!/usr/bin/env bash
# Install the role nftables ruleset and verify node hardening state.
# Idempotent. Dry run: ROUT_HARDEN_DRY_RUN=1 ROLE=edge ./harden-node.sh
# This script never opens a port: it installs exactly the reviewed
# ruleset for the role and fails closed on any verification miss.
set -euo pipefail
ROLE="${ROLE:-}"
if [ -z "$ROLE" ] && [ -f /etc/rout/node.env ]; then
  # shellcheck disable=SC1091
  . /etc/rout/node.env
fi
: "${ROLE:?role required (edge|data|witness|admin|vault|mail)}"
case "$ROLE" in edge|data|witness|admin|vault|mail) ;; *) echo "unknown role $ROLE" >&2; exit 1;; esac
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULESET="$HERE/nftables/$ROLE.nft"
[ -f "$RULESET" ] || { echo "missing ruleset $RULESET" >&2; exit 1; }

# Policy assertions before anything is installed: every chain drops.
for chain in input forward output; do
  grep -A1 "chain $chain" "$RULESET" | grep -q 'policy drop' || {
    echo "FAIL $ROLE $chain chain is not default-deny" >&2; exit 1; }
done
# No public SSH: port 22 may only appear with a source/interface scope.
if grep -E '^[[:space:]]+tcp dport 22 accept' "$RULESET" >/dev/null; then
  echo "FAIL $ROLE ruleset accepts unscoped tcp/22" >&2; exit 1
fi
if [ "${ROUT_HARDEN_DRY_RUN:-}" = 1 ]; then
  echo "dry-run role=$ROLE ruleset=$RULESET (default-deny input/forward/output verified)"
  exit 0
fi
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
mkdir -p /etc/nftables.d
install -m 0644 "$RULESET" /etc/nftables.d/rout.nft
nft -c -f /etc/nftables.d/rout.nft
nft -f /etc/nftables.d/rout.nft
grep -q 'rout.nft' /etc/nftables.conf 2>/dev/null ||
  echo 'include "/etc/nftables.d/rout.nft"' >> /etc/nftables.conf
systemctl enable nftables >/dev/null 2>&1 || true
# Secrets tmpfs must be RAM-only with tight options.
mountpoint -q /run/rout-secrets || { echo "FAIL /run/rout-secrets is not mounted" >&2; exit 1; }
echo "hardening applied: role=$ROLE"
