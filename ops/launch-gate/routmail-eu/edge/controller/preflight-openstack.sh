#!/usr/bin/env bash
# ROUT / Delplanche — read-only preflight for rout-prod-edge.
# --offline: structural checks only, zero network, zero cloud reads.
# Default: additionally requires OpenStack env + CLI and runs ONLY
# show/list commands. Never prints credential values (names only).
set -u
cd "$(dirname "$0")/.." || exit 2

OFFLINE=0
[ "${1:-}" = "--offline" ] && OFFLINE=1
FAIL=0
ok()   { echo "preflight PASS $1"; }
bad()  { echo "preflight FAIL $1"; FAIL=1; }
blk()  { echo "preflight BLOCKED $1"; }

for f in tofu/main.tf tofu/variables.tf tofu/data.tf cloud-init/edge.yaml.tftpl \
         nftables/edge.nft caddy/Caddyfile dns/routmail.eu.profile-a.zone \
         controller/launch-routmail.sh controller/sentinel.sh; do
  [ -f "$f" ] && ok "exists $f" || bad "missing $f"
done

grep -q "default     = false" tofu/variables.tf \
  && ok "apply_enabled default false" || bad "apply_enabled default not false"
grep -q "apply_enabled         = false" tofu/terraform.tfvars.example \
  && ok "tfvars example apply_enabled=false" || bad "tfvars example not fail-closed"

# 0 hardcoded UUIDs in tofu (dynamic lookups only).
if grep -rEq '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' tofu/; then
  bad "hardcoded UUID found in tofu/"
else
  ok "no hardcoded UUIDs in tofu/"
fi
grep -q 'contains(\[1, 2\], var.edge_node_count)' tofu/variables.tf \
  && ok "edge_node_count 1|2 validation" || bad "edge_node_count validation missing"
grep -q "acme-staging-v02" caddy/Caddyfile \
  && ok "ACME staging-first" || bad "ACME staging not first"

for tool in tofu openstack dig curl; do
  command -v "$tool" >/dev/null && ok "tool present: $tool" || blk "tool absent: $tool"
done

if [ "$OFFLINE" -eq 1 ]; then
  echo "preflight offline structural done (0 cloud reads)"
  exit "$FAIL"
fi

# Online read-only checks. Credential VALUES are never printed.
for var in OS_AUTH_URL OS_PROJECT_NAME OS_USERNAME OS_PASSWORD OS_REGION_NAME; do
  if [ -n "${!var:-}" ]; then ok "env set: $var"; else blk "env unset: $var"; FAIL=1; fi
done
if [ "${OS_PROJECT_NAME:-}" != "rout-prod-edge" ]; then
  bad "OS_PROJECT_NAME must be rout-prod-edge (single-project credential)"
fi
command -v openstack >/dev/null || { blk "openstack CLI absent"; exit 3; }
[ "$FAIL" -eq 0 ] || exit "$FAIL"

# Read-only only: show/list. No create/update/delete anywhere below.
openstack project show rout-prod-edge >/dev/null && ok "project visible" || bad "project not visible"
openstack flavor list >/dev/null && ok "flavor list readable" || bad "flavor list failed"
openstack image list >/dev/null && ok "image list readable" || bad "image list failed"
openstack network list --external >/dev/null && ok "external network list readable" || bad "external network list failed"
openstack quota show >/dev/null && ok "quota readable" || bad "quota failed"
exit "$FAIL"
