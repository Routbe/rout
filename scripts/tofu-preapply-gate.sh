#!/usr/bin/env bash
# OpenTofu pre-apply gate: the last check before any apply against the
# Swiss nodes. Fail-closed, no cloud contact, no plan against a real
# account. An apply that has not passed this gate must not run.
#
# Usage: scripts/tofu-preapply-gate.sh [--tofu PATH] [--tflint PATH]
#          [--tfvars PATH] [--root PATH]
#   --root    repo root (default: parent of scripts/)
#   --tfvars  operator tfvars for the target environment; when given,
#             dual_stack_mode must be exactly "own-edge" (Octavia is
#             refused: own-edge dual-stack is the target architecture)
# Env: TF_CLI_CONFIG_FILE may point at a filesystem_mirror config for
# fully offline provider installation (hermetic build does this).
set -euo pipefail

TOFU="tofu"; TFLINT="tflint"; TFVARS=""; ROOT="$(cd "$(dirname "$0")/.." && pwd)"
while [ $# -gt 0 ]; do
  case "$1" in
    --tofu) TOFU="$2"; shift 2 ;;
    --tflint) TFLINT="$2"; shift 2 ;;
    --tfvars) TFVARS="$2"; shift 2 ;;
    --root) ROOT="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

STAGING="$ROOT/infra/opentofu/environments/staging"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# Whole infra/: staging templatefile() reaches ../../../host.
cp -r "$ROOT/infra" "$WORK/infra"
STAGING_WORK="$WORK/infra/opentofu/environments/staging"

if [ -n "$TFVARS" ]; then
  echo "== target architecture: own-edge dual-stack, no Octavia =="
  MODE="$(sed -n 's/^[[:space:]]*dual_stack_mode[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$TFVARS" | head -n 1)"
  if [ "$MODE" != "own-edge" ]; then
    echo "PRE-APPLY REFUSED: dual_stack_mode must be exactly \"own-edge\", got \"${MODE:-<unset>}\"" >&2
    exit 1
  fi
  echo "dual_stack_mode=own-edge OK"
fi

echo "== tofu fmt -check =="
"$TOFU" fmt -check -recursive "$WORK/infra/opentofu"

echo "== tofu init (no backend) + validate + test =="
# providers schema refuses an uninitialized backend; strip the empty
# backend block in the gate's throwaway copy only (never the repo).
sed -i '/backend "s3" {}/d' "$STAGING_WORK/versions.tf"
cd "$STAGING_WORK"
"$TOFU" init -backend=false -input=false >/dev/null
"$TOFU" validate
"$TOFU" test

echo "== provider schema assertions =="
"$TOFU" providers schema -json > "$WORK/schema.json"
python3 - "$WORK/schema.json" <<'PY'
import json, sys
schema = json.load(open(sys.argv[1]))
providers = schema["provider_schemas"]
def resources(suffix):
    for name, body in providers.items():
        if name.endswith(suffix):
            return set(body.get("resource_schemas", {}))
    raise SystemExit(f"provider {suffix} missing from schema")
openstack = resources("terraform-provider-openstack/openstack")
aws = resources("hashicorp/aws")
required_openstack = {
    "openstack_compute_instance_v2",
    "openstack_networking_floatingip_v2",   # own-edge floating v4+v6
    "openstack_networking_port_v2",
    "openstack_networking_secgroup_v2",
    "openstack_blockstorage_volume_v3",
}
required_aws = {"aws_s3_bucket"}            # pgBackRest Object Lock bucket
missing = (required_openstack - openstack) | (required_aws - aws)
assert not missing, f"provider schema missing resources: {sorted(missing)}"
print(f"schema OK: openstack {len(openstack)} resources, aws {len(aws)} resources")
PY

echo "== tflint (lint gate, warnings fail) =="
cd "$WORK/infra/opentofu"
"$TFLINT" --recursive --minimum-failure-severity=warning

echo "pre-apply gate PASS"
