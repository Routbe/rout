#!/usr/bin/env bash
# Mandatory pre-apply gate for the Swiss nodes. Fail-closed.
#
# This is the ONLY sanctioned path towards a tofu apply: CI runs this
# exact script, and an operator must run it (green) immediately before
# any apply. It never plans against a real account and never applies;
# it proves, without cloud contact or credentials, that the OpenTofu
# configuration is formatted, schema-valid, lint-clean and policy-true,
# and that every image/binary digest is pinned for linux/amd64.
#
# A missing tool is a failure, not a skip. There is no flag to weaken,
# subset or bypass a step; fix the cause or do not apply.
set -euo pipefail
cd "$(dirname "$0")/../.."

for tool in tofu tflint checkov python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "FAIL pre-apply gate: required tool '$tool' not found; refusing to skip its checks" >&2
    exit 127
  fi
done

echo "== supply-chain pins (linux/amd64 digests, no floating tags) =="
python3 infra/scripts/supply-chain-check.py

echo "== tofu fmt =="
tofu fmt -check -recursive infra/opentofu

echo "== tofu init (no backend, no credentials) + validate + test, all environments =="
for env in staging exit-f single-sovereign postgres-eu; do
(
  cd "infra/opentofu/environments/$env"
  tofu init -backend=false -input=false
  # validate -json: a human-readable PASS is not enough, the machine
  # verdict must say valid with zero errors.
  validate_json="$(mktemp)"
  trap 'rm -f "$validate_json"' EXIT
  tofu validate -json > "$validate_json" || true
  python3 - "$validate_json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
if not doc.get("valid") or doc.get("error_count", 1) != 0:
    print(f"FAIL tofu validate: {doc}", file=sys.stderr)
    sys.exit(1)
print("tofu validate: valid, 0 errors")
PY
  echo "== tofu test $env (mock providers, no cloud contact) =="
  tofu test
)
done

# Schema gate: both providers must expose a schema for the pinned
# versions; a provider that cannot describe itself cannot be applied.
# `providers schema` refuses a -backend=false init when a backend is
# declared, so run it in a throwaway copy with only the backend block
# removed (providers, versions and lock file identical, no state).
schema_tmp="$(mktemp -d)"
trap 'rm -rf "$schema_tmp"' EXIT
# Copy sources only: a local .terraform provider tree is hundreds of
# MB and must never ride along into the schema scratch copy.
mkdir -p "$schema_tmp/opentofu"
tar --exclude='.terraform' -cf - -C infra/opentofu . | tar -xf - -C "$schema_tmp/opentofu"
sed -i '/backend "s3" {}/d' \
  "$schema_tmp/opentofu/environments/staging/versions.tf"
(
  cd "$schema_tmp/opentofu/environments/staging"
  tofu init -backend=false -input=false >/dev/null
  tofu providers schema -json > "$schema_tmp/schema.json"
)
python3 - "$schema_tmp/schema.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
schemas = doc.get("provider_schemas", {})
for needle in ("openstack", "aws"):
    hits = [name for name in schemas if needle in name]
    if not hits or not schemas[hits[0]].get("resource_schemas"):
        print(f"FAIL provider schema missing/empty for {needle}: {sorted(schemas)}",
              file=sys.stderr)
        sys.exit(1)
    print("schema OK", hits[0], len(schemas[hits[0]]["resource_schemas"]), "resources")
print(f"provider schemas present: {sorted(schemas)}")
PY

echo "== tflint (warnings are failures) =="
(cd infra/opentofu && tflint --recursive --minimum-failure-severity=warning)

echo "== checkov (fail-closed, justified skips inline only) =="
checkov -d infra/opentofu --framework terraform --compact --quiet

echo "== policy + unit tests =="
python3 infra/scripts/policy-check.py
python3 -m unittest discover -s infra/tests

echo "PASS pre-apply gate: tofu validate + provider schema + tflint + checkov + policy + linux/amd64 pins"
echo "Note: this gate authorises nothing by itself. Apply still needs the"
echo "Q7 evidence variables, the mirrored-registry/cosign/SBOM gate"
echo "(supply-chain-check.py --require-mirror) and explicit operator akkoord."
