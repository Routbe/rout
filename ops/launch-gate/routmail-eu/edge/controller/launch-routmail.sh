#!/usr/bin/env bash
# ROUT / Delplanche — 1-click launch controller for routmail.eu edge.
#
# Dry-run is the DEFAULT and performs zero cloud/DNS mutations.
# --execute additionally requires:
#   1. explicit typed SHA-256 confirmation (must equal --bundle-sha256),
#   2. preflight PASS, tofu present,
#   3. tfvars already flipped in a reviewed change (apply_enabled=true
#      and launch_confirm_sha256 == bundle SHA) — this script never
#      silently edits tfvars,
#   4. hardware-signed mode: detached signature + manifest + a verifier
#      command (ROUT_MANIFEST_VERIFIER); absent verifier = BLOCKED.
# After apply, sentinel must PASS; on sentinel FAIL the controller
# attempts rollback to the previous tfvars generation and exits 4.
set -u
cd "$(dirname "$0")/.." || exit 2

MODE=""
BUNDLE_SHA=""
EXECUTE=0
SIGNATURE=""
MANIFEST=""
TFVARS="tofu/terraform.tfvars"
DOMAIN="routmail.eu"
while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --bundle-sha256) BUNDLE_SHA="$2"; shift 2 ;;
    --execute) EXECUTE=1; shift ;;
    --signature) SIGNATURE="$2"; shift 2 ;;
    --manifest) MANIFEST="$2"; shift 2 ;;
    --tfvars) TFVARS="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

case "$MODE" in
  pre-fase0-static|hardware-signed) ;;
  *) echo "FAIL --mode must be pre-fase0-static or hardware-signed" >&2; exit 2 ;;
esac
if ! printf '%s' "$BUNDLE_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "FAIL --bundle-sha256 must be 64 lowercase hex" >&2; exit 2
fi
if [ "$MODE" = "hardware-signed" ]; then
  [ -n "$SIGNATURE" ] && [ -f "$SIGNATURE" ] || { echo "FAIL hardware-signed requires --signature <file>" >&2; exit 2; }
  [ -n "$MANIFEST" ] && [ -f "$MANIFEST" ] || { echo "FAIL hardware-signed requires --manifest <file>" >&2; exit 2; }
  grep -q "ROUTMF03" "$MANIFEST" || { echo "FAIL manifest magic ROUTMF03 missing" >&2; exit 2; }
fi

echo "launch plan: mode=$MODE domain=$DOMAIN bundle_sha256=$BUNDLE_SHA execute=$EXECUTE"
echo "step 1: preflight (read-only)"
echo "step 2: tofu plan (apply_enabled gate + launch_guard SHA precondition)"
echo "step 3: tofu apply saved plan (rout-prod-edge only)"
echo "step 4: DNS from tofu floating-IP output (owner gate, Profile A zone)"
echo "step 5: sentinel header/DNS assertions; FAIL => rollback + exit 4"

if [ "$EXECUTE" -eq 0 ]; then
  bash controller/preflight-openstack.sh --offline >/dev/null \
    && echo "dry-run preflight structural PASS" \
    || { echo "dry-run preflight structural FAIL" >&2; exit 1; }
  echo "DRY-RUN complete: 0 cloud/DNS mutations. Re-run with --execute at the owner gate."
  exit 0
fi

# --- execute path (owner gate only; never run in the build block) ---
printf 'Type the bundle SHA-256 to confirm launch of %s (%s): ' "$DOMAIN" "$MODE"
read -r TYPED || TYPED=""
if [ "$TYPED" != "$BUNDLE_SHA" ]; then
  echo "FAIL typed SHA confirmation mismatch; aborting before any mutation" >&2
  exit 2
fi
bash controller/preflight-openstack.sh || { echo "FAIL preflight" >&2; exit 1; }
command -v tofu >/dev/null || { echo "BLOCKED tofu binary absent" >&2; exit 3; }
[ -f "$TFVARS" ] || { echo "FAIL tfvars not found: $TFVARS" >&2; exit 2; }
grep -Eq 'apply_enabled[[:space:]]*=[[:space:]]*true' "$TFVARS" \
  || { echo "FAIL tfvars apply_enabled is not true (reviewed flip required first)" >&2; exit 2; }
grep -q "$BUNDLE_SHA" "$TFVARS" \
  || { echo "FAIL tfvars does not pin bundle SHA (launch_confirm_sha256)" >&2; exit 2; }

if [ "$MODE" = "hardware-signed" ]; then
  if [ -z "${ROUT_MANIFEST_VERIFIER:-}" ]; then
    echo "BLOCKED ROUT_MANIFEST_VERIFIER unset; refusing unverified hardware-signed launch" >&2
    exit 3
  fi
  "$ROUT_MANIFEST_VERIFIER" "$MANIFEST" "$SIGNATURE" "$BUNDLE_SHA" \
    || { echo "FAIL manifest signature verification" >&2; exit 1; }
  echo "manifest signature verified"
fi

PREV_TFVARS="${TFVARS}.prev"
rollback() {
  echo "ROLLBACK: sentinel failed; restoring previous generation" >&2
  if [ -f "$PREV_TFVARS" ]; then
    cp "$PREV_TFVARS" "$TFVARS"
    (cd tofu && tofu apply -auto-approve -var-file="$(basename "$TFVARS")") \
      || echo "ROLLBACK apply failed; manual owner intervention required" >&2
  else
    echo "ROLLBACK: no previous tfvars generation; set apply_enabled=false in a reviewed change and re-apply, revert DNS to Profile A placeholder" >&2
  fi
}

(cd tofu && tofu init -input=false && tofu plan -input=false \
  -var-file="$(basename "$TFVARS")" -out=launch.tfplan) \
  || { echo "FAIL tofu plan" >&2; exit 1; }
(cd tofu && tofu apply -input=false launch.tfplan) \
  || { echo "FAIL tofu apply" >&2; exit 1; }

echo "apply done; DNS update from tofu output is the owner gate step;"
echo "running sentinel against $DOMAIN"
if bash controller/sentinel.sh --domain "$DOMAIN"; then
  echo "LAUNCH PASS $DOMAIN mode=$MODE bundle_sha256=$BUNDLE_SHA"
  exit 0
else
  rollback
  echo "LAUNCH FAIL sentinel; rollback attempted" >&2
  exit 4
fi
