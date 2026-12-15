#!/usr/bin/env bash
# Load the ROUT eBPF LSM and populate the per-service cgroup policy.
# Fail-closed: any missing prerequisite, service cgroup or map entry
# exits non-zero and the caller (systemd unit, staging gate) must not
# start the services. Run as root from the signed bundle only.
#
# Usage: load-rout-lsm.sh [rout_lsm.bpf.o] [policy.json]
# Dry run (checks + prints the map writes, loads nothing):
#   ROUT_LSM_DRY_RUN=1 load-rout-lsm.sh
set -euo pipefail
OBJ="${1:-/usr/lib/rout/rout_lsm.bpf.o}"
POLICY="${2:-/etc/rout/kernel-sandbox-policy.json}"
PIN_DIR="/sys/fs/bpf/rout-lsm"
fail() { echo "FAIL $1" >&2; exit 1; }

# Kernel prerequisites: BPF LSM compiled in and enabled at boot.
if [ -r /sys/kernel/security/lsm ]; then
  grep -qw bpf /sys/kernel/security/lsm ||
    fail "bpf not in active LSM list ($(cat /sys/kernel/security/lsm)); add bpf to lsm= on the kernel command line"
else
  fail "cannot read /sys/kernel/security/lsm"
fi
if [ -r "/boot/config-$(uname -r)" ]; then
  grep -q '^CONFIG_BPF_LSM=y' "/boot/config-$(uname -r)" ||
    fail "CONFIG_BPF_LSM is not built into this kernel"
fi
command -v bpftool >/dev/null || fail "bpftool not installed"
[ -f "$OBJ" ] || fail "BPF object $OBJ missing"
[ -f "$POLICY" ] || fail "policy $POLICY missing"

# Flag bits must match rout_lsm.bpf.c.
flag_bit() {
  case "$1" in
    deny_connect) echo 1 ;;
    deny_bind) echo 2 ;;
    deny_mount) echo 4 ;;
    deny_module_load) echo 8 ;;
    deny_bpf) echo 16 ;;
    deny_ptrace) echo 32 ;;
    *) fail "unknown eBPF flag $1" ;;
  esac
}

# Emit "service flags" lines from policy.json.
mapfile -t ENTRIES < <(python3 - "$POLICY" <<'PY'
import json, sys
policy = json.load(open(sys.argv[1]))["services"]
for name, svc in sorted(policy.items()):
    print(name, ",".join(svc["ebpf_flags"]))
PY
)
[ "${#ENTRIES[@]}" -gt 0 ] || fail "policy has no services"

if [ "${ROUT_LSM_DRY_RUN:-}" = 1 ]; then
  for entry in "${ENTRIES[@]}"; do
    echo "dry-run service=${entry%% *} flags=${entry#* }"
  done
  echo "dry-run OK: prerequisites checked, nothing loaded"
  exit 0
fi

[ "$(id -u)" = 0 ] || fail "run as root"
mkdir -p "$PIN_DIR"
# Load and pin every LSM program plus the policy map. bpftool
# auto-attach is not available for LSM on all versions, so attach
# each pinned program explicitly; a failed attach is fatal.
bpftool prog loadall "$OBJ" "$PIN_DIR" type lsm ||
  fail "bpftool prog loadall failed"
for prog in "$PIN_DIR"/rout_*; do
  [ -e "$prog" ] || continue
  bpftool prog attach pinned "$prog" lsm ||
    fail "attaching $prog failed"
done
MAP_PIN="$PIN_DIR/cgroup_policy"
[ -e "$MAP_PIN" ] || fail "policy map was not pinned at $MAP_PIN"

for entry in "${ENTRIES[@]}"; do
  service="${entry%% *}"
  flags_csv="${entry#* }"
  # Resolve the service cgroup id from systemd. A service that is
  # not running yet gets its cgroup created by systemd on start, so
  # the loader runs after unit creation (see README ordering); a
  # missing cgroup here means the service would start unmapped.
  cg_path="$(systemctl show -p ControlGroup --value "${service}.service" 2>/dev/null || true)"
  [ -n "$cg_path" ] && [ -d "/sys/fs/cgroup${cg_path}" ] ||
    fail "cgroup for ${service}.service not found; refusing to leave it unmapped"
  cgid="$(stat -c %i "/sys/fs/cgroup${cg_path}")"
  value=0
  IFS=',' read -ra flag_list <<<"$flags_csv"
  for flag in "${flag_list[@]}"; do
    value=$((value | $(flag_bit "$flag")))
  done
  # bpftool map update takes key/value as byte sequences.
  key_bytes="$(python3 -c "import sys; print(' '.join(f'{b:02x}' for b in int(sys.argv[1]).to_bytes(8,'little')))" "$cgid")"
  value_bytes="$(python3 -c "import sys; print(' '.join(f'{b:02x}' for b in int(sys.argv[1]).to_bytes(4,'little')))" "$value")"
  # shellcheck disable=SC2086
  bpftool map update pinned "$MAP_PIN" key $key_bytes value $value_bytes ||
    fail "map update for $service failed"
  echo "lsm policy: service=$service cgroup=$cgid flags=$value"
done
echo "ROUT eBPF LSM loaded and policy populated for ${#ENTRIES[@]} services"
