#!/usr/bin/env bash
# Load and attach the ROUT XDP flood filter on one edge interface.
# Fail-closed: a failed attach, a missing config write or a generic
# (SKB) attach without explicit staging allowance exits non-zero and
# the caller must not start the edge service. Run as root from the
# signed bundle only.
#
# Usage: load-rout-xdp.sh <interface> [rout_xdp.bpf.o] [policy.json]
#   ROUT_XDP_UDP443_ENABLED=1   enable QUIC pass-through (only after
#                               UDP proof on both families; default
#                               drops UDP/443 in XDP)
#   ROUT_XDP_ALLOW_GENERIC=1    staging only: accept generic/SKB mode
#                               when the driver has no native XDP
#   ROUT_XDP_DRY_RUN=1          print the plan, load nothing
set -euo pipefail
IFACE="${1:?interface required (the public edge interface)}"
OBJ="${2:-/usr/lib/rout/rout_xdp.bpf.o}"
POLICY="${3:-/etc/rout/kernel-sandbox-policy.json}"
PIN_DIR="/sys/fs/bpf/rout-xdp"
fail() { echo "FAIL $1" >&2; exit 1; }

[ -f "$OBJ" ] || fail "BPF object $OBJ missing"
[ -f "$POLICY" ] || fail "policy $POLICY missing"
[ -d "/sys/class/net/$IFACE" ] || fail "interface $IFACE not found"

# Rates come from the reviewed policy, never from ad-hoc env: the
# numbers a reviewer approved are the numbers the kernel enforces.
read -r SYN_SRC SYN_GLOBAL RST_SRC QUIC_INIT QUIC_RATE < <(python3 - "$POLICY" <<'PY'
import json, sys
xdp = json.load(open(sys.argv[1]))["xdp"]
print(xdp["syn_per_src_per_sec"], xdp["syn_global_per_sec"],
      xdp["rst_per_src_per_sec"], xdp["quic_initial_per_src_per_sec"],
      xdp["quic_per_src_per_sec"])
PY
) || fail "policy has no xdp rates"
UDP443_ENABLED="${ROUT_XDP_UDP443_ENABLED:-0}"
case "$UDP443_ENABLED" in 0|1) ;; *) fail "ROUT_XDP_UDP443_ENABLED must be 0 or 1";; esac

if [ "${ROUT_XDP_DRY_RUN:-}" = 1 ]; then
  echo "dry-run iface=$IFACE syn_per_src=$SYN_SRC syn_global=$SYN_GLOBAL rst_per_src=$RST_SRC quic_initial_per_src=$QUIC_INIT quic_per_src=$QUIC_RATE udp443_enabled=$UDP443_ENABLED"
  echo "dry-run OK: plan verified, nothing loaded"
  exit 0
fi

command -v bpftool >/dev/null || fail "bpftool not installed"
[ "$(id -u)" = 0 ] || fail "run as root"
mkdir -p "$PIN_DIR"
# Replace any previous pin so a stale program can never shadow the
# reviewed object.
rm -f "$PIN_DIR/rout_xdp" "$PIN_DIR/xdp_config" "$PIN_DIR/xdp_stats" \
      "$PIN_DIR/src_rates" "$PIN_DIR/global_syn_rate"
bpftool prog load "$OBJ" "$PIN_DIR/rout_xdp" type xdp pinmaps "$PIN_DIR" ||
  fail "bpftool prog load failed"
[ -e "$PIN_DIR/xdp_config" ] || fail "config map was not pinned"

# Write config BEFORE attaching: the first packet must already see
# the reviewed rates and the QUIC on/off decision.
config_bytes="$(python3 -c "
import struct, sys
values = [int(v) for v in sys.argv[1:]]
print(' '.join(f'{b:02x}' for b in struct.pack('<6I', *values)))
" "$SYN_SRC" "$SYN_GLOBAL" "$RST_SRC" "$QUIC_INIT" "$QUIC_RATE" "$UDP443_ENABLED")"
# shellcheck disable=SC2086
bpftool map update pinned "$PIN_DIR/xdp_config" key 00 00 00 00 value $config_bytes ||
  fail "config map update failed"

# Native (driver) mode is the point of XDP flood control. Generic
# mode still allocates an skb per packet; it is a staging diagnostic,
# never a silent production fallback. Whether virtio-net in dc4-a
# offers native XDP with multi-queue is a ticket question.
if bpftool net attach xdpdrv pinned "$PIN_DIR/rout_xdp" dev "$IFACE" 2>/dev/null; then
  mode="xdpdrv"
elif [ "${ROUT_XDP_ALLOW_GENERIC:-}" = 1 ]; then
  bpftool net attach xdpgeneric pinned "$PIN_DIR/rout_xdp" dev "$IFACE" ||
    fail "generic XDP attach failed on $IFACE"
  mode="xdpgeneric (staging allowance)"
  echo "WARN XDP attached in generic mode on $IFACE; native mode unproven" >&2
else
  fail "native XDP attach failed on $IFACE; refusing generic fallback (set ROUT_XDP_ALLOW_GENERIC=1 only on staging)"
fi

# Verify the attachment is really there; a silent no-op attach would
# leave the edge unflooded on paper only.
ip -details link show dev "$IFACE" | grep -q "xdp" ||
  fail "XDP program not visible on $IFACE after attach"
echo "ROUT XDP attached: iface=$IFACE mode=$mode udp443_enabled=$UDP443_ENABLED syn_per_src=$SYN_SRC syn_global=$SYN_GLOBAL"
