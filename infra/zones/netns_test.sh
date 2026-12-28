#!/usr/bin/env bash
# Runtime packet-drop tests for the 3-zone nftables artifacts.
#
# For each zone this builds real Linux network namespaces joined
# by veth pairs, loads the shipped node.nft verbatim inside the
# zone namespace, and probes actual packets:
#   inbound  allowed ports connect, denied ports (incl. 22) time
#            out against a listener proven reachable over lo
#   egress   allowed ports connect, denied ports time out
#            (core: every egress port, incl. 443/8443)
#   udp      no reply on any zone (tcp-only allowlists)
#   forward  with ip_forward=1 in the zone namespace, peer-to-peer
#            traffic through the zone still times out
#            (forward policy drop is real, not just text)
#
# Needs root (CAP_NET_ADMIN + netns creation). In CI that is
# `sudo infra/zones/netns_test.sh` on the Ubuntu runner; the
# namespaces are deleted on exit, the runner host ruleset is
# never touched (flush ruleset runs inside the zone namespace).
# Exit 3 with a BLOCKED line means the environment cannot create
# network namespaces / load nftables: that is reported, never
# silently treated as PASS. dm-verity root hashes stay
# PINNED_AT_BUILD templates; this script proves packet behaviour
# only and says nothing about image hashes.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CHECKS=0
PIDS=()
NS_LIST=()
pass() { CHECKS=$((CHECKS + 1)); echo "PASS $CHECKS: $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }
blocked() { echo "BLOCKED: $1" >&2; exit 3; }

cleanup() {
  for pid in "${PIDS[@]:-}"; do [ -n "$pid" ] && kill "$pid" 2>/dev/null; done
  for ns in "${NS_LIST[@]:-}"; do [ -n "$ns" ] && ip netns del "$ns" 2>/dev/null; done
}
trap cleanup EXIT

[ "$(id -u)" = "0" ] || blocked "netns runtime tests need root (run via sudo); uid=$(id -u)"
command -v ip >/dev/null || blocked "iproute2 (ip) not available on this runner"
command -v nft >/dev/null || blocked "nftables (nft) not available on this runner"
command -v python3 >/dev/null || blocked "python3 not available on this runner"
echo "runner: $(uname -srm) uid=0 ip=$(ip -V 2>&1) nft=$(nft --version 2>&1)"

# Capability probe first: one throwaway namespace + nft load.
PROBE_NS="rout-zone-probe-$$"
NS_LIST+=("$PROBE_NS")
if ! ip netns add "$PROBE_NS" 2>/tmp/rout-netns-probe.err; then
  blocked "ip netns add refused on this runner: $(cat /tmp/rout-netns-probe.err)"
fi
if ! ip netns exec "$PROBE_NS" nft -c -f "$ROOT/infra/zones/core/node.nft" 2>/tmp/rout-netns-probe.err; then
  blocked "nft load inside netns refused on this runner: $(cat /tmp/rout-netns-probe.err)"
fi
ip netns del "$PROBE_NS"; NS_LIST=()
pass "runner capability: netns creation + nftables load inside namespace"

# TCP/UDP probe helper (stdlib only). Modes:
#   listen <port> <readyfile>          TCP echo listener, all addrs
#   udp-listen <port> <readyfile>      UDP echo listener
#   connect <ip> <port>                exit 0 ok, 2 timeout, 3 other
#   udp-probe <ip> <port>              exit 0 reply, 2 no reply
PROBE_PY="$(mktemp /tmp/rout-zone-probe.XXXXXX.py)"
cat > "$PROBE_PY" <<'PY'
import socket, sys
mode = sys.argv[1]
if mode in ("listen", "udp-listen"):
    port, ready = int(sys.argv[2]), sys.argv[3]
    if mode == "listen":
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port)); s.listen(8)
        open(ready, "w").write("ready")
        while True:
            c, _ = s.accept()
            c.sendall(b"rout-zone-ok"); c.close()
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", port))
        open(ready, "w").write("ready")
        while True:
            data, addr = s.recvfrom(64)
            s.sendto(b"rout-zone-ok", addr)
elif mode == "connect":
    ip, port = sys.argv[2], int(sys.argv[3])
    s = socket.socket(); s.settimeout(2.0)
    try:
        s.connect((ip, port)); data = s.recv(64)
        sys.exit(0 if data == b"rout-zone-ok" else 3)
    except (TimeoutError, socket.timeout):
        sys.exit(2)
    except OSError:
        sys.exit(3)
elif mode == "udp-probe":
    ip, port = sys.argv[2], int(sys.argv[3])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2.0)
    s.sendto(b"ping", (ip, port))
    try:
        data, _ = s.recvfrom(64)
        sys.exit(0 if data == b"rout-zone-ok" else 3)
    except (TimeoutError, socket.timeout):
        sys.exit(2)
PY

start_listener() { # ns mode port
  local ready="/tmp/rout-zone-ready-$$-$1-$3"
  rm -f "$ready"
  ip netns exec "$1" python3 "$PROBE_PY" "$2" "$3" "$ready" &
  PIDS+=($!)
  for _ in $(seq 1 50); do [ -f "$ready" ] && return 0; sleep 0.1; done
  fail "listener $2/$3 in $1 did not start"
}
expect_connect() { # label ns ip port want(0|2)
  local label="$1" ns="$2" ipaddr="$3" port="$4" want="$5" got=0
  ip netns exec "$ns" python3 "$PROBE_PY" connect "$ipaddr" "$port" || got=$?
  [ "$got" = "$want" ] || fail "$label (probe exit $got, want $want)"
  pass "$label"
}
expect_udp() { # label ns ip port want(0|2)
  local label="$1" ns="$2" ipaddr="$3" port="$4" want="$5" got=0
  ip netns exec "$ns" python3 "$PROBE_PY" udp-probe "$ipaddr" "$port" || got=$?
  [ "$got" = "$want" ] || fail "$label (probe exit $got, want $want)"
  pass "$label"
}

# zone inbound_ok egress_ok denied_in denied_out subnet_index
run_zone() {
  local zone="$1" inbound_ok="$2" egress_ok="$3" denied_in="$4" denied_out="$5" idx="$6"
  local zns="rout-z-$zone-$$" pns="rout-p-$zone-$$" fns="rout-f-$zone-$$"
  local zip="10.99.$idx.1" pip="10.99.$idx.2" fzip="10.98.$idx.1" fip="10.98.$idx.2"
  for ns in "$zns" "$pns" "$fns"; do
    NS_LIST+=("$ns")
    ip netns add "$ns" || blocked "ip netns add $ns refused"
    ip netns exec "$ns" ip link set lo up
  done
  ip link add "vz$idx" type veth peer name "vp$idx"
  ip link set "vz$idx" netns "$zns"; ip link set "vp$idx" netns "$pns"
  ip netns exec "$zns" ip addr add "$zip/24" dev "vz$idx"
  ip netns exec "$zns" ip link set "vz$idx" up
  ip netns exec "$pns" ip addr add "$pip/24" dev "vp$idx"
  ip netns exec "$pns" ip link set "vp$idx" up
  # Second peer behind the zone for the forward-drop probe.
  ip link add "wz$idx" type veth peer name "wf$idx"
  ip link set "wz$idx" netns "$zns"; ip link set "wf$idx" netns "$fns"
  ip netns exec "$zns" ip addr add "$fzip/24" dev "wz$idx"
  ip netns exec "$zns" ip link set "wz$idx" up
  ip netns exec "$fns" ip addr add "$fip/24" dev "wf$idx"
  ip netns exec "$fns" ip link set "wf$idx" up
  ip netns exec "$pns" ip route add "10.98.$idx.0/24" via "$zip"
  ip netns exec "$fns" ip route add "10.99.$idx.0/24" via "$fzip"
  ip netns exec "$zns" sysctl -qw net.ipv4.ip_forward=1

  # Load the shipped artifact verbatim, inside the zone namespace.
  ip netns exec "$zns" nft -f "$ROOT/infra/zones/$zone/node.nft" \
    || fail "$zone: node.nft failed to load in netns"
  pass "$zone: node.nft loaded verbatim in netns (host ruleset untouched)"

  local port
  for port in $inbound_ok; do
    start_listener "$zns" listen "$port"
    expect_connect "$zone inbound tcp/$port allowed (peer connects)" "$pns" "$zip" "$port" 0
  done
  for port in $denied_in; do
    start_listener "$zns" listen "$port"
    # Control: the listener is alive over loopback inside the zone.
    expect_connect "$zone control: listener tcp/$port reachable over lo" "$zns" 127.0.0.1 "$port" 0
    expect_connect "$zone inbound tcp/$port dropped (peer times out)" "$pns" "$zip" "$port" 2
  done
  for port in $egress_ok; do
    start_listener "$pns" listen "$port"
    expect_connect "$zone egress tcp/$port allowed (zone connects out)" "$zns" "$pip" "$port" 0
  done
  for port in $denied_out; do
    start_listener "$pns" listen "$port"
    expect_connect "$zone control: peer listener tcp/$port reachable from peer lo" "$pns" 127.0.0.1 "$port" 0
    expect_connect "$zone egress tcp/$port dropped (zone times out)" "$zns" "$pip" "$port" 2
  done
  # UDP is in no allowlist: even an allowed TCP port drops UDP.
  local udp_port="${inbound_ok%% *}"
  start_listener "$zns" udp-listen "$udp_port"
  expect_udp "$zone control: udp/$udp_port echo over lo" "$zns" 127.0.0.1 "$udp_port" 0
  expect_udp "$zone inbound udp/$udp_port dropped (no reply)" "$pns" "$zip" "$udp_port" 2
  # Forward: ip_forward=1, routes set, still dropped by policy.
  start_listener "$fns" listen 8443
  expect_connect "$zone control: forward-target listener reachable over its lo" "$fns" 127.0.0.1 8443 0
  expect_connect "$zone forward tcp/8443 dropped despite ip_forward=1" "$pns" "$fip" 8443 2

  for ns in "$zns" "$pns" "$fns"; do ip netns del "$ns"; done
  NS_LIST=()
}

run_zone edge             "80 443" "8443"     "22 8443 9999" "22 80 443"    1
run_zone connector-broker "8443"   "443 8443" "22 80 443"    "22 80"        2
run_zone core             "8443"   ""         "22 80 443"    "22 80 443 8443" 3

echo "NETNS RUNTIME PASS: $CHECKS checks (real packets, shipped node.nft per zone)"
echo "NOTE: dm-verity root hashes remain PINNED_AT_BUILD TEMPLATE, not proven here."
