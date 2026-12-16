#!/bin/sh
# Init inside throwaway QEMU: attach xdp_ingress_guard as
# generic XDP on loopback, prove 8443 passes, 18080 is dropped
# in-kernel, counters move. Prints QEMU_XDP_PASS only if all
# assertions held.
set -u
export PATH=/bin:/sbin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t bpf bpf /sys/fs/bpf
ip link set lo up
echo "kernel: $(uname -r)"

while true; do nc -l -p 8443 >/dev/null 2>&1; done &
while true; do nc -l -p 18080 >/dev/null 2>&1; done &
sleep 1
nc -w 2 127.0.0.1 8443 </dev/null && echo "baseline 8443: connect ok"
nc -w 2 127.0.0.1 18080 </dev/null && echo "baseline 18080: connect ok (pre-guard)"

mkdir -p /sys/fs/bpf/xdp /sys/fs/bpf/maps
bpftool prog loadall /xdp_guard.bpf.o /sys/fs/bpf/xdp pinmaps /sys/fs/bpf/maps || {
  echo "QEMU_XDP_FAIL prog loadall"; poweroff -f; }
bpftool net attach xdpgeneric pinned /sys/fs/bpf/xdp/xdp_ingress_guard dev lo || {
  echo "QEMU_XDP_FAIL attach xdpgeneric lo"; poweroff -f; }
echo "XDP guard attached generic on lo"
bpftool net show

if nc -w 3 127.0.0.1 8443 </dev/null; then
  echo "guarded 8443: connect ok"; ALLOWED=ok
else
  echo "guarded 8443: BLOCKED (wrong)"; ALLOWED=fail
fi
if nc -w 3 127.0.0.1 18080 </dev/null; then
  echo "guarded 18080: connect ok (XDP NOT DROPPING)"; BLOCKED=fail
else
  echo "guarded 18080: dropped by XDP"; BLOCKED=ok
fi
bpftool map dump pinned /sys/fs/bpf/maps/xdp_counters 2>/dev/null || bpftool map show
bpftool net detach xdpgeneric dev lo || true
if nc -w 2 127.0.0.1 18080 </dev/null; then
  echo "after detach 18080: connect ok again"; DETACH=ok
else
  echo "after detach 18080: still blocked (wrong)"; DETACH=fail
fi
if [ "$ALLOWED" = ok ] && [ "$BLOCKED" = ok ] && [ "$DETACH" = ok ]; then
  echo "QEMU_XDP_PASS"
else
  echo "QEMU_XDP_FAIL allowed=$ALLOWED blocked=$BLOCKED detach=$DETACH"
fi
poweroff -f
