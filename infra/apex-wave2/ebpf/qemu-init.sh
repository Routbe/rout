#!/bin/sh
# Init inside the throwaway QEMU kernel: load the exfil eBPF object,
# attach it to a cgroup, and prove allowed vs blocked connects from
# a process inside that cgroup.  Prints QEMU_EXFIL_PASS only when
# every assertion held; the host harness greps for exactly that.
set -u
export PATH=/bin:/sbin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mount -t bpf bpf /sys/fs/bpf
ip link set lo up
echo "kernel: $(uname -r)"

# listeners on allowed (127.0.0.1) and blocked (127.0.0.2) addresses
while true; do nc -l -p 18080 >/dev/null 2>&1; done &
while true; do nc -l -p 18081 >/dev/null 2>&1; done &
sleep 1

# baseline without the guard: both connects succeed
nc -w 2 127.0.0.1 18080 </dev/null && echo "baseline allowed-addr: connect ok"
nc -w 2 127.0.0.2 18081 </dev/null && echo "baseline blocked-addr: connect ok (pre-guard)"

mkdir -p /sys/fs/cgroup/guarded
mkdir -p /sys/fs/bpf/exfil /sys/fs/bpf/maps
bpftool prog loadall /exfil.bpf.o /sys/fs/bpf/exfil pinmaps /sys/fs/bpf/maps || {
  echo "QEMU_EXFIL_FAIL prog loadall"; poweroff -f; }
ls /sys/fs/bpf/exfil
bpftool cgroup attach /sys/fs/cgroup/guarded connect4 \
  pinned /sys/fs/bpf/exfil/exfil_connect4 || {
  echo "QEMU_EXFIL_FAIL attach"; poweroff -f; }
echo "eBPF exfil guard attached to cgroup guarded"

# run the probe inside the guarded cgroup
echo $$ > /sys/fs/cgroup/guarded/cgroup.procs
if nc -w 2 127.0.0.1 18080 </dev/null; then
  echo "guarded allowed-addr: connect ok"
  ALLOWED=ok
else
  echo "guarded allowed-addr: BLOCKED (wrong)"
  ALLOWED=fail
fi
if nc -w 2 127.0.0.2 18081 </dev/null; then
  echo "guarded blocked-addr: connect ok (EXFIL NOT BLOCKED)"
  BLOCKED=fail
else
  echo "guarded blocked-addr: connect refused by eBPF"
  BLOCKED=ok
fi
bpftool map dump pinned /sys/fs/bpf/maps/exfil_counters 2>/dev/null || \
  bpftool map show
if [ "$ALLOWED" = ok ] && [ "$BLOCKED" = ok ]; then
  echo "QEMU_EXFIL_PASS"
else
  echo "QEMU_EXFIL_FAIL allowed=$ALLOWED blocked=$BLOCKED"
fi
poweroff -f
