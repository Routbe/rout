#!/usr/bin/env bash
# BPF verifier + LSM/XDP behaviour proof in a QEMU microVM.
#
# Why a guest: compile-only checks cannot prove the kernel verifier
# accepts the LSM/XDP programs (CO-RE relocations, BTF attach
# targets and map types are load-time checks), and CI runners do
# not boot with bpf in the LSM list. This script therefore:
#   1. compiles rout_lsm.bpf.c / rout_xdp.bpf.c with clang -g (BTF)
#      against the host kernel BTF (vmlinux.h via bpftool);
#   2. builds verify_bpf.c against libbpf;
#   3. packs busybox + loader + objects into an initramfs;
#   4. boots the host kernel image in QEMU with
#      lsm=landlock,lockdown,yama,apparmor,bpf, no disk, no network;
#   5. in the guest, loads/attaches both objects and runs the
#      behaviour assertions (protected-target ptrace/proc denial
#      for root, cgroup deny_connect/deny_bind, XDP test-run
#      verdicts, generic loopback attach).
# The guest prints ROUT_BPF_VERIFY_PASS only if every assertion
# held; anything else (including a boot failure or timeout) fails
# this script. Native XDP on virtio-net and the production kernel
# command line remain staging proofs and are not claimed here.
#
# Env: KERNEL_IMAGE (default /boot/vmlinuz-$(uname -r)),
#      ROUT_BPF_VERIFY_TIMEOUT seconds (default 300).
set -euo pipefail
cd "$(dirname "$0")"
KERNEL_IMAGE="${KERNEL_IMAGE:-/boot/vmlinuz-$(uname -r)}"
TIMEOUT="${ROUT_BPF_VERIFY_TIMEOUT:-300}"
fail() { echo "FAIL $1" >&2; exit 1; }
[ -r "$KERNEL_IMAGE" ] || fail "kernel image $KERNEL_IMAGE not readable"
[ -r /sys/kernel/btf/vmlinux ] || fail "host kernel BTF /sys/kernel/btf/vmlinux missing"
# bpftool is a versioned wrapper on Ubuntu; allow an explicit path
# and fall back to any installed linux-tools binary.
BPFTOOL="${BPFTOOL:-$(command -v bpftool || true)}"
if ! "$BPFTOOL" version >/dev/null 2>&1; then
  for candidate in /usr/lib/linux-tools-*/bpftool /usr/lib/linux-tools/*/bpftool; do
    if [ -x "$candidate" ]; then BPFTOOL="$candidate"; break; fi
  done
fi
[ -x "$BPFTOOL" ] || fail "bpftool not installed"
for tool in clang gcc qemu-system-x86_64 busybox cpio gzip; do
  command -v "$tool" >/dev/null || fail "$tool not installed"
done
BUSYBOX="$(command -v busybox)"
# The initramfs needs a static busybox; a dynamic one would not run.
if ldd "$BUSYBOX" >/dev/null 2>&1; then
  fail "busybox at $BUSYBOX is dynamically linked; install busybox-static"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/rootfs/bin" "$WORK/rootfs/lib/x86_64-linux-gnu" \
  "$WORK/rootfs/lib64" "$WORK/rootfs/proc" "$WORK/rootfs/sys" \
  "$WORK/rootfs/dev" "$WORK/rootfs/sys/fs/cgroup" "$WORK/rootfs/sys/fs/bpf"

"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > "$WORK/vmlinux.h"
cp rout_lsm.bpf.c rout_xdp.bpf.c "$WORK/"
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I"$WORK" \
  -c "$WORK/rout_lsm.bpf.c" -o "$WORK/rootfs/rout_lsm.bpf.o"
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
  -I/usr/include/x86_64-linux-gnu \
  -c "$WORK/rout_xdp.bpf.c" -o "$WORK/rootfs/rout_xdp.bpf.o"
gcc -O2 -Wall -Wextra -o "$WORK/rootfs/verify-bpf" verify_bpf.c \
  -lbpf -lelf -lz
cp "$BUSYBOX" "$WORK/rootfs/bin/busybox"
# Loader shared libraries + interpreter, exactly as ldd resolves them.
ldd "$WORK/rootfs/verify-bpf" | awk '/=> \//{print $3} $1 ~ /^\// {print $1}' |
  while read -r lib; do
    case "$lib" in
      */ld-linux*) cp "$lib" "$WORK/rootfs/lib64/" ;;
      *) cp "$lib" "$WORK/rootfs/lib/x86_64-linux-gnu/" ;;
    esac
  done

cat > "$WORK/rootfs/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t securityfs securityfs /sys/kernel/security
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mount -t bpf bpf /sys/fs/bpf
ip link set lo up
echo "guest kernel: $(uname -r)"
echo "guest LSMs: $(cat /sys/kernel/security/lsm)"
rc=0
/verify-bpf xdp /rout_xdp.bpf.o || rc=1
/verify-bpf lsm /rout_lsm.bpf.o || rc=1
if [ "$rc" = 0 ]; then
  echo "ROUT_BPF_VERIFY_PASS"
else
  echo "ROUT_BPF_VERIFY_FAIL"
fi
poweroff -f
INIT
chmod +x "$WORK/rootfs/init" "$WORK/rootfs/verify-bpf" "$WORK/rootfs/bin/busybox"
(cd "$WORK/rootfs" && find . -print0 | cpio --null -o -H newc 2>/dev/null |
  gzip -9 > "$WORK/initramfs.cpio.gz")

QEMU_ARGS=(-m 512 -smp 2 -kernel "$KERNEL_IMAGE" -initrd "$WORK/initramfs.cpio.gz"
  -append "console=ttyS0 panic=-1 quiet lsm=landlock,lockdown,yama,apparmor,bpf"
  -display none -serial stdio -monitor none -no-reboot)
if [ -w /dev/kvm ]; then
  QEMU_ARGS+=(-enable-kvm -cpu host)
  echo "qemu: KVM acceleration"
else
  # -cpu max: distro busybox/libc use AVX instructions that the
  # default qemu64 TCG model lacks (init dies with SIGILL).
  QEMU_ARGS+=(-cpu max)
  echo "qemu: TCG emulation (no /dev/kvm), -cpu max"
fi
set +e
timeout "$TIMEOUT" qemu-system-x86_64 "${QEMU_ARGS[@]}" 2>&1 | tee "$WORK/guest.log"
qemu_rc="${PIPESTATUS[0]}"
set -e
[ "$qemu_rc" != 124 ] || fail "guest timed out after ${TIMEOUT}s"
grep -q "ROUT_BPF_VERIFY_PASS" "$WORK/guest.log" ||
  fail "guest did not report ROUT_BPF_VERIFY_PASS (qemu rc=$qemu_rc)"
if grep -q "^FAIL -" "$WORK/guest.log"; then
  fail "guest reported failing assertions"
fi
echo "BPF verifier + LSM/XDP guest proof: PASS"
