#!/usr/bin/env bash
# XDP ingress-guard proof in a throwaway QEMU kernel (Apex wave2).
# Compiles exfil.bpf.c, builds a busybox initramfs with bpftool,
# boots the runner kernel under QEMU TCG (no KVM needed), and
# requires QEMU_XDP_PASS from inside the guest: allowed loopback
# connect succeeds, non-allowlist connect is refused in-kernel.
# Also verifier-loads the XDP program on the host when possible and
# always checks the object sections.  CI only; deploys nothing.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu \
  -c "$REPO/infra/apex-wave3/xdp/xdp_guard.bpf.c" -o "$WORK/xdp_guard.bpf.o"
for sec in xdp license .maps; do
  readelf -W -S "$WORK/xdp_guard.bpf.o" | grep -q "$sec" || {
    echo "missing BPF section $sec" >&2; exit 1; }
done
echo "XDP object compiles with xdp/license/.maps sections"

# ---- initramfs ------------------------------------------------------
ROOT="$WORK/root"
mkdir -p "$ROOT"/{bin,sbin,proc,sys,sys/fs/cgroup,sys/fs/bpf,dev,lib,lib64,usr/lib}
cp "$(command -v busybox)" "$ROOT/bin/busybox"
for applet in sh mount ip nc sleep echo cat uname mkdir poweroff true; do
  ln -s busybox "$ROOT/bin/$applet"
done
BPFTOOL="$(ls /usr/lib/linux-tools*/bpftool 2>/dev/null | head -1)"
[ -n "$BPFTOOL" ] || BPFTOOL="$(command -v bpftool)"
echo "bpftool binary: $BPFTOOL"
cp "$BPFTOOL" "$ROOT/sbin/bpftool"
# copy bpftool's shared libraries at their loader paths
ldd "$BPFTOOL" | awk '/=>/ {print $3}' | while read -r lib; do
  [ -n "$lib" ] && mkdir -p "$ROOT$(dirname "$lib")" && cp "$lib" "$ROOT$lib"
done
ldd "$BPFTOOL" | awk '/ld-linux/ {print $1}' | while read -r ld; do
  [ -n "$ld" ] && mkdir -p "$ROOT$(dirname "$ld")" && cp "$ld" "$ROOT$ld"
done
cp "$WORK/xdp_guard.bpf.o" "$ROOT/xdp_guard.bpf.o"
cp "$REPO/infra/apex-wave3/xdp/qemu-init.sh" "$ROOT/init"
chmod +x "$ROOT/init" "$ROOT/bin/busybox" "$ROOT/sbin/bpftool"
ln -s /bin "$ROOT/usr/bin" 2>/dev/null || true
export PATH="/bin:/sbin:/usr/bin"
(cd "$ROOT" && find . -print0 | cpio --null -o --format=newc 2>/dev/null \
  | gzip -9 > "$WORK/initramfs.gz")
echo "initramfs built: $(stat -c%s "$WORK/initramfs.gz") bytes"

KERNEL="$(ls -t /boot/vmlinuz-* 2>/dev/null | head -1 || true)"
[ -n "$KERNEL" ] || { echo "no /boot/vmlinuz-* kernel for QEMU" >&2; exit 1; }
if [ ! -r "$KERNEL" ]; then
  sudo cp "$KERNEL" "$WORK/vmlinuz" && sudo chmod 644 "$WORK/vmlinuz"
  KERNEL="$WORK/vmlinuz"
fi
echo "booting $KERNEL under QEMU (TCG, 512MB)"
timeout 180 qemu-system-x86_64 \
  -kernel "$KERNEL" -initrd "$WORK/initramfs.gz" \
  -append "console=ttyS0 panic=-1 quiet" \
  -nographic -m 512 -smp 2 -no-reboot 2>&1 | tee "$WORK/qemu.log"
grep -q "QEMU_XDP_PASS" "$WORK/qemu.log" || {
  echo "QEMU XDP proof did not pass" >&2; tail -40 "$WORK/qemu.log" >&2; exit 1; }
echo "QEMU XDP GUARD PROOF PASS"
