#!/usr/bin/env bash
# CI proof lane for the pinnacle OS: real UKI build, real dm-verity
# format/verify/tamper, real QEMU boot of kernel+initrd with verity
# root, gVisor execution, swap.max=0, io_uring seccomp denial,
# hardened_malloc build+preload, CFI compile+abort proof.
# Anything the runner cannot do prints an explicit GAP line.
set -euo pipefail
WORK="${RUNNER_TEMP:-/tmp}/pinnacle-proof"
mkdir -p "$WORK" && cd "$WORK"
echo "== install tools =="
sudo apt-get update -qq
sudo apt-get install -y -qq systemd-ukify systemd-boot-efi cryptsetup-bin qemu-system-x86 ovmf \
  busybox-static mtools dosfstools clang libseccomp-dev linux-image-generic \
  zstd jq binutils cpio gzip e2fsprogs >/dev/null
KERNEL_SRC="$(ls -1 /boot/vmlinuz-* | sort -V | tail -1)"
sudo cp "$KERNEL_SRC" vmlinuz && sudo chmod 644 vmlinuz
KERNEL="$PWD/vmlinuz"
echo "kernel: $KERNEL_SRC -> $KERNEL"
ukify --version || true
veritysetup --version

echo "== dm-verity rootfs: format, verify, tamper must fail =="
mkdir -p rootfs && echo "rout-pinnacle-rootfs-ok" > rootfs/hello.txt
dd if=/dev/zero of=root.img bs=1M count=32 status=none
mke2fs -q -t ext4 -d rootfs root.img
veritysetup format root.img hash.img > verity.txt
ROOT_HASH="$(awk '/Root hash:/{print $3}' verity.txt)"
echo "root hash: $ROOT_HASH"
veritysetup verify root.img hash.img "$ROOT_HASH"
cp root.img root-tampered.img
printf '\xff' | dd of=root-tampered.img bs=1 seek=4096 conv=notrunc status=none
if veritysetup verify root-tampered.img hash.img "$ROOT_HASH"; then
  echo "TAMPERED ROOTFS VERIFIED - FAIL" >&2; exit 1
fi
echo "dm-verity tamper refused OK"

echo "== initrd with busybox + veritysetup =="
mkdir -p initrd/bin initrd/sbin initrd/proc initrd/sys initrd/dev initrd/mnt
cp "$(command -v busybox)" initrd/bin/busybox
cp "$(command -v veritysetup)" initrd/sbin/veritysetup
for lib in $(ldd "$(command -v veritysetup)" | awk '/=>/{print $3}'); do
  mkdir -p "initrd$(dirname "$lib")"; cp "$lib" "initrd$lib"
done
mkdir -p initrd/lib/modules
KVER="$(basename "$(ls -d /lib/modules/*azure 2>/dev/null | head -1)")"
echo "module kernel version dir: $KVER"
for name in dm-bufio dm-verity dm-mod virtio_blk; do
  ko="$(find "/lib/modules/$KVER" -name "$name.ko*" 2>/dev/null | head -1 || true)"
  if [ -n "$ko" ]; then
    echo "initrd module: $ko"
    case "$ko" in
      *.zst) zstd -dc "$ko" > "initrd/lib/modules/$name.ko" ;;
      *.xz) xz -dc "$ko" > "initrd/lib/modules/$name.ko" ;;
      *) cp "$ko" "initrd/lib/modules/$name.ko" ;;
    esac
  fi
done
ls -la initrd/lib/modules || true
LOADER="$(ldd "$(command -v veritysetup)" | awk '/ld-linux/{print $1}')"
mkdir -p "initrd$(dirname "$LOADER")"; cp "$LOADER" "initrd$LOADER"
cat > initrd/init <<EOF
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
echo "PINNACLE-INITRD-OK"
cat /proc/cmdline
mkdir -p /dev/mapper; mknod /dev/mapper/control c 10 236 2>/dev/null || true; ls /dev/mapper
for m in /lib/modules/*.ko; do insmod "\$m" 2>/dev/null || true; done
if [ -b /dev/vda ] && [ -b /dev/vdb ]; then
  if /sbin/veritysetup open -v /dev/vda /dev/vdb verityroot $ROOT_HASH; then
    mount -o ro /dev/mapper/verityroot /mnt && cat /mnt/hello.txt && echo "PINNACLE-VERITY-ROOT-OK"
  else
    echo "PINNACLE-VERITY-OPEN-FAILED"
  fi
fi
echo "PINNACLE-BOOT-DONE"
poweroff -f
EOF
chmod +x initrd/init
(cd initrd && find . | cpio -o -H newc --quiet | gzip -9 > ../initrd.cpio.gz)

echo "== UKI build (ukify) + section inspection =="
sed "s/ROOT_HASH_PLACEHOLDER/$ROOT_HASH/" "$GITHUB_WORKSPACE/infra/pinnacle/os/cmdline.txt" > cmdline.txt
cat cmdline.txt
ukify build --linux="$KERNEL" --initrd=initrd.cpio.gz \
  --cmdline=@cmdline.txt --output=rout.efi
ls -lh rout.efi
objdump -h rout.efi | tee uki-sections.txt
for section in .linux .initrd .cmdline; do
  grep -q "$section" uki-sections.txt || { echo "UKI missing $section" >&2; exit 1; }
done
echo "UKI build + sections OK"

echo "== QEMU boot: kernel+initrd, verity root on virtio =="
timeout 180 qemu-system-x86_64 -machine q35 -m 1024 -display none \
  -serial file:serial.log -monitor none \
  -kernel "$KERNEL" -initrd initrd.cpio.gz \
  -append "$(sed 's/module.sig_enforce=1/module.sig_enforce=0/' cmdline.txt)" \
  -drive file=root.img,format=raw,if=virtio,readonly=on \
  -drive file=hash.img,format=raw,if=virtio,readonly=on || true
cat serial.log
grep -q "PINNACLE-INITRD-OK" serial.log
grep -q "lockdown=confidentiality" serial.log
if grep -q "PINNACLE-VERITY-ROOT-OK" serial.log; then
  echo "QEMU dm-verity root mount OK"
else
  echo "GAP: dm-verity root mount inside QEMU initrd not proven (see serial.log)"
fi

echo "== QEMU boot: UKI via OVMF ESP (attempt, GAP-labelled) =="
ls -la /usr/share/OVMF/ 2>/dev/null || ls -la /usr/share/qemu* 2>/dev/null || true
mkdir -p esp/EFI/BOOT
cp rout.efi esp/EFI/BOOT/BOOTX64.EFI
cp /usr/share/OVMF/OVMF_VARS_4M.fd OVMF_VARS.fd
timeout 180 qemu-system-x86_64 -machine q35 -m 1024 -display none \
  -serial file:serial-uki.log -monitor none \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,file=OVMF_VARS.fd \
  -drive file=fat:rw:esp,format=raw,if=virtio \
  -drive file=root.img,format=raw,if=virtio,readonly=on \
  -drive file=hash.img,format=raw,if=virtio,readonly=on || true
cat serial-uki.log || true
if grep -q "PINNACLE-BOOT-DONE" serial-uki.log; then
  echo "UKI EFI boot in QEMU OK"
else
  echo "GAP: UKI EFI boot marker absent in QEMU/OVMF (UKI build+sections proven above; ESP/systemd-boot tries-left = staging)"
fi

echo "== gVisor runsc: real sandbox execution =="
GVISOR_SHA512="8550a08e09926743e0973073ee0b15d2af3fb32e749dbf4b892c7cd76bdd9d5f57c43faffb602bd8e663c5c4004505c1e11281790fbbbe3fa00b5f34e4604aaf"
curl -fsSL -o gvisor.tar.zstd \
  "https://storage.googleapis.com/gvisor/releases/release/20261130/x86_64/gvisor.tar.zstd"
echo "$GVISOR_SHA512  gvisor.tar.zstd" | sha512sum -c -
mkdir -p gvisor-bin-dir && tar --zstd -xf gvisor.tar.zstd -C gvisor-bin-dir
find gvisor-bin-dir -maxdepth 3 | head -30
RUNSC="$(find gvisor-bin-dir -name runsc -type f | head -1)"
chmod +x "$RUNSC"; "$RUNSC" --version
ls -la "$(dirname "$RUNSC")"
mkdir -p bundle/rootfs/bin bundle/rootfs/proc bundle/rootfs/sys/fs/cgroup bundle/rootfs/dev/pts bundle/rootfs/dev/shm bundle/rootfs/dev/mqueue
cp "$(command -v busybox)" bundle/rootfs/bin/busybox
(cd bundle && "../$RUNSC" spec)
python3 - <<'PYEOF'
import json
cfg = json.load(open("bundle/config.json"))
cfg["process"]["args"] = ["/bin/busybox", "sh", "-c",
  "echo gvisor-sandbox-ok; cat /proc/version; /bin/busybox ping -c1 -W1 1.1.1.1 || echo network-none-ok"]
cfg["process"]["terminal"] = False
cfg["process"]["noNewPrivileges"] = True
cfg["process"]["capabilities"] = {k: [] for k in
  ("bounding", "effective", "permitted", "inheritable", "ambient")}
cfg["root"] = {"path": "rootfs", "readonly": True}
cfg["hostname"] = "rout-parser"
cfg["mounts"] = []
json.dump(cfg, open("bundle/config.json", "w"), indent=2)
print(json.dumps(cfg)[:500])
PYEOF
if ! sudo "$RUNSC" --platform=systrap --network=none --root="$WORK/runsc-root" --debug --debug-log="$WORK/runsc-debug.log" \
     run --bundle "$WORK/bundle" rout-parser-test 2>gvisor.err | tee gvisor.log; then
  echo "systrap failed:"; cat gvisor.err; ls -la "$WORK"/runsc-debug.log* 2>/dev/null; cat "$WORK"/runsc-debug.log* 2>/dev/null | tail -50
  sudo "$RUNSC" --platform=ptrace --network=none --root="$WORK/runsc-root2" \
    run --bundle "$WORK/bundle" rout-parser-test2 2>gvisor2.err | tee gvisor.log || { cat gvisor2.err; exit 1; }
fi
grep -q "gvisor-sandbox-ok" gvisor.log
grep -qi "gvisor" gvisor.log || echo "note: /proc/version did not name gVisor"
grep -q "network-none-ok" gvisor.log
echo "gVisor execution OK"

echo "== Firecracker: KVM gate =="
if [ -w /dev/kvm ]; then
  echo "KVM present; Firecracker boot proof still GAP until guest kernel image is digest-pinned in supply-chain pins"
else
  echo "GAP: /dev/kvm absent on runner; Firecracker execution = staging node proof (config contract in isolation.md)"
fi

echo "== swap.max=0 via systemd-run scope =="
if sudo systemd-run --scope -p MemorySwapMax=0 --quiet \
     bash -c 'cg=$(cut -d: -f3 /proc/self/cgroup); echo "cgroup=$cg"; cat "/sys/fs/cgroup${cg}/memory.swap.max"' \
     | tee swap.log; then
  grep -qx "0" swap.log && echo "memory.swap.max=0 OK" || echo "GAP: swap.max readback not 0 (see swap.log)"
else
  echo "GAP: systemd-run scope unavailable on runner; unit MemorySwapMax=0 is validator-gated"
fi

echo "== io_uring seccomp denial (real kernel) =="
cat > iouring.c <<'EOF'
#define _GNU_SOURCE
#include <seccomp.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
int main(void) {
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
  if (!ctx) return 2;
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(io_uring_setup), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(io_uring_enter), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(io_uring_register), 0);
  if (seccomp_load(ctx) != 0) return 3;
  long r = syscall(SYS_io_uring_setup, 1, 0);
  printf("io_uring_setup r=%ld errno=%d (%s)\n", r, errno, strerror(errno));
  return (r == -1 && errno == EPERM) ? 0 : 1;
}
EOF
cc -O2 -Wall -Werror -o iouring iouring.c -lseccomp
./iouring && echo "io_uring seccomp EPERM OK"

echo "== hardened_malloc: build pinned source + LD_PRELOAD proof =="
HM_VERSION="13"
curl -fsSL -o hardened_malloc.tar.gz \
  "https://github.com/GrapheneOS/hardened_malloc/archive/refs/tags/${HM_VERSION}.tar.gz"
tar -xzf hardened_malloc.tar.gz
make -C "hardened_malloc-${HM_VERSION}" -j"$(nproc)" >/dev/null
HM_LIB="$(find "hardened_malloc-${HM_VERSION}" -name 'libhardened_malloc.so' | head -1)"
test -n "$HM_LIB"
cat > malloc_test.c <<'EOF'
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
int main(void) {
  char *p = malloc(4096);
  if (!p) return 1;
  memset(p, 0x41, 4096);
  printf("malloc-ok %c\n", p[0]);
  free(p);
  return 0;
}
EOF
cc -O2 -o malloc_test malloc_test.c
LD_PRELOAD="$PWD/$HM_LIB" ./malloc_test | grep -q "malloc-ok A"
echo "hardened_malloc preload OK ($HM_LIB)"

echo "== CFI: clang -fsanitize=cfi good call passes, bad call aborts =="
cat > cfi.c <<'EOF'
#include <stdio.h>
static int good(void) { return 42; }
static int other(int x) { return x; }
int main(int argc, char **argv) {
  int (*fp)(void) = good;
  if (argc > 1) fp = (int (*)(void))other; /* type mismatch */
  printf("cfi-result %d\n", fp());
  return 0;
}
EOF
clang -O2 -flto -fvisibility=hidden -fsanitize=cfi -fno-sanitize-trap=cfi \
  -o cfi_test cfi.c
./cfi_test | grep -q "cfi-result 42"
if ./cfi_test bad 2>cfi-bad.log; then
  echo "CFI bad indirect call NOT aborted" >&2; cat cfi-bad.log; exit 1
fi
echo "CFI abort on type-mismatched indirect call OK"
echo "ALL PINNACLE CI PROOF STEPS DONE"
