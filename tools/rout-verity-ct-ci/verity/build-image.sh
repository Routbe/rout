#!/usr/bin/env bash
# Reproducible read-only erofs + squashfs images with dm-verity,
# built twice from independently recreated rootfs trees and
# compared byte for byte (0-byte diff), then verified with the
# real veritysetup and round-tripped through qemu-img.
#
# This is the real mkfs path that tools/rout-edge-tcb (#381)
# could only validate in pure Rust locally: mkfs.erofs,
# mksquashfs, veritysetup and qemu-img all run here, in CI.
# No mount, no device-mapper activation, no live host touched:
# `veritysetup verify` is an offline hash-tree check.
set -euo pipefail

EPOCH=1767225600            # 2026-01-01T00:00:00Z, fixed
UUID_EROFS="726f7574-6572-6f66-7300-000000000001"
UUID_VERITY="726f7574-7665-7269-7479-000000000001"
SALT_HEX="726f75742d7665726974792d73616c742d7631000000000000000000000000"
WORK="$(mktemp -d)"
echo "workdir=$WORK epoch=$EPOCH"
trap 'rc=$?; if [ $rc -ne 0 ]; then echo "BUILD-IMAGE FAILED rc=$rc; tool logs:"; for f in "$WORK"/*/*.log; do echo "--- $f"; cat "$f"; done; ls -la "$WORK"/*/ 2>/dev/null; fi' EXIT

for tool in mkfs.erofs mksquashfs veritysetup qemu-img sha256sum cmp; do
  command -v "$tool" >/dev/null || { echo "FAIL: $tool absent"; exit 1; }
  echo "tool present: $tool ($(command -v "$tool"))"
done
mkfs.erofs --version 2>&1 | head -1 || true
mksquashfs -version 2>&1 | head -1 || true
veritysetup --version 2>&1 | head -1 || true
qemu-img --version 2>&1 | head -1 || true

# Probe optional reproducibility flags instead of assuming them;
# whatever is used is printed, so the proof states its own inputs.
EROFS_HELP="$(mkfs.erofs --help 2>&1 || true)"
EROFS_FLAGS=()
if grep -q -- "--all-root" <<<"$EROFS_HELP"; then EROFS_FLAGS+=(--all-root); fi
if grep -q -- "--mkfs-time" <<<"$EROFS_HELP"; then
  EROFS_FLAGS+=(--mkfs-time="$EPOCH")
elif grep -q -- "-T" <<<"$EROFS_HELP"; then
  EROFS_FLAGS+=(-T "$EPOCH")
fi
echo "mkfs.erofs flags: ${EROFS_FLAGS[*]:-none-probed}"

SQUASH_HELP="$(mksquashfs -help 2>&1 || true)"
SQUASH_FLAGS=(-all-root -noappend -processors 1 -comp zstd)
if grep -q -- "-mkfs-time" <<<"$SQUASH_HELP"; then SQUASH_FLAGS+=(-mkfs-time "$EPOCH"); fi
if grep -q -- "-all-time" <<<"$SQUASH_HELP"; then SQUASH_FLAGS+=(-all-time "$EPOCH"); fi
if grep -q -- "-reproducible" <<<"$SQUASH_HELP"; then SQUASH_FLAGS+=(-reproducible); fi
echo "mksquashfs flags: ${SQUASH_FLAGS[*]}"

make_rootfs() {
  # $1 = dir, $2 = creation order (forward|reverse). Content is
  # identical; inode/creation order deliberately differs between
  # the two builds so order-dependence would show up as a diff.
  local dir="$1" order="$2"
  mkdir -p "$dir/etc/rout" "$dir/usr/lib/rout" "$dir/var/empty"
  local files=(
    "etc/rout/node.conf"
    "etc/rout/manifest.txt"
    "usr/lib/rout/payload.bin"
    "usr/lib/rout/readme.txt"
  )
  if [ "$order" = reverse ]; then
    local rev=()
    for ((i=${#files[@]}-1; i>=0; i--)); do rev+=("${files[i]}"); done
    files=("${rev[@]}")
  fi
  for f in "${files[@]}"; do
    case "$f" in
      etc/rout/node.conf)
        printf 'node=rout-edge\nmode=read-only\nverity=sha256\n' > "$dir/$f" ;;
      etc/rout/manifest.txt)
        printf 'generation=59\nimage=erofs+squashfs\nrootfs=reproducible\n' > "$dir/$f" ;;
      usr/lib/rout/payload.bin)
        python3 -c '
import hashlib, sys
out = b""
counter = 0
while len(out) < 200000:
    out += hashlib.sha256(b"rout-verity-fixture-%d" % counter).digest()
    counter += 1
sys.stdout.buffer.write(out[:200000])' > "$dir/$f" ;;
      usr/lib/rout/readme.txt)
        printf 'ROUT / Delplanche read-only image fixture. TEST content only.\n' > "$dir/$f" ;;
    esac
  done
  ln -s ../etc/rout/node.conf "$dir/usr/lib/rout/node.conf.link"
  chmod 0755 "$dir" "$dir/etc" "$dir/etc/rout" "$dir/usr" "$dir/usr/lib" "$dir/usr/lib/rout" "$dir/var" "$dir/var/empty"
  chmod 0644 "$dir/etc/rout/node.conf" "$dir/etc/rout/manifest.txt" "$dir/usr/lib/rout/payload.bin" "$dir/usr/lib/rout/readme.txt"
  # Fixed mtimes everywhere, symlink included.
  find "$dir" -exec touch -h -d "@$EPOCH" {} +
}

pad_to_block() {
  # dm-verity data device size must be a multiple of the data
  # block size; zero-pad deterministically to 4096.
  local img="$1" size padded
  size=$(stat -c %s "$img")
  padded=$(( (size + 4095) / 4096 * 4096 ))
  truncate -s "$padded" "$img"
  echo "padded $img $size -> $padded"
}

build_one() {
  # $1 = label, $2 = creation order. Emits $WORK/$1/*.img and
  # prints root hashes to $WORK/$1/roots.txt.
  local label="$1" order="$2"
  local out="$WORK/$label"
  mkdir -p "$out"
  make_rootfs "$out/rootfs" "$order"

  SOURCE_DATE_EPOCH="$EPOCH" mkfs.erofs -U "$UUID_EROFS" "${EROFS_FLAGS[@]}" \
    "$out/data.erofs" "$out/rootfs" > "$out/mkfs-erofs.log" 2>&1
  # mksquashfs refuses SOURCE_DATE_EPOCH together with -mkfs-time;
  # the explicit flags above already pin both timestamps.
  mksquashfs "$out/rootfs" "$out/data.squashfs" \
    "${SQUASH_FLAGS[@]}" > "$out/mksquashfs.log" 2>&1
  pad_to_block "$out/data.erofs"
  pad_to_block "$out/data.squashfs"

  : > "$out/roots.txt"
  for kind in erofs squashfs; do
    veritysetup format \
      --data-block-size=4096 --hash-block-size=4096 \
      --hash=sha256 --salt="$SALT_HEX" --uuid="$UUID_VERITY" \
      "$out/data.$kind" "$out/hash.$kind" > "$out/verity-format-$kind.log" 2>&1
    local root
    root=$(grep -i '^Root hash:' "$out/verity-format-$kind.log" | awk '{print $3}')
    [ -n "$root" ] || { echo "FAIL: no root hash for $label/$kind"; cat "$out/verity-format-$kind.log"; exit 1; }
    echo "$kind $root" >> "$out/roots.txt"
    # Combined image: data blocks followed by the hash tree,
    # the layout a dm-verity device with hash_offset uses.
    cat "$out/data.$kind" "$out/hash.$kind" > "$out/combined.$kind.img"
  done
  (cd "$out" && sha256sum data.erofs hash.erofs combined.erofs.img \
      data.squashfs hash.squashfs combined.squashfs.img roots.txt) \
    > "$out/sha256.txt"
  echo "== build $label (order=$order)"
  cat "$out/roots.txt" "$out/sha256.txt"
}

build_one build1 forward
build_one build2 reverse

echo "== double-build reproducibility (0-byte diff required)"
for f in data.erofs hash.erofs combined.erofs.img \
         data.squashfs hash.squashfs combined.squashfs.img roots.txt; do
  if cmp -s "$WORK/build1/$f" "$WORK/build2/$f"; then
    echo "reproducible PASS $f sha256=$(sha256sum "$WORK/build1/$f" | awk '{print $1}') bytes=$(stat -c %s "$WORK/build1/$f")"
  else
    echo "FAIL: $f differs between builds"
    cmp -l "$WORK/build1/$f" "$WORK/build2/$f" | head -20 || true
    exit 1
  fi
done
diff "$WORK/build1/sha256.txt" "$WORK/build2/sha256.txt" \
  && echo "reproducible PASS sha256 manifest identical"

echo "== veritysetup verify (offline hash-tree check)"
for kind in erofs squashfs; do
  root=$(awk -v k="$kind" '$1==k{print $2}' "$WORK/build1/roots.txt")
  veritysetup verify "$WORK/build1/data.$kind" "$WORK/build1/hash.$kind" "$root"
  echo "veritysetup verify PASS $kind root=$root"
  veritysetup dump "$WORK/build1/hash.$kind" | sed -n '1,12p'
done

echo "== verity negatives (each must FAIL)"
for kind in erofs squashfs; do
  root=$(awk -v k="$kind" '$1==k{print $2}' "$WORK/build1/roots.txt")
  cp "$WORK/build1/data.$kind" "$WORK/tampered-data.$kind"
  printf '\xff' | dd of="$WORK/tampered-data.$kind" bs=1 seek=8192 conv=notrunc status=none
  if veritysetup verify "$WORK/tampered-data.$kind" "$WORK/build1/hash.$kind" "$root" 2>/dev/null; then
    echo "FAIL: tampered $kind data verified"; exit 1
  fi
  echo "negative PASS tampered-data $kind refused"
  cp "$WORK/build1/hash.$kind" "$WORK/tampered-hash.$kind"
  # Hash file is 8192 bytes here (superblock block + one hash
  # block); flip inside the hash block, not past EOF.
  printf '\xff' | dd of="$WORK/tampered-hash.$kind" bs=1 seek=4200 conv=notrunc status=none
  if veritysetup verify "$WORK/build1/data.$kind" "$WORK/tampered-hash.$kind" "$root" 2>/dev/null; then
    echo "FAIL: tampered $kind hash tree verified"; exit 1
  fi
  echo "negative PASS tampered-hash $kind refused"
  wrong_root=$(printf '%s' "$root" | sed 's/^./0/;s/^00/01/')
  if [ "$wrong_root" = "$root" ]; then wrong_root="f${root:1}"; fi
  if veritysetup verify "$WORK/build1/data.$kind" "$WORK/build1/hash.$kind" "$wrong_root" 2>/dev/null; then
    echo "FAIL: wrong root hash verified for $kind"; exit 1
  fi
  echo "negative PASS wrong-root $kind refused"
done

echo "== filesystem inspection"
if command -v fsck.erofs >/dev/null; then
  fsck.erofs "$WORK/build1/data.erofs" && echo "fsck.erofs PASS"
else
  echo "fsck.erofs BLOCKED/absent in this erofs-utils build"
fi
unsquashfs -stat "$WORK/build1/data.squashfs" | sed -n '1,15p'
unsquashfs -ll "$WORK/build1/data.squashfs" | tee "$WORK/squashfs-listing.txt"
grep -q "payload.bin" "$WORK/squashfs-listing.txt" \
  && echo "unsquashfs listing PASS payload.bin present"

echo "== qemu-img roundtrip (raw -> qcow2 -> raw, byte-identical)"
for kind in erofs squashfs; do
  combined="$WORK/build1/combined.$kind.img"
  qemu-img convert -f raw -O qcow2 -o compat=1.1,cluster_size=65536 \
    "$combined" "$WORK/combined.$kind.qcow2"
  qemu-img check "$WORK/combined.$kind.qcow2"
  qemu-img info --output=json "$WORK/combined.$kind.qcow2" | tee "$WORK/qemu-info-$kind.json"
  qemu-img convert -f qcow2 -O raw "$WORK/combined.$kind.qcow2" "$WORK/roundtrip.$kind.img"
  cmp "$combined" "$WORK/roundtrip.$kind.img" \
    && echo "qemu-img roundtrip PASS $kind bytes=$(stat -c %s "$combined") sha256=$(sha256sum "$combined" | awk '{print $1}')"
done

echo "VERITY-IMAGE PASS"
