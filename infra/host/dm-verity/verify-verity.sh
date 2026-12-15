#!/usr/bin/env bash
# Fail-closed live check: root is read-only, dm-verity is the root
# device, and (when EXPECTED_ROOT_HASH is set) the running hash
# matches the signed release manifest. Any miss exits non-zero.
# ROUT_VERITY_FIXTURE_DIR overrides /proc and /sys reads for tests.
set -euo pipefail
FIX="${ROUT_VERITY_FIXTURE_DIR:-}"
MOUNTS="${FIX}/proc/mounts"
CMDLINE="${FIX}/proc/cmdline"
fail() { echo "FAIL $1" >&2; exit 1; }
[ -r "$MOUNTS" ] || fail "cannot read mounts"
# Root mount must be read-only.
awk '$2 == "/" { found=1; if ($4 !~ /(^|,)ro(,|$)/) exit 2 } END { if (!found) exit 3 }' "$MOUNTS" ||
  fail "root filesystem is not mounted read-only"
# Root device must be a dm-verity target (or fixture-declared).
if [ -n "$FIX" ]; then
  grep -q '^verity ' "${FIX}/dm-targets" 2>/dev/null || fail "root is not a dm-verity target"
else
  ROOT_SRC="$(awk '$2 == "/" { print $1 }' "$MOUNTS")"
  case "$ROOT_SRC" in /dev/mapper/*|/dev/dm-*) ;; *) fail "root device $ROOT_SRC is not device-mapper";; esac
  dmsetup table "${ROOT_SRC#/dev/mapper/}" 2>/dev/null | grep -q ' verity ' ||
    fail "root device-mapper target is not verity"
fi
# Kernel command line must carry the verity root hash and ro, and no
# bypass. The hash itself is compared when the caller supplies it.
[ -r "$CMDLINE" ] || fail "cannot read kernel command line"
grep -q 'systemd.verity_root_hash=' "$CMDLINE" || fail "no systemd.verity_root_hash on kernel command line"
grep -q 'systemd.verity_root_data=' "$CMDLINE" || fail "no systemd.verity_root_data on kernel command line"
grep -Eq '(^| )ro( |$)' "$CMDLINE" || fail "kernel command line does not mount root ro"
if grep -Eq '(^| )rw( |$)' "$CMDLINE"; then
  fail "kernel command line mounts root rw"
fi
# Corruption handling must be panic, explicitly: merely not weakening
# it leaves the kernel default (restart) in charge of a tampered root.
grep -q 'systemd.verity_root_options=panic-on-corruption' "$CMDLINE" ||
  fail "systemd.verity_root_options=panic-on-corruption is required"
if grep -Eq 'ignore_corruption|restart_on_corruption' "$CMDLINE"; then
  fail "kernel command line weakens verity corruption handling"
fi
# The root hash is a SHA-256: exactly 64 lowercase hex characters.
LIVE_HASH="$(tr ' ' '\n' < "$CMDLINE" | sed -n 's/^systemd.verity_root_hash=//p' | head -n1)"
case "$LIVE_HASH" in
  *[!0-9a-f]*|'') fail "systemd.verity_root_hash is not lowercase hex" ;;
esac
[ "${#LIVE_HASH}" = 64 ] || fail "systemd.verity_root_hash is not a SHA-256 (64 hex chars)"
if [ -n "${EXPECTED_ROOT_HASH:-}" ]; then
  [ "$LIVE_HASH" = "$EXPECTED_ROOT_HASH" ] || fail "live root hash does not match the release manifest"
fi
echo "verity OK: root read-only, dm-verity active${EXPECTED_ROOT_HASH:+ , root hash matches manifest}"
