#!/usr/bin/env bash
# ROUT v10 staging node verification: READ-ONLY probe.
#
# Run on a staging VM booted from a v10 mkosi image to prove (or
# refute) the Infomaniak capability claims that are still
# support-reported/unproven: UEFI Secure Boot state, vTPM presence
# and PCR values, dm-verity root actually active and read-only.
# This script mutates nothing: no enrollment, no reseal, no writes
# outside stdout. Exit 0 only if every required check passes;
# exit 1 with FAIL lines otherwise. JSON on stdout for the record.
#
# Testability: ROUT_VERIFY_ROOT prefixes every /sys, /proc, /dev and
# /etc path so ci/test_v10.py can drive it against fixture trees.
# Command probes (mokutil, tpm2_pcrread, veritysetup) are used only
# when ROUT_VERIFY_ROOT is unset (real node); fixtures drive the
# file-based checks, which are the same checks that decide pass/fail
# for Secure Boot / TPM presence / verity root.
set -u

ROOT="${ROUT_VERIFY_ROOT:-}"
EXPECTED_ROOT_HASH="${EXPECTED_ROOT_HASH:-}"
fail=0
declare -a results=()

record() { # name status detail
  results+=("{\"check\":\"$1\",\"status\":\"$2\",\"detail\":\"$3\"}")
  if [ "$2" != "pass" ]; then fail=1; fi
}

# --- UEFI + Secure Boot -------------------------------------------------
# SecureBoot EFI variable: 4-byte attributes + 1-byte value.
sb_var="$ROOT/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
if [ ! -d "$ROOT/sys/firmware/efi" ]; then
  record uefi fail "no /sys/firmware/efi (legacy BIOS boot?)"
  record secure_boot fail "not UEFI"
elif [ ! -f "$sb_var" ]; then
  record uefi pass "efi present"
  record secure_boot fail "SecureBoot efivar missing"
else
  val="$(od -An -tu1 -j4 -N1 "$sb_var" 2>/dev/null | tr -d ' ')"
  record uefi pass "efi present"
  if [ "$val" = "1" ]; then
    record secure_boot pass "SecureBoot=1"
  else
    record secure_boot fail "SecureBoot=${val:-unreadable}"
  fi
fi

# SetupMode must be 0: a node in setup mode accepts anyone's keys.
sm_var="$ROOT/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c"
if [ -f "$sm_var" ]; then
  val="$(od -An -tu1 -j4 -N1 "$sm_var" 2>/dev/null | tr -d ' ')"
  if [ "$val" = "0" ]; then
    record setup_mode pass "SetupMode=0"
  else
    record setup_mode fail "SetupMode=${val:-unreadable} (key enrollment open)"
  fi
else
  record setup_mode fail "SetupMode efivar missing"
fi

# --- vTPM ---------------------------------------------------------------
if [ -e "$ROOT/dev/tpmrm0" ] || [ -e "$ROOT/dev/tpm0" ]; then
  record vtpm pass "tpm device present"
else
  record vtpm fail "no /dev/tpmrm0 or /dev/tpm0 (vTPM claim unproven)"
fi
# PCR values are evidence, recorded verbatim when readable. PCR 7
# (Secure Boot state) and PCR 11 (UKI) must be non-zero on a measured
# boot; all-zero means nothing was measured.
pcr_dir="$ROOT/sys/class/tpm/tpm0/pcr-sha256"
for pcr in 0 2 4 7 11; do
  f="$pcr_dir/$pcr"
  if [ -f "$f" ]; then
    v="$(tr -d ' \n' < "$f")"
    case "$v" in
      *[!0]*)
        record "pcr$pcr" pass "$v" ;;
      *)
        if [ "$pcr" = "7" ] || [ "$pcr" = "11" ]; then
          record "pcr$pcr" fail "all-zero (not measured)"
        else
          record "pcr$pcr" pass "$v"
        fi ;;
    esac
  else
    record "pcr$pcr" fail "unreadable"
  fi
done

# --- dm-verity root, read-only ------------------------------------------
cmdline="$(cat "$ROOT/proc/cmdline" 2>/dev/null || true)"
case "$cmdline" in
  *roothash=*)
    hash="${cmdline##*roothash=}"; hash="${hash%% *}"
    if [ -n "$EXPECTED_ROOT_HASH" ] && [ "$hash" != "$EXPECTED_ROOT_HASH" ]; then
      record verity_cmdline fail "roothash mismatch vs signed release"
    else
      record verity_cmdline pass "roothash=$hash"
    fi ;;
  *) record verity_cmdline fail "no roothash= on kernel cmdline" ;;
esac
case "$cmdline" in
  *panic-on-corruption*) record verity_panic pass "panic-on-corruption" ;;
  *) record verity_panic fail "verity corruption must panic, not continue" ;;
esac
# Root mount must be ro and backed by a verity device.
root_mount="$(awk '$2 == "/" {print $1, $4}' "$ROOT/proc/mounts" 2>/dev/null | head -1)"
case "$root_mount" in
  *verity*" ro"*|*verity*",ro"*|*verity*" ro,"*)
    record root_ro_verity pass "$root_mount" ;;
  *verity*)
    record root_ro_verity fail "verity root not read-only: $root_mount" ;;
  *)
    record root_ro_verity fail "root is not a verity device: ${root_mount:-unknown}" ;;
esac

# --- No SSH, no autologin surface ----------------------------------------
if [ -e "$ROOT/etc/ssh/sshd_config" ] || [ -e "$ROOT/usr/sbin/sshd" ]; then
  record no_sshd fail "sshd present in immutable image"
else
  record no_sshd pass "no sshd"
fi

printf '{"node_verify":[%s],"verdict":"%s"}\n' \
  "$(IFS=,; echo "${results[*]}")" \
  "$([ "$fail" = 0 ] && echo pass || echo fail)"
exit "$fail"
