#!/usr/bin/env bash
# Track B kernel zero-disk negative gate.
#
# Runs rout-kernel-probe in every mode and asserts the exact
# kernel refusals. BLOCKED (exit 77, kernel without Landlock)
# is a FAILURE of this gate with a BLOCKED label, never a
# pass: a green run must mean the kernel really refused
# /tmp writes and execve.
#
# Usage: kernel_negative.sh <path-to-rout-kernel-probe>
set -u
PROBE="${1:?usage: kernel_negative.sh <rout-kernel-probe>}"
fail=0

run_mode() {
    local mode="$1"
    echo "== probe $mode"
    "$PROBE" "$mode"
    local rc=$?
    if [ "$rc" -eq 77 ]; then
        echo "BLOCKED probe $mode: kernel cannot enforce Landlock (rc=77)"
        fail=1
    elif [ "$rc" -ne 0 ]; then
        echo "FAIL probe $mode rc=$rc"
        fail=1
    fi
}

run_mode abi
run_mode landlock-only
run_mode seccomp-only
run_mode mail
run_mode activate
run_mode arena

# seccomp kill mode: execve must kill the process with
# SIGSYS (31). Shell reports 128+31=159.
echo "== probe seccomp-kill (expect SIGSYS)"
"$PROBE" seccomp-kill
rc=$?
if [ "$rc" -eq 159 ]; then
    echo "PASS seccomp_kill_sigsys rc=159"
else
    echo "FAIL seccomp_kill rc=$rc want=159 (128+SIGSYS)"
    fail=1
fi

# The forbidden file must not exist after all attempts.
if [ -e /tmp/rout-kernel-probe-should-not-exist ]; then
    echo "FAIL /tmp/rout-kernel-probe-should-not-exist exists"
    fail=1
else
    echo "PASS tmp_file_absent"
fi

if [ "$fail" -eq 0 ]; then
    echo "RESULT kernel_negative PASS"
else
    echo "RESULT kernel_negative FAIL"
fi
exit "$fail"
