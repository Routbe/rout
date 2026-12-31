#!/usr/bin/env bash
# Chaos gates: SIGKILL mid-batch, OOM (ulimit -v), clock skew + 99% quota
# are covered by unit tests (x509_path_policy ClockSkew, file_store quota).
set -u
BIN="${1:?zerodisk_bench binary}"
FAIL=0
echo "== SIGKILL mid-batch (10000 mails, slow mode) =="
"$BIN" 10000 slow > /tmp/chaos-out.txt 2>&1 &
PID=$!; sleep 0.3; kill -9 "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; RC=$?
echo "killed rc=$RC partial_stdout_bytes=$(wc -c < /tmp/chaos-out.txt)"
# restart must be deterministic and complete: no state was persisted (zero-disk)
OUT="$("$BIN" 10000)"; echo "restart: $OUT"
echo "$OUT" | grep -q "processed=10000 forwarded=10000 rejected=0" && echo "SIGKILL+restart: PASS" || { echo "SIGKILL+restart: FAIL"; FAIL=1; }
echo "== OOM: alloc 2048MB under ulimit -v 262144KB =="
( ulimit -v 262144; "$BIN" 1 alloc 2048 ) > /tmp/chaos-oom.txt 2>&1; RC=$?
echo "oom rc=$RC out=$(cat /tmp/chaos-oom.txt | head -c 200)"
[ "$RC" -ne 0 ] && echo "OOM abort (non-zero, no silent success): PASS" || { echo "OOM: FAIL (succeeded under cap)"; FAIL=1; }
echo "== clock skew / 99% quota abort: unit-test gates =="
echo "covered by cargo test: x509_path_policy (ClockSkew >300s), file_store_atomic_and_quota_abort (QuotaFull, old file intact)"
exit $FAIL
