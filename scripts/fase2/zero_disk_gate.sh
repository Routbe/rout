#!/usr/bin/env bash
# Zero-disk gate: 10,000 mails, strace must show 0 writes to regular files
# and 0 openat with O_CREAT/O_WRONLY/O_RDWR. stdout (fd 1 pipe) is allowed.
set -u
BIN="${1:?zerodisk_bench binary}"
N="${2:-10000}"
TRACE="$(mktemp)"
OUT="$(strace -f -e trace=write,openat,creat,rename,unlink,fsync,fdatasync -o "$TRACE" "$BIN" "$N")"
echo "$OUT"
echo "--- strace summary ---"
grep -c 'write(' "$TRACE" | sed 's/^/write_syscalls=/'
grep -E 'write\([0-9]+,' "$TRACE" | grep -vE 'write\((1|2),' | wc -l | sed 's/^/writes_to_non_std_fds=/'
grep -E 'openat\(.*(O_CREAT|O_WRONLY|O_RDWR)' "$TRACE" | wc -l | sed 's/^/write_opens=/'
grep -cE '(rename|unlink|creat|fsync|fdatasync)' "$TRACE" | sed 's/^/mutating_fs_syscalls=/' || true
BAD=$(grep -E 'openat\(.*(O_CREAT|O_WRONLY|O_RDWR)' "$TRACE" | wc -l)
BADW=$(grep -E 'write\([0-9]+,' "$TRACE" | grep -vE 'write\((1|2),' | wc -l)
if [ "$BAD" -eq 0 ] && [ "$BADW" -eq 0 ] && echo "$OUT" | grep -q "processed=$N "; then
  echo "ZERO-DISK GATE: PASS ($N mails, 0 write-opens, 0 non-std writes)"
else
  echo "ZERO-DISK GATE: FAIL"; grep -E 'openat\(.*(O_CREAT|O_WRONLY|O_RDWR)' "$TRACE" | head; exit 1
fi
# eBPF: honest availability check, never faked
if command -v bpftrace >/dev/null && [ -d /sys/fs/bpf ]; then
  echo "eBPF: bpftrace present, run bpftrace -e 'tracepoint:syscalls:sys_enter_write { @[comm]=count(); }'"
else
  echo "eBPF: BLOCKED (bpftrace=$(command -v bpftrace || echo absent) /sys/fs/bpf=$([ -d /sys/fs/bpf ] && echo present || echo absent) perf_event_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null))"
fi
rm -f "$TRACE"
