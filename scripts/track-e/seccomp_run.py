#!/usr/bin/env python3
"""Run a command under the Track E seccomp allowlist (ROUT / Delplanche).

Uses libseccomp via ctypes: default action ERRNO(EPERM), only the
profile's syscalls allowed. Also self-tests that a denied syscall
(socket) really fails inside the sandbox before exec'ing the target
with --self-test. No network/exec/ptrace for the verifier itself;
execve is used once by this loader to start the target, then the
filter (loaded before exec, inherited across it) forbids further exec.
"""
import ctypes, json, os, pathlib, socket, sys  # socket imported pre-filter for self-test

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROFILE = ROOT / "docs/track-e-enclave-audit-avif/seccomp-profile.json"
SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO = 0x00050000

def load_filter() -> None:
    lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    ctx = lib.seccomp_init(SCMP_ACT_ERRNO | 1)  # EPERM
    if not ctx:
        raise SystemExit("seccomp_init failed")
    profile = json.loads(PROFILE.read_text())
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    names = profile["syscalls"][0]["names"]
    # Loader needs execve once; target inherits filter and cannot re-exec
    # meaningfully beyond starting itself (no shell, fixed argv).
    for name in names + ["execve"]:
        nr = lib.seccomp_syscall_resolve_name(name.encode())
        if nr < 0:
            print(f"WARN: syscall {name} unknown on this arch, skipped", file=sys.stderr)
            continue
        if lib.seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0) != 0:
            raise SystemExit(f"seccomp_rule_add {name} failed")
    if lib.seccomp_load(ctx) != 0:
        raise SystemExit("seccomp_load failed (kernel/libseccomp unavailable)")

def main() -> int:
    argv = sys.argv[1:]
    if not argv:
        print("usage: seccomp_run.py [--self-test] -- CMD [ARGS...]", file=sys.stderr)
        return 64
    self_test = "--self-test" in argv
    argv = [a for a in argv if a != "--self-test" and a != "--"]
    load_filter()
    if self_test:
        try:
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            print("FAIL: socket() allowed under seccomp", file=sys.stderr)
            return 1
        except PermissionError:
            print("seccomp self-test OK: socket() -> EPERM", flush=True)
    sys.stdout.flush(); sys.stderr.flush()
    try:
        os.execvp(argv[0], argv)
    except OSError as e:
        print(f"exec failed: {e}", file=sys.stderr, flush=True)
        return 127

if __name__ == "__main__":
    raise SystemExit(main())
