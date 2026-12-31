#!/usr/bin/env python3
"""Assert seccomp artefact: allowlist only, forbidden never allowed.
Negative: a tampered copy allowing execve must be rejected."""
import json, sys, copy
FORBIDDEN = {"io_uring_setup","io_uring_enter","io_uring_register","ptrace","bpf",
 "userfaultfd","mount","umount2","unshare","clone","clone3","execve","execveat",
 "openat","socket","connect","init_module","kexec_load"}
def check(p):
    assert p["defaultAction"] == "SCMP_ACT_ERRNO", "default must deny"
    allowed = set()
    for rule in p["syscalls"]:
        if rule["action"] == "SCMP_ACT_ALLOW":
            allowed |= set(rule["names"])
    bad = allowed & FORBIDDEN
    assert not bad, f"forbidden syscalls allowed: {sorted(bad)}"
    assert set(p["forbidden_asserted"]) >= {"io_uring_setup","ptrace","bpf",
        "userfaultfd","mount","unshare","clone","execve"}
    return allowed
p = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "seccomp.json"))
allowed = check(p)
print(f"seccomp policy PASS allowlist={sorted(allowed)}")
tampered = copy.deepcopy(p)
tampered["syscalls"][0]["names"].append("execve")
try:
    check(tampered); print("FAIL: tampered policy accepted", file=sys.stderr); sys.exit(1)
except AssertionError:
    print("seccomp policy negative fixture rejected OK")
