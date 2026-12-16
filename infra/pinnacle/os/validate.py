#!/usr/bin/env python3
"""Fail-closed validator for the pinnacle OS contract.

Every property the PR claims is checked here against the committed
files, so weakening one (dropping lockdown, re-enabling io_uring,
adding sshd, swap) turns CI red instead of silently shipping.
"""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
def read(name): return open(os.path.join(HERE, name)).read()
errors = []
def need(cond, msg):
    if not cond: errors.append(msg)

cmdline = read("cmdline.txt")
for token in ["lockdown=confidentiality", "module.sig_enforce=1",
              "systemd.verity_root_options=panic-on-corruption",
              "systemd.volatile=overlay", "ro ", "lsm=lockdown,landlock",
              "debugfs=off", "vsyscall=none", "oops=panic"]:
    need(token in cmdline, f"cmdline missing {token}")
need(" rw" not in cmdline, "cmdline must not mount root rw")
need("init=/bin/sh" not in cmdline and "systemd.unit=rescue" not in cmdline,
     "cmdline must not carry a rescue shell")

kcfg = read("kernel.config.fragment")
for token in ["CONFIG_CFI_CLANG=y", "CONFIG_LOCKDOWN_LSM=y",
              "CONFIG_DM_VERITY=y", "CONFIG_MODULE_SIG_FORCE=y",
              "CONFIG_IO_URING=n", "CONFIG_SWAP=n", "CONFIG_COMPAT=n",
              "CONFIG_KEXEC=n", "CONFIG_DEBUG_FS=n"]:
    need(token in kcfg, f"kernel fragment missing {token}")

for unit in ["rout-app.service", "rout-arc-sidecar.service"]:
    u = read(unit)
    need("MemorySwapMax=0" in u, f"{unit}: swap.max must be 0")
    need("io_uring_setup" in u and "io_uring_enter" in u and "io_uring_register" in u,
         f"{unit}: seccomp must deny io_uring trio")
    need("hardened_malloc" in u, f"{unit}: hardened_malloc preload missing")
    need("NoNewPrivileges=yes" in u, f"{unit}: NoNewPrivileges missing")
    need("CapabilityBoundingSet=\n" in u or "CapabilityBoundingSet=\r" in u,
         f"{unit}: capabilities must be empty")

sysupdate = read("sysupdate.conf")
need("TriesLeft=3" in sysupdate and "InstancesMax=2" in sysupdate,
     "A/B sysupdate must keep exactly 2 slots with tries-left")
need("Verify=yes" in sysupdate, "sysupdate signature verification must be on")

zero_ssh = read("zero-ssh.conf")
need("sshd.service masked" in zero_ssh, "sshd must be masked")

# No SSH surface anywhere in the pinnacle tree.
for root, _dirs, files in os.walk(os.path.dirname(HERE)):
    for f in files:
        p = os.path.join(root, f)
        if f in ("validate.py", "zero-ssh.conf", "README.md", "DESIGN.md", "isolation.md") or "__pycache__" in p:
            continue
        text = open(p, errors="replace").read()
        need("authorized_keys" not in text, f"{p}: authorized_keys present")
        need(not re.search(r"ExecStart=.*sshd", text), f"{p}: sshd ExecStart present")

if errors:
    print("PINNACLE OS VALIDATION FAILED"); [print(" -", e) for e in errors]; sys.exit(1)
print("pinnacle OS contract OK: UKI/cmdline/kernel/units/A-B/zero-SSH")
