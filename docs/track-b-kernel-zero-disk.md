# Track B — kernel zero-disk (Landlock + seccomp-bpf)

Status: Draft-only. Production gen59 frozen: 0 merges to
main, 0 deploys, 0 live/DNS/token mutations. This branch
stacks `rout-edge-tcb` (#381 head) onto `rout-mail-engine`
(#367 head, itself stacked on #362) with a merge commit whose
parents are exactly those two heads, then adds the kernel
sandbox and wires it into both binaries. PQ-day PRs
#339/#343/#345–#354 are untouched. Attribution: ROUT /
Delplanche.

## Why kernel enforcement, not just careful code

The mail engine (#367/#386) is already RAM-only by
construction and the activator (#381) already refuses
partial accepts. Construction is not enforcement: one parser
bug, one future `std::fs::write` in a hurry, one compromised
dependency, and mail bodies or keys reach disk. Track B
makes the kernel refuse:

| Attempt | Layer | Kernel answer |
|---|---|---|
| open `/tmp/...` for write | Landlock (no grants) + seccomp (openat deny) | `EACCES` |
| open `/etc/passwd` for read | Landlock + seccomp | `EACCES` |
| `execve("/bin/false")` | Landlock (no EXECUTE) + seccomp | `EACCES`, or SIGSYS in kill mode |
| `mmap/mprotect PROT_EXEC` | seccomp arg filter | `EACCES` |
| `socket(AF_UNIX/AF_PACKET/SOCK_RAW)` | seccomp arg filter (mail) | `EPERM` |
| any `socket()` (activator) | seccomp allowlist absence | `EPERM` |
| `clone(CLONE_NEW*)` | seccomp arg filter | `EPERM` |
| `prctl(PR_SET_DUMPABLE, 1)` | seccomp arg filter | `EPERM` |
| ptrace/mount/bpf/io_uring/keyctl/... | seccomp default | `EPERM` |
| core dump on crash | RLIMIT_CORE=0 + dumpable=0 | no file |
| secret pages to swap | mlockall + SecretArena mlock, `MemorySwapMax=0` | refused |

## Design

`crates/rout-kernel-sandbox` — zero dependencies, raw
syscalls only (`src/sys.rs` is the sole unsafe module;
x86_64 + aarch64, other arches refuse to compile). The
Sans-IO libraries keep their unsafe forbids; only binaries
link the sandbox.

Order inside `apply()` (never a window): RLIMIT_CORE →
dumpable=0 (verified) → close inherited fds outside the
keep-list → mlockall per policy → NO_NEW_PRIVS → Landlock
→ seccomp TSYNC. Any required step failing returns `Err`
and the binary exits 2. No bypass flag, no env override.

Landlock ABI is negotiated (1–8+): handled-access masks
grow per ABI (REFER/TRUNCATE/TCP/IOCTL_DEV/scope). A kernel
without Landlock is BLOCKED (`ENOSYS`/`EOPNOTSUPP`), never a
silent pass; CI treats BLOCKED as gate failure.

seccomp is a hand-built classic-BPF default-deny allowlist
(arch gate first, explicit EACCES denies, argument-filtered
mmap/mprotect/clone/prctl/socket, plain allowlist, EPERM
default). clone3 returns ENOSYS so glibc falls back to
clone(2), whose namespace flags BPF can inspect; clone3's
flags hide behind a user pointer.

Profiles:

- `Profile::mail_engine()` — Landlock TCP bind/connect
  25/465/587 (ABI ≥ 4), AF_INET/6 stream/dgram sockets,
  epoll; keep fds 0,1,2,3 (systemd listen socket).
- `Profile::edge_activate()` — no ports, no sockets at all;
  keep fds 0,1,2. Inputs are read into RAM before `apply()`,
  parsing happens only after.

Wiring:

- `crates/rout-mail-engine/src/bin/rout-mail-engine.rs` —
  new daemon entry: sandbox first, then SMTP session over
  stdin/stdout in this draft (accept loop + upstream proxy
  are the production wiring step, own GO; DATA is refused
  451 honestly until then). `--self-check` is the CI leg.
- `tools/rout-edge-tcb/src/bin/rout-edge-activate.rs` and
  `rout-edge-fetch.rs` — read inputs, sandbox, then parse.

systemd units in `deploy/systemd/` are the outer layer
(socket activation, DynamicUser, ProtectSystem=strict, no
writable path, MemorySwapMax=0, LimitCORE=0). Note the
layering trap documented there: `@system-service` contains
neither `landlock_*` nor `seccomp`, so the units add them
explicitly.

## Proof

- Unit tests: BPF structure (arch gate, execve deny target,
  default EPERM, activator has no socket), Landlock mask
  growth per ABI, write-grant refusal, arena wipe.
- `rout-kernel-probe` modes `abi|landlock-only|seccomp-only|
  seccomp-kill|mail|activate|arena` attempt each forbidden
  operation and assert exact errnos; kill mode must die with
  SIGSYS (shell rc 159).
- `scripts/track-b/kernel_negative.sh` aggregates the probe
  and asserts the /tmp file never appeared.
- CI `.github/workflows/track-b-kernel-zero-disk.yml`:
  sandbox crate fmt/clippy/test + probe gate + systemd
  exposure scores; mail-engine tests + `--self-check`;
  edge-tcb tests + fixture ACCEPT under sandbox + fetch gate.

## Honest limits

- Landlock TCP port rules need ABI ≥ 4 (kernel ≥ 6.7); on
  older kernels bind/connect port restriction falls to
  seccomp family filtering + systemd IPAddress rules. The
  startup report prints the negotiated ABI.
- mlockall under `Attempt` can fail on capped
  RLIMIT_MEMLOCK (CI runners); the report prints the errno.
  Production units grant LimitMEMLOCK + CAP_IPC_LOCK and set
  `ROUT_REQUIRE_MLOCKALL=1` (fail-closed).
- seccomp allowlist is per-workload and will need review
  when the mail daemon grows its accept loop / TLS / DNS
  legs; new syscalls are denied until added deliberately.
- aarch64 syscall numbers are table-checked but CI runs
  x86_64; aarch64 runtime proof is UNVERIFIED until a runner
  or device executes the probe there.
- The sandbox does not stop a compromised process from
  sending mail bodies over its allowed SMTP sockets; that is
  the engine/firewall layer's job. Kernel zero-disk bounds
  disk, exec, namespaces and unrelated syscalls.
