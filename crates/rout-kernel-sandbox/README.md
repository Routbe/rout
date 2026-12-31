# rout-kernel-sandbox

Kernel zero-disk sandbox for ROUT MAIL and the edge activator
(ROUT / Delplanche). Draft-only, gen59 frozen, not wired into
production.

One `apply(&Profile)` call enforces, in order:

1. `RLIMIT_CORE = 0` soft+hard (no core dumps to disk)
2. `prctl(PR_SET_DUMPABLE, 0)`, read back and verified
3. Inherited fds closed outside an explicit keep-list
   (`close_range`)
4. `mlockall(MCL_CURRENT|MCL_FUTURE)` per policy
   (`Require` = fail-closed, `Attempt` = reported)
5. `PR_SET_NO_NEW_PRIVS`
6. Landlock ruleset: every filesystem right handled, none
   granted back (zero-disk profiles); TCP bind/connect
   handled from ABI 4, abstract-unix/signal scope from ABI 6
7. seccomp-bpf default-deny allowlist, hand-built classic
   BPF, `SECCOMP_FILTER_FLAG_TSYNC`: execve/openat `EACCES`
   (or SIGSYS kill mode), mmap/mprotect without `PROT_EXEC`,
   clone without `CLONE_NEW*`, clone3 `ENOSYS` (glibc falls
   back to clone), prctl naming-only, sockets AF_INET/6
   non-raw for mail and absent for the activator

Zero dependencies. The only `unsafe` code is the raw syscall
layer in `src/sys.rs` (x86_64 + aarch64; other architectures
refuse to compile rather than guess numbers). The mail-engine
and edge-tcb libraries keep `#![forbid(unsafe_code)]` /
`#![deny(unsafe_code)]`; only their binaries call this crate.

Fail-closed: a kernel without Landlock returns
`ENOSYS`/`EOPNOTSUPP` from `apply` (BLOCKED) and the caller
exits non-zero. There is no bypass flag or env var.

`SecretArena` is an mlock'd, `MADV_DONTDUMP` + `MADV_DONTFORK`
mapping for keys/mail bodies, volatile-wiped on drop;
creation fails if mlock is refused.

Proof: `rout-kernel-probe` attempts the forbidden operations
under each layer and asserts exact errnos;
`scripts/track-b/kernel_negative.sh` is the CI gate
(BLOCKED = failure, never a pass). See
`docs/track-b-kernel-zero-disk.md`.
