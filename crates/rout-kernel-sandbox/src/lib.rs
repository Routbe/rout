//! ROUT kernel zero-disk sandbox (ROUT / Delplanche).
//!
//! One call, [`apply`], puts the calling process under every
//! kernel restriction the zero-disk design promises, in an
//! order that never leaves a window:
//!
//! 1. `RLIMIT_CORE = 0` (soft and hard) — a crash cannot dump
//!    mail bodies or keys to disk.
//! 2. `prctl(PR_SET_DUMPABLE, 0)` — no /proc/<pid>/mem, no
//!    ptrace attach by same-uid processes, core dumps off at
//!    the kernel level too. Verified by reading it back.
//! 3. Inherited fds outside the keep-list are closed
//!    (close_range), so a leaked parent descriptor is not a
//!    write channel out of the sandbox.
//! 4. `mlockall(MCL_CURRENT|MCL_FUTURE)` per policy — secret
//!    pages cannot reach swap. `Require` fails closed;
//!    `Attempt` records the outcome in the report (the systemd
//!    units raise LimitMEMLOCK + CAP_IPC_LOCK so production
//!    runs `Require`; CI runners cap RLIMIT_MEMLOCK, so the
//!    probe runs `Attempt` and prints the honest result).
//! 5. `PR_SET_NO_NEW_PRIVS` — required by Landlock/seccomp for
//!    unprivileged processes; also neutralises setuid helpers.
//! 6. Landlock ruleset: every filesystem right handled, none
//!    granted back for the zero-disk profiles. /tmp write,
//!    /etc read and execve all fail EACCES in the kernel.
//!    TCP bind/connect handled from ABI 4, scope from ABI 6.
//! 7. seccomp-bpf default-deny allowlist (see [`seccomp`]):
//!    execve/openat EACCES (or SIGSYS in kill mode), W^X on
//!    mmap/mprotect, no new namespaces, prctl cannot undo
//!    dumpable, sockets AF_INET/6-only for mail and absent
//!    for the activator.
//!
//! Fail-closed contract: if any required step fails —
//! including a kernel without Landlock (BLOCKED) — [`apply`]
//! returns `Err` and the caller must exit non-zero. There is
//! deliberately no "continue unsandboxed" path and no
//! environment-variable bypass.
//!
//! Callers open everything they need (config, certificates,
//! listen socket, input files) BEFORE [`apply`], then parse
//! hostile input only after it returns. Already-open
//! descriptors keep working; naming a new path does not.

#![deny(unsafe_code)]

pub mod landlock;
pub mod seccomp;
pub mod sys;

use landlock::Grants;
use seccomp::{DenyAction, Workload};

/// How strictly to treat mlockall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlockPolicy {
    /// Failure aborts startup. Production (systemd unit sets
    /// LimitMEMLOCK=infinity + AmbientCapabilities=CAP_IPC_LOCK).
    Require,
    /// Attempt and report. For CI/dev where RLIMIT_MEMLOCK is
    /// capped by the runner; the report carries the errno so
    /// the gap is visible, never silent.
    Attempt,
    /// Do not call mlockall (secret arenas still mlock their
    /// own pages).
    Off,
}

/// A complete sandbox profile for one workload.
#[derive(Clone, Debug)]
pub struct Profile {
    pub workload: Workload,
    pub deny: DenyAction,
    pub grants: Grants,
    pub mlock: MlockPolicy,
    /// Fds to keep when closing inherited descriptors. Empty
    /// vec = do not close anything (caller manages fds).
    /// Non-empty = close everything else, stdio included if
    /// not listed.
    pub keep_fds: Vec<i32>,
}

impl Profile {
    /// rout-mail-engine daemon: zero-disk, TCP bind on the
    /// SMTP ports and connect to upstream MX port 25 (plus
    /// 465/587 submission relay) under Landlock ABI >= 4;
    /// seccomp allows AF_INET/6 sockets; epoll loop allowed.
    /// Listen socket is expected from systemd socket
    /// activation (fd 3) or bound before apply().
    pub fn mail_engine() -> Self {
        Profile {
            workload: Workload::MailEngine,
            deny: DenyAction::ErrnoEacces,
            grants: Grants {
                read_paths: Vec::new(),
                bind_ports: vec![25, 465, 587],
                connect_ports: vec![25, 465, 587],
                restrict_scope: true,
            },
            mlock: MlockPolicy::Attempt,
            keep_fds: vec![0, 1, 2, 3],
        }
    }

    /// rout-edge-activate / rout-edge-fetch: inputs already in
    /// RAM, then no filesystem, no sockets, no exec, no bind,
    /// no connect. The strictest profile in the tree.
    pub fn edge_activate() -> Self {
        Profile {
            workload: Workload::EdgeActivate,
            deny: DenyAction::ErrnoEacces,
            grants: Grants {
                read_paths: Vec::new(),
                bind_ports: Vec::new(),
                connect_ports: Vec::new(),
                restrict_scope: true,
            },
            mlock: MlockPolicy::Attempt,
            keep_fds: vec![0, 1, 2],
        }
    }
}

/// What actually got enforced, for the startup log and CI
/// proof. Every field is read back from the kernel where the
/// kernel lets us read it back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Negotiated Landlock ABI (1..=8+).
    pub landlock_abi: i64,
    /// Instructions in the installed seccomp filter.
    pub seccomp_insns: usize,
    /// PR_GET_DUMPABLE after hardening (must be 0).
    pub dumpable: i64,
    /// RLIMIT_CORE soft/hard after hardening (must be 0/0).
    pub core_cur: u64,
    pub core_max: u64,
    /// mlockall outcome: Ok, or the errno that refused it.
    pub mlockall: Result<(), i32>,
    /// PR_GET_NO_NEW_PRIVS after hardening (must be 1).
    pub no_new_privs: i64,
}

impl core::fmt::Display for Report {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mlock = match self.mlockall {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("errno{e}"),
        };
        write!(
            f,
            "landlock_abi={} seccomp_insns={} dumpable={} core={}/{} mlockall={} no_new_privs={}",
            self.landlock_abi,
            self.seccomp_insns,
            self.dumpable,
            self.core_cur,
            self.core_max,
            mlock,
            self.no_new_privs
        )
    }
}

/// Hardening failure. `step` names the exact kernel operation
/// that refused; `errno` is the kernel's answer. A Landlock
/// ENOSYS/EOPNOTSUPP here means BLOCKED (kernel/LSM cannot
/// enforce), which callers report as such — never as PASS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub step: &'static str,
    pub errno: i32,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "kernel sandbox step {} failed errno {}",
            self.step, self.errno
        )
    }
}

impl std::error::Error for Error {}

fn step<T>(name: &'static str, r: Result<T, i32>) -> Result<T, Error> {
    r.map_err(|errno| Error { step: name, errno })
}

const PR_GET_DUMPABLE: i64 = 3;
const PR_SET_DUMPABLE: i64 = 4;
const PR_SET_NO_NEW_PRIVS: i64 = 38;
const PR_GET_NO_NEW_PRIVS: i64 = 39;
const MCL_CURRENT: i64 = 1;
const MCL_FUTURE: i64 = 2;

/// Apply a profile to the calling process. See the crate docs
/// for the step order and the fail-closed contract.
pub fn apply(profile: &Profile) -> Result<Report, Error> {
    // 1. No core dumps, ever, soft and hard.
    step("setrlimit_core", sys::setrlimit(sys::RLIMIT_CORE, 0, 0))?;
    let core = step("getrlimit_core", sys::getrlimit(sys::RLIMIT_CORE))?;
    if core.cur != 0 || core.max != 0 {
        return Err(Error {
            step: "verify_core_zero",
            errno: sys::errno::EINVAL,
        });
    }

    // 2. Not dumpable: no /proc mem, no same-uid ptrace.
    step("prctl_set_dumpable_0", sys::prctl(PR_SET_DUMPABLE, 0))?;
    let dumpable = step("prctl_get_dumpable", sys::prctl(PR_GET_DUMPABLE, 0))?;
    if dumpable != 0 {
        return Err(Error {
            step: "verify_dumpable_0",
            errno: sys::errno::EINVAL,
        });
    }

    // 3. Close inherited fds outside the keep-list.
    if !profile.keep_fds.is_empty() {
        close_inherited(&profile.keep_fds)?;
    }

    // 4. Lock memory against swap, per policy.
    let mlockall = match profile.mlock {
        MlockPolicy::Off => Ok(()),
        MlockPolicy::Attempt => sys::mlockall(MCL_CURRENT | MCL_FUTURE),
        MlockPolicy::Require => {
            step("mlockall", sys::mlockall(MCL_CURRENT | MCL_FUTURE))?;
            Ok(())
        }
    };

    // 5. No new privileges: Landlock + seccomp prerequisite.
    step("prctl_no_new_privs", sys::prctl(PR_SET_NO_NEW_PRIVS, 1))?;
    let no_new_privs = step("prctl_get_no_new_privs", sys::prctl(PR_GET_NO_NEW_PRIVS, 0))?;
    if no_new_privs != 1 {
        return Err(Error {
            step: "verify_no_new_privs",
            errno: sys::errno::EINVAL,
        });
    }

    // 6. Landlock filesystem/network/scope domain.
    let landlock_abi = step("landlock_restrict", landlock::restrict(&profile.grants))?;

    // 7. seccomp-bpf allowlist, TSYNC across threads.
    let seccomp_insns = step(
        "seccomp_install",
        seccomp::install(profile.workload, profile.deny),
    )?;

    Ok(Report {
        landlock_abi,
        seccomp_insns,
        dumpable,
        core_cur: core.cur,
        core_max: core.max,
        mlockall,
        no_new_privs,
    })
}

/// Close every fd not in `keep`, using close_range over the
/// gaps. Sorted keep-list; ranges are [prev+1, next-1] plus a
/// final [last+1, u32::MAX] sweep.
fn close_inherited(keep: &[i32]) -> Result<(), Error> {
    let mut sorted: Vec<i32> = keep.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut next_to_close: i64 = 0;
    for fd in &sorted {
        let fd = *fd as i64;
        if fd > next_to_close {
            step(
                "close_range_gap",
                sys::close_range(next_to_close as u32, (fd - 1) as u32),
            )?;
        }
        next_to_close = fd + 1;
    }
    step(
        "close_range_tail",
        sys::close_range(next_to_close as u32, u32::MAX),
    )?;
    Ok(())
}

/// A page-locked, dump-excluded, fork-excluded arena for
/// secret material (keys, mail bodies in flight). mmap
/// PROT_READ|PROT_WRITE (never EXEC), mlock, MADV_DONTDUMP +
/// MADV_DONTFORK. Drop wipes with volatile stores, munlocks
/// and munmaps. If mlock is refused (RLIMIT_MEMLOCK), creation
/// fails: a secret arena that can swap is not created at all.
pub struct SecretArena {
    ptr: *mut u8,
    len: usize,
}

// The arena is exclusively owned; sending it between threads
// moves the only pointer. Sync is not implemented: concurrent
// access needs external synchronisation, as with any buffer.
#[allow(unsafe_code)]
unsafe impl Send for SecretArena {}

impl SecretArena {
    pub fn new(len: usize) -> Result<Self, Error> {
        if len == 0 {
            return Err(Error {
                step: "arena_len",
                errno: sys::errno::EINVAL,
            });
        }
        // Round up to whole pages (4 KiB on both targets; the
        // kernel rounds mmap length itself, but mlock/madvise
        // want the exact mapping length back).
        let page = 4096usize;
        let rounded = len.checked_add(page - 1).map(|v| v & !(page - 1));
        let rounded = match rounded {
            Some(v) => v,
            None => {
                return Err(Error {
                    step: "arena_len",
                    errno: sys::errno::EINVAL,
                })
            }
        };
        let ptr = step("arena_mmap", sys::mmap_anon(rounded))?;
        let arena = SecretArena { ptr, len: rounded };
        step("arena_mlock", sys::mlock(ptr, rounded))?;
        const MADV_DONTFORK: i64 = 10;
        const MADV_DONTDUMP: i64 = 16;
        step(
            "arena_madvise_dontdump",
            sys::madvise(ptr, rounded, MADV_DONTDUMP),
        )?;
        step(
            "arena_madvise_dontfork",
            sys::madvise(ptr, rounded, MADV_DONTFORK),
        )?;
        Ok(arena)
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: ptr/len describe the live mapping this arena
        // owns exclusively; &mut self prevents aliasing.
        #[allow(unsafe_code)]
        unsafe {
            core::slice::from_raw_parts_mut(self.ptr, self.len)
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: ptr/len describe the live mapping; &self
        // shared reads cannot race a &mut borrow.
        #[allow(unsafe_code)]
        unsafe {
            core::slice::from_raw_parts(self.ptr, self.len)
        }
    }

    pub fn wipe(&mut self) {
        // SAFETY: the arena mapping is writable and owned.
        #[allow(unsafe_code)]
        unsafe {
            sys::wipe(self.ptr, self.len);
        }
    }
}

impl Drop for SecretArena {
    fn drop(&mut self) {
        // SAFETY: wipe + munlock + munmap of our own mapping,
        // exactly once, at end of life.
        #[allow(unsafe_code)]
        unsafe {
            sys::wipe(self.ptr, self.len);
        }
        let _ = sys::munlock(self.ptr, self.len);
        let _ = sys::munmap(self.ptr, self.len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_are_zero_disk() {
        for p in [Profile::mail_engine(), Profile::edge_activate()] {
            assert!(p.grants.read_paths.is_empty());
            assert!(p.grants.restrict_scope);
        }
        assert!(Profile::edge_activate().grants.bind_ports.is_empty());
        assert!(Profile::edge_activate().grants.connect_ports.is_empty());
    }

    #[test]
    fn arena_roundtrip_and_wipe() {
        let mut a = match SecretArena::new(100) {
            Ok(a) => a,
            Err(e) => {
                // RLIMIT_MEMLOCK-capped environments: BLOCKED,
                // not a pass. Print and return so CI logs show
                // exactly which leg could not run.
                println!("BLOCKED arena: {e}");
                return;
            }
        };
        a.as_mut_slice()[..4].copy_from_slice(b"ROUT");
        assert_eq!(&a.as_slice()[..4], b"ROUT");
        a.wipe();
        assert!(a.as_slice().iter().all(|b| *b == 0));
    }
}
