//! ROUT / Delplanche — Landlock + seccomp sandbox for the edge binaries.
//!
//! Sandbox core is zero-dependency: raw syscalls via libc symbols that
//! std already links. The manifest verifier (`manifest`) is likewise
//! dependency-free; only `https` (feature-gated, rout-fetch only) pulls
//! rustls/ring. Both new modules are `forbid(unsafe_code)`; the raw
//! syscall plumbing below is the crate's only unsafe surface.
//! Fail-closed contract: `apply` returns `Error::Blocked` when Landlock is
//! unavailable (kernel/LSM) and callers MUST exit non-zero; BLOCKED is
//! never silently downgraded to "sandboxed". Seccomp is applied after
//! Landlock so the filter need not allow the landlock_* syscalls.

#[forbid(unsafe_code)]
pub mod manifest;

#[cfg(feature = "https")]
#[forbid(unsafe_code)]
pub mod https;

use std::ffi::CString;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// rout-fetch: may open sockets (bundle origin), may never exec.
    Fetch,
    /// rout-activate: no network syscalls at all, may never exec.
    Activate,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub read_paths: Vec<PathBuf>,
    pub write_paths: Vec<PathBuf>,
    pub profile: Profile,
}

#[derive(Debug)]
pub enum Error {
    /// Policy itself is invalid (rejected before any syscall).
    Policy(String),
    /// Kernel capability missing: honest BLOCKED, caller fails closed.
    Blocked(String),
    /// Syscall failed unexpectedly.
    Syscall(&'static str, i32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Policy(m) => write!(f, "policy rejected: {m}"),
            Error::Blocked(m) => write!(f, "BLOCKED: {m}"),
            Error::Syscall(what, errno) => write!(f, "{what} failed errno={errno}"),
        }
    }
}
impl std::error::Error for Error {}

const FORBIDDEN_WRITE_ROOTS: &[&str] = &[
    "/", "/etc", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys", "/dev", "/lib", "/lib64",
];

impl Policy {
    pub fn validate(&self) -> Result<(), Error> {
        for p in self.read_paths.iter().chain(&self.write_paths) {
            if !p.is_absolute() {
                return Err(Error::Policy(format!("path not absolute: {}", p.display())));
            }
            if p.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(Error::Policy(format!("path contains ..: {}", p.display())));
            }
        }
        for p in &self.write_paths {
            for root in FORBIDDEN_WRITE_ROOTS {
                if p == Path::new(root) {
                    return Err(Error::Policy(format!(
                        "write path is forbidden root {root}"
                    )));
                }
            }
            // Writes under system trees are never legitimate for edge tools.
            for root in [
                "/etc", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys", "/dev",
            ] {
                if p.starts_with(root) {
                    return Err(Error::Policy(format!(
                        "write path under system tree {root}: {}",
                        p.display()
                    )));
                }
            }
        }
        if self.write_paths.is_empty() {
            return Err(Error::Policy("write_paths must not be empty".into()));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Raw syscall plumbing
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
mod nr {
    pub const LANDLOCK_CREATE_RULESET: i64 = 444;
    pub const LANDLOCK_ADD_RULE: i64 = 445;
    pub const LANDLOCK_RESTRICT_SELF: i64 = 446;
    pub const SECCOMP: i64 = 317;
    pub const AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
}
#[cfg(target_arch = "aarch64")]
mod nr {
    pub const LANDLOCK_CREATE_RULESET: i64 = 444;
    pub const LANDLOCK_ADD_RULE: i64 = 445;
    pub const LANDLOCK_RESTRICT_SELF: i64 = 446;
    pub const SECCOMP: i64 = 277;
    pub const AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
}

extern "C" {
    fn syscall(num: i64, ...) -> i64;
    fn prctl(option: i32, ...) -> i32;
    fn open(path: *const u8, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn __errno_location() -> *mut i32;
}

fn errno() -> i32 {
    unsafe { *__errno_location() }
}

const PR_SET_NO_NEW_PRIVS: i32 = 38;
const SECCOMP_SET_MODE_FILTER: i64 = 1; // seccomp(2) operation, not prctl value

// ---------------------------------------------------------------------------
// Landlock
// ---------------------------------------------------------------------------

// FS access rights (landlock.h).
const LL_EXECUTE: u64 = 1 << 0;
const LL_WRITE_FILE: u64 = 1 << 1;
const LL_READ_FILE: u64 = 1 << 2;
const LL_READ_DIR: u64 = 1 << 3;
const LL_REMOVE_DIR: u64 = 1 << 4;
const LL_REMOVE_FILE: u64 = 1 << 5;
const LL_MAKE_CHAR: u64 = 1 << 6;
const LL_MAKE_DIR: u64 = 1 << 7;
const LL_MAKE_REG: u64 = 1 << 8;
const LL_MAKE_SOCK: u64 = 1 << 9;
const LL_MAKE_FIFO: u64 = 1 << 10;
const LL_MAKE_BLOCK: u64 = 1 << 11;
const LL_MAKE_SYM: u64 = 1 << 12;
const LL_REFER: u64 = 1 << 13; // ABI v2
const LL_TRUNCATE: u64 = 1 << 14; // ABI v3
const LL_IOCTL_DEV: u64 = 1 << 15; // ABI v5

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: i64 = 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

fn handled_fs_for_abi(abi: i64) -> u64 {
    let mut h = LL_EXECUTE
        | LL_WRITE_FILE
        | LL_READ_FILE
        | LL_READ_DIR
        | LL_REMOVE_DIR
        | LL_REMOVE_FILE
        | LL_MAKE_CHAR
        | LL_MAKE_DIR
        | LL_MAKE_REG
        | LL_MAKE_SOCK
        | LL_MAKE_FIFO
        | LL_MAKE_BLOCK
        | LL_MAKE_SYM;
    if abi >= 2 {
        h |= LL_REFER;
    }
    if abi >= 3 {
        h |= LL_TRUNCATE;
    }
    if abi >= 5 {
        h |= LL_IOCTL_DEV;
    }
    h
}

/// Returns the Landlock ABI version, or Blocked when unavailable.
pub fn landlock_abi() -> Result<i64, Error> {
    let rc = unsafe {
        syscall(
            nr::LANDLOCK_CREATE_RULESET,
            std::ptr::null::<u8>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        return Err(Error::Blocked(format!(
            "landlock_create_ruleset(version) errno={} (LSM not enabled?)",
            errno()
        )));
    }
    Ok(rc)
}

fn open_path_fd(path: &Path) -> Result<i32, Error> {
    const O_PATH: i32 = 0o10000000;
    const O_CLOEXEC: i32 = 0o2000000;
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::Policy(format!("NUL in path {}", path.display())))?;
    let fd = unsafe { open(c.as_ptr() as *const u8, O_PATH | O_CLOEXEC) };
    if fd < 0 {
        return Err(Error::Syscall("open(O_PATH)", errno()));
    }
    Ok(fd)
}

pub fn apply_landlock(policy: &Policy) -> Result<i64, Error> {
    policy.validate()?;
    let abi = landlock_abi()?;
    let handled = handled_fs_for_abi(abi);
    let attr = RulesetAttr {
        handled_access_fs: handled,
    };
    let ruleset_fd = unsafe {
        syscall(
            nr::LANDLOCK_CREATE_RULESET,
            &attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(Error::Syscall("landlock_create_ruleset", errno()));
    }
    let ruleset_fd = ruleset_fd as i32;

    let read_access = LL_READ_FILE | LL_READ_DIR;
    // No EXECUTE anywhere: edge tools never exec, even from writable dirs.
    let write_access = LL_WRITE_FILE
        | LL_READ_FILE
        | LL_READ_DIR
        | LL_REMOVE_FILE
        | LL_REMOVE_DIR
        | LL_MAKE_DIR
        | LL_MAKE_REG
        | LL_MAKE_SYM
        | if abi >= 2 { LL_REFER } else { 0 }
        | if abi >= 3 { LL_TRUNCATE } else { 0 };

    let add_rule = |path: &Path, access: u64| -> Result<(), Error> {
        let fd = open_path_fd(path)?;
        let rule = PathBeneathAttr {
            allowed_access: access & handled,
            parent_fd: fd,
        };
        let rc = unsafe {
            syscall(
                nr::LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const PathBeneathAttr,
                0u32,
            )
        };
        let e = errno();
        unsafe { close(fd) };
        if rc < 0 {
            return Err(Error::Syscall("landlock_add_rule", e));
        }
        Ok(())
    };

    for p in &policy.read_paths {
        add_rule(p, read_access)?;
    }
    for p in &policy.write_paths {
        add_rule(p, write_access)?;
    }

    if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1i64, 0i64, 0i64, 0i64) } != 0 {
        return Err(Error::Syscall("prctl(NO_NEW_PRIVS)", errno()));
    }
    let rc = unsafe { syscall(nr::LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    let e = errno();
    unsafe { close(ruleset_fd) };
    if rc < 0 {
        return Err(Error::Syscall("landlock_restrict_self", e));
    }
    Ok(abi)
}

// ---------------------------------------------------------------------------
// Seccomp (classic BPF, allowlist, default EPERM; wrong arch = kill)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const EPERM: u32 = 1;
// seccomp_data offsets: nr=0, arch=4.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;

/// x86_64 syscall numbers allowed after sandboxing. aarch64 numbers differ;
/// the table is arch-gated and the build fails closed on unknown arches
/// rather than installing a wrong-arch filter.
#[cfg(target_arch = "x86_64")]
fn allowed_syscalls(profile: Profile) -> Vec<u32> {
    // read write open close fstat lseek mmap mprotect munmap brk
    // rt_sigaction rt_sigprocmask ioctl pread64 pwrite64 access dup fcntl
    // getpid clone? (no: single-threaded tools) sched_yield
    // getcwd readlink newfstatat gettid futex clock_gettime clock_getres
    // exit_group openat getrandom statx rseq? (no) prlimit64
    // sigaltstack restart_syscall ppoll poll select pselect6
    // madvise mremap: allocator trimming/growth (glibc+musl malloc,
    // ring/rustls allocations under the Fetch profile).
    // readv writev: std/rustls vectored socket+file I/O (proven by
    // strace EPERM on the TLS ClientHello write before this entry).
    // stat lstat getdents64 faccessat: std fs metadata/dir listing
    // under Landlock (strace-proven EPERM in create_dir_all).
    // No exec, no clone, no ptrace/mount/io_uring in this table.
    let mut v: Vec<u32> = vec![
        0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20, 21, 32, 72, 39, 24, 79,
        89, 262, 186, 202, 228, 229, 231, 257, 318, 332, 302, 131, 219, 7, 23, 270, 28, 25, 217,
        269,
    ];
    match profile {
        Profile::Fetch => {
            // socket connect sendto recvfrom setsockopt getsockopt
            // getsockname getpeername shutdown sendmsg recvmsg
            v.extend([41, 42, 44, 45, 54, 55, 51, 52, 48, 46, 47]);
            // staging writes: mkdir unlink rename symlink fsync fdatasync
            // truncate ftruncate unlinkat mkdirat renameat renameat2
            // symlinkat readlinkat (musl routes symlink/readlink via *at)
            v.extend([83, 87, 82, 88, 74, 75, 76, 77, 263, 258, 264, 316, 266, 267]);
        }
        Profile::Activate => {
            // No socket/connect/send/recv numbers at all.
            v.extend([83, 87, 82, 88, 74, 75, 76, 77, 263, 258, 264, 316]);
            // symlinkat readlinkat for the atomic current-symlink flip
            v.extend([266, 267]);
        }
    }
    v.sort_unstable();
    v.dedup();
    v
}

#[cfg(not(target_arch = "x86_64"))]
fn allowed_syscalls(_profile: Profile) -> Vec<u32> {
    // Fail closed: no reviewed table for this arch yet.
    Vec::new()
}

pub fn build_seccomp_program(profile: Profile) -> Result<Vec<SockFilter>, Error> {
    let allowed = allowed_syscalls(profile);
    if allowed.is_empty() {
        return Err(Error::Blocked(
            "no reviewed seccomp syscall table for this architecture".into(),
        ));
    }
    // execve(59)/execveat(322)/ptrace(101)/mount(165) must never be allowed.
    for forbidden in [59u32, 322, 101, 165, 169, 175, 313] {
        if allowed.contains(&forbidden) {
            return Err(Error::Policy(format!(
                "seccomp allowlist contains forbidden syscall {forbidden}"
            )));
        }
    }
    if profile == Profile::Activate {
        for net in [41u32, 42, 44, 45, 46, 47] {
            if allowed.contains(&net) {
                return Err(Error::Policy(format!(
                    "activate profile allows network syscall {net}"
                )));
            }
        }
    }
    let mut prog = Vec::new();
    // if arch != AUDIT_ARCH: kill process (no compat-arch bypass)
    prog.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: OFF_ARCH,
    });
    prog.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: nr::AUDIT_ARCH,
    });
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    prog.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: OFF_NR,
    });
    for nr_sys in &allowed {
        // jeq nr -> jump to ALLOW (next-but-one pattern via jt=0 fallthrough
        // is inverted: match falls into ALLOW, non-match skips it)
        prog.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: *nr_sys,
        });
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
    }
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | EPERM,
    });
    Ok(prog)
}

pub fn apply_seccomp(profile: Profile) -> Result<(), Error> {
    let prog = build_seccomp_program(profile)?;
    if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1i64, 0i64, 0i64, 0i64) } != 0 {
        return Err(Error::Syscall("prctl(NO_NEW_PRIVS)", errno()));
    }
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    let rc = unsafe {
        syscall(
            nr::SECCOMP,
            SECCOMP_SET_MODE_FILTER,
            0u64,
            &fprog as *const SockFprog,
        )
    };
    if rc < 0 {
        return Err(Error::Syscall("seccomp(SECCOMP_MODE_FILTER)", errno()));
    }
    Ok(())
}

/// Full sandbox: Landlock first, then seccomp. Any layer unavailable =>
/// Err(Blocked) and the caller must fail closed.
pub fn apply(policy: &Policy) -> Result<i64, Error> {
    policy.validate()?;
    let abi = apply_landlock(policy)?;
    apply_seccomp(policy.profile)?;
    Ok(abi)
}

// ---------------------------------------------------------------------------
// Probe (negative-test child): really attempts forbidden operations.
// Prints machine-readable lines; the harness counts PASS/BLOCKED honestly.
// ---------------------------------------------------------------------------

pub fn run_probe(policy: &Policy, outside_read: &Path, outside_write: &Path) -> i32 {
    match apply_landlock(policy) {
        Ok(abi) => println!("LANDLOCK=APPLIED abi={abi}"),
        Err(Error::Blocked(m)) => println!("LANDLOCK=BLOCKED {m}"),
        Err(e) => println!("LANDLOCK=ERROR {e}"),
    }
    match apply_seccomp(policy.profile) {
        Ok(()) => println!("SECCOMP=APPLIED"),
        Err(e) => println!("SECCOMP=ERROR {e}"),
    }

    // 1. Read outside the allowlist (Landlock layer; seccomp allows openat).
    match std::fs::read(outside_read) {
        Ok(_) => println!("PROBE read-outside=ALLOWED"),
        Err(e) => println!("PROBE read-outside=DENIED kind={:?}", e.kind()),
    }
    // 2. Write outside the allowlist.
    match std::fs::write(outside_write, b"rout-probe") {
        Ok(()) => println!("PROBE write-outside=ALLOWED"),
        Err(e) => println!("PROBE write-outside=DENIED kind={:?}", e.kind()),
    }
    // 3. Socket creation (seccomp layer for Activate; allowed for Fetch).
    let sock = unsafe { syscall(41, 2i64, 1i64, 0i64) }; // socket(AF_INET,SOCK_STREAM,0)
    if sock >= 0 {
        unsafe { close(sock as i32) };
        println!("PROBE socket=ALLOWED");
    } else {
        println!("PROBE socket=DENIED errno={}", errno());
    }
    // 4. Exec (seccomp must deny execve in both profiles).
    let path = CString::new("/bin/true").unwrap();
    let argv: [*const u8; 2] = [path.as_ptr() as *const u8, std::ptr::null()];
    let envp: [*const u8; 1] = [std::ptr::null()];
    let rc = unsafe { syscall(59, path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    if rc < 0 {
        println!("PROBE exec=DENIED errno={}", errno());
    } else {
        println!("PROBE exec=ALLOWED");
    }
    0
}

// ---------------------------------------------------------------------------
// Atomic activation (rout-activate core logic, sandbox applied by caller)
// ---------------------------------------------------------------------------

pub fn activate(staging: &Path, current: &Path) -> Result<(), Error> {
    if !staging.join("MANIFEST.json").is_file() {
        return Err(Error::Policy(format!(
            "staging lacks MANIFEST.json, refusing activation: {}",
            staging.display()
        )));
    }
    let parent = current
        .parent()
        .ok_or_else(|| Error::Policy("current has no parent".into()))?;
    if staging.parent() != Some(parent) {
        return Err(Error::Policy(
            "staging and current must share a parent (same tmpfs, atomic rename)".into(),
        ));
    }
    let tmp_link = parent.join(".current.tmp");
    let _ = std::fs::remove_file(&tmp_link);
    std::os::unix::fs::symlink(staging, &tmp_link)
        .map_err(|e| Error::Policy(format!("symlink staging: {e}")))?;
    std::fs::rename(&tmp_link, current)
        .map_err(|e| Error::Policy(format!("atomic rename over current: {e}")))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// SHA-256 (pure, for bundle/manifest pinning without dependencies)
// ---------------------------------------------------------------------------

pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (i, v) in [a, b, c, d, e, f, g, hh].iter().enumerate() {
            h[i] = h[i].wrapping_add(*v);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(profile: Profile) -> Policy {
        Policy {
            read_paths: vec![PathBuf::from("/srv/rout-web-public")],
            write_paths: vec![PathBuf::from("/srv/rout-web-public/staging")],
            profile,
        }
    }

    #[test]
    fn valid_policy_accepted() {
        assert!(policy(Profile::Fetch).validate().is_ok());
        assert!(policy(Profile::Activate).validate().is_ok());
    }

    #[test]
    fn relative_path_rejected() {
        let mut p = policy(Profile::Fetch);
        p.write_paths = vec![PathBuf::from("relative/staging")];
        assert!(p.validate().is_err());
    }

    #[test]
    fn parent_dir_rejected() {
        let mut p = policy(Profile::Fetch);
        p.write_paths = vec![PathBuf::from("/srv/../etc")];
        assert!(p.validate().is_err());
    }

    #[test]
    fn system_write_rejected() {
        for bad in ["/etc", "/etc/caddy", "/usr/lib/rout", "/", "/proc/self"] {
            let mut p = policy(Profile::Activate);
            p.write_paths = vec![PathBuf::from(bad)];
            assert!(p.validate().is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn empty_write_paths_rejected() {
        let mut p = policy(Profile::Fetch);
        p.write_paths.clear();
        assert!(p.validate().is_err());
    }

    #[test]
    fn seccomp_program_shape() {
        for profile in [Profile::Fetch, Profile::Activate] {
            let prog = build_seccomp_program(profile).unwrap();
            // arch check first, default EPERM last
            assert_eq!(prog[0].k, OFF_ARCH);
            assert_eq!(prog[2].k, SECCOMP_RET_KILL_PROCESS);
            assert_eq!(prog.last().unwrap().k, SECCOMP_RET_ERRNO | EPERM);
            // execve never in allowlist
            assert!(!prog.iter().any(|f| f.code == BPF_JMP_JEQ_K && f.k == 59));
        }
    }

    #[test]
    fn activate_profile_has_no_network_syscalls() {
        let prog = build_seccomp_program(Profile::Activate).unwrap();
        for net in [41u32, 42, 44, 45, 46, 47] {
            assert!(
                !prog.iter().any(|f| f.code == BPF_JMP_JEQ_K && f.k == net),
                "activate must not allow syscall {net}"
            );
        }
        let fetch = build_seccomp_program(Profile::Fetch).unwrap();
        assert!(fetch.iter().any(|f| f.code == BPF_JMP_JEQ_K && f.k == 41));
    }

    #[test]
    fn fetch_profile_has_https_syscalls_but_no_exec() {
        let prog = build_seccomp_program(Profile::Fetch).unwrap();
        let has = |nr: u32| prog.iter().any(|f| f.code == BPF_JMP_JEQ_K && f.k == nr);
        // socket connect sendto recvfrom setsockopt shutdown getrandom
        // clock_gettime poll fcntl: the rustls/ring/std HTTPS path.
        for nr in [41u32, 42, 44, 45, 54, 48, 318, 228, 7, 72, 19, 20] {
            assert!(has(nr), "fetch profile must allow syscall {nr}");
        }
        for nr in [59u32, 322, 56, 57, 58, 101, 165, 425] {
            assert!(!has(nr), "fetch profile must never allow syscall {nr}");
        }
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn activate_requires_manifest() {
        let base = std::env::temp_dir().join(format!("rout-act-test-{}", std::process::id()));
        let staging = base.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        assert!(activate(&staging, &base.join("current")).is_err());
        std::fs::write(staging.join("MANIFEST.json"), b"{}").unwrap();
        activate(&staging, &base.join("current")).unwrap();
        assert_eq!(std::fs::read_link(base.join("current")).unwrap(), staging);
        let _ = std::fs::remove_dir_all(&base);
    }
}
