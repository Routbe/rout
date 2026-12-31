//! seccomp-bpf filter construction and installation.
//!
//! The filter is a default-deny allowlist built by hand: no
//! libseccomp, no helper crate. Structure:
//!
//! 1. Architecture check first (AUDIT_ARCH). A 32-bit compat
//!    syscall table must never reach the allowlist, because the
//!    numbers mean different calls there. Mismatch kills the
//!    process (SECCOMP_RET_KILL_PROCESS -> SIGSYS).
//! 2. Explicit denies with a precise errno: execve/execveat and
//!    every path-opening call return EACCES (or, in
//!    [`DenyAction::KillProcess`] mode, kill with SIGSYS);
//!    clone3 returns ENOSYS so glibc falls back to clone(2),
//!    whose namespace flags we can inspect.
//! 3. Argument-filtered allows: mmap/mprotect without
//!    PROT_EXEC (W^X), clone without CLONE_NEW* (no new
//!    namespaces), prctl only PR_SET_NAME/PR_GET_NAME (never
//!    PR_SET_DUMPABLE back to 1), socket only AF_INET/AF_INET6
//!    and never SOCK_RAW (mail profile only).
//! 4. Plain allowlist for the calls the Rust runtime and the
//!    two workloads actually need.
//! 5. Default: SECCOMP_RET_ERRNO(EPERM). Anything not listed
//!    above — ptrace, mount, bpf, io_uring, keyctl, module
//!    loading, process_vm_*, open_by_handle_at, ... — is
//!    refused, including syscalls invented after this filter
//!    was written.

#![deny(unsafe_code)]

use crate::sys::{errno, nr, syscall3};

/// What happens to execve/execveat and path-opening calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyAction {
    /// Return -EACCES; the process stays alive and can log.
    ErrnoEacces,
    /// SECCOMP_RET_KILL_PROCESS: the kernel delivers SIGSYS
    /// and the whole thread group dies. Stronger, but a
    /// compromised parser gets no chance to log first.
    KillProcess,
}

/// Which workload's allowlist to build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Workload {
    /// rout-mail-engine daemon: TCP sockets (AF_INET/6 only),
    /// epoll, no filesystem, no exec.
    MailEngine,
    /// rout-edge-activate / rout-edge-fetch: no sockets at
    /// all, no filesystem, no exec. Inputs are read into RAM
    /// before the filter goes on.
    EdgeActivate,
}

// Classic BPF opcodes (linux/bpf_common.h, linux/filter.h).
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const BPF_RET: u16 = 0x06;

// seccomp return actions (linux/seccomp.h).
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

// struct seccomp_data offsets: nr=0, arch=4,
// instruction_pointer=8, args[6] at 16, each u64.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0: u32 = 16;
const OFF_ARG1: u32 = 24;
const OFF_ARG2: u32 = 32;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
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

/// One not-yet-resolved instruction. Jumps name a label; the
/// assembler resolves them to jt/jf offsets and refuses any
/// program whose jump would exceed the u8 offset field, so a
/// silently truncated jump can never widen the filter.
#[derive(Clone, Copy)]
enum Insn {
    LdAbs(u32),
    And(u32),
    Jeq {
        k: u32,
        jt: Label,
        jf: Label,
    },
    Jset {
        k: u32,
        jt: Label,
        jf: Label,
    },
    Ret(u32),
    /// Falls through to the next instruction when the jump is
    /// not taken; encoded as jf=0. Used for allowlist entries:
    /// match -> jump to ALLOW, else continue scanning.
    JeqFall {
        k: u32,
        jt: Label,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Label(u32);

struct Asm {
    insns: Vec<Insn>,
    labels: Vec<Option<usize>>,
}

impl Asm {
    fn new() -> Self {
        Asm {
            insns: Vec::new(),
            labels: Vec::new(),
        }
    }
    fn label(&mut self) -> Label {
        self.labels.push(None);
        Label((self.labels.len() - 1) as u32)
    }
    fn place(&mut self, l: Label) {
        self.labels[l.0 as usize] = Some(self.insns.len());
    }
    fn push(&mut self, i: Insn) {
        self.insns.push(i);
    }
    fn resolve(self) -> Result<Vec<SockFilter>, &'static str> {
        let mut out = Vec::with_capacity(self.insns.len());
        for (idx, insn) in self.insns.iter().enumerate() {
            let off = |l: Label| -> Result<u8, &'static str> {
                let target = self.labels[l.0 as usize].ok_or("unplaced label")?;
                // BPF jump offset counts instructions after the
                // current one.
                let d = target.checked_sub(idx + 1).ok_or("backward jump")?;
                u8::try_from(d).map_err(|_| "jump offset exceeds u8")
            };
            let f = match *insn {
                Insn::LdAbs(k) => SockFilter {
                    code: BPF_LD | BPF_W | BPF_ABS,
                    jt: 0,
                    jf: 0,
                    k,
                },
                Insn::And(k) => SockFilter {
                    code: BPF_ALU | BPF_AND | BPF_K,
                    jt: 0,
                    jf: 0,
                    k,
                },
                Insn::Jeq { k, jt, jf } => SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: off(jt)?,
                    jf: off(jf)?,
                    k,
                },
                Insn::Jset { k, jt, jf } => SockFilter {
                    code: BPF_JMP | BPF_JSET | BPF_K,
                    jt: off(jt)?,
                    jf: off(jf)?,
                    k,
                },
                Insn::JeqFall { k, jt } => SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: off(jt)?,
                    jf: 0,
                    k,
                },
                Insn::Ret(k) => SockFilter {
                    code: BPF_RET | BPF_K,
                    jt: 0,
                    jf: 0,
                    k,
                },
            };
            out.push(f);
        }
        if out.len() > 4096 {
            return Err("filter exceeds BPF_MAXINSNS");
        }
        Ok(out)
    }
}

/// Syscall numbers for the allowlists, per architecture. Names
/// are the kernel names; -1 means "does not exist on this arch"
/// and is skipped by the builder.
#[cfg(target_arch = "x86_64")]
mod sysnr {
    pub const READ: i64 = 0;
    pub const WRITE: i64 = 1;
    pub const CLOSE: i64 = 3;
    pub const FSTAT: i64 = 5;
    pub const LSEEK: i64 = 8;
    pub const MMAP: i64 = 9;
    pub const MPROTECT: i64 = 10;
    pub const MUNMAP: i64 = 11;
    pub const BRK: i64 = 12;
    pub const RT_SIGACTION: i64 = 13;
    pub const RT_SIGPROCMASK: i64 = 14;
    pub const RT_SIGRETURN: i64 = 15;
    pub const IOCTL: i64 = 16;
    pub const PREAD64: i64 = 17;
    pub const WRITEV: i64 = 20;
    pub const SCHED_YIELD: i64 = 24;
    pub const MREMAP: i64 = 25;
    pub const MADVISE: i64 = 28;
    pub const DUP: i64 = 32;
    pub const DUP2: i64 = 33;
    pub const NANOSLEEP: i64 = 35;
    pub const GETPID: i64 = 39;
    pub const SOCKET: i64 = 41;
    pub const CONNECT: i64 = 42;
    pub const SENDTO: i64 = 44;
    pub const RECVFROM: i64 = 45;
    pub const SENDMSG: i64 = 46;
    pub const RECVMSG: i64 = 47;
    pub const SHUTDOWN: i64 = 48;
    pub const BIND: i64 = 49;
    pub const LISTEN: i64 = 50;
    pub const GETSOCKNAME: i64 = 51;
    pub const GETPEERNAME: i64 = 52;
    pub const SETSOCKOPT: i64 = 54;
    pub const GETSOCKOPT: i64 = 55;
    pub const CLONE: i64 = 56;
    pub const EXECVE: i64 = 59;
    pub const EXIT: i64 = 60;
    pub const FCNTL: i64 = 72;
    pub const GETTID: i64 = 186;
    pub const FUTEX: i64 = 202;
    pub const SCHED_GETAFFINITY: i64 = 204;
    pub const SET_TID_ADDRESS: i64 = 218;
    pub const RESTART_SYSCALL: i64 = 219;
    pub const CLOCK_GETTIME: i64 = 228;
    pub const CLOCK_NANOSLEEP: i64 = 230;
    pub const EXIT_GROUP: i64 = 231;
    pub const EPOLL_WAIT: i64 = 232;
    pub const EPOLL_CTL: i64 = 233;
    pub const OPENAT: i64 = 257;
    pub const PSELECT6: i64 = 270;
    pub const PPOLL: i64 = 271;
    pub const SET_ROBUST_LIST: i64 = 273;
    pub const GET_ROBUST_LIST: i64 = 274;
    pub const EPOLL_PWAIT: i64 = 281;
    pub const ACCEPT4: i64 = 288;
    pub const EVENTFD2: i64 = 290;
    pub const EPOLL_CREATE1: i64 = 291;
    pub const DUP3: i64 = 292;
    pub const PIPE2: i64 = 293;
    pub const PRLIMIT64: i64 = 302;
    pub const GETRANDOM: i64 = 318;
    pub const MEMBARRIER: i64 = 324;
    pub const EXECVEAT: i64 = 322;
    pub const RSEQ: i64 = 334;
    pub const CLONE3: i64 = 435;
    pub const OPENAT2: i64 = 437;
    pub const PRCTL: i64 = 157;
    pub const SIGALTSTACK: i64 = 131;
    pub const MLOCK: i64 = 149;
    pub const MUNLOCK: i64 = 150;
    pub const MLOCKALL: i64 = 151;
    pub const OPEN: i64 = 2;
    pub const CREAT: i64 = 85;
}

#[cfg(target_arch = "aarch64")]
mod sysnr {
    pub const READ: i64 = 63;
    pub const WRITE: i64 = 64;
    pub const CLOSE: i64 = 57;
    pub const FSTAT: i64 = 80;
    pub const LSEEK: i64 = 62;
    pub const MMAP: i64 = 222;
    pub const MPROTECT: i64 = 226;
    pub const MUNMAP: i64 = 215;
    pub const BRK: i64 = 214;
    pub const RT_SIGACTION: i64 = 134;
    pub const RT_SIGPROCMASK: i64 = 135;
    pub const RT_SIGRETURN: i64 = 139;
    pub const IOCTL: i64 = 29;
    pub const PREAD64: i64 = 67;
    pub const WRITEV: i64 = 65;
    pub const SCHED_YIELD: i64 = 124;
    pub const MREMAP: i64 = 216;
    pub const MADVISE: i64 = 233;
    pub const DUP: i64 = 23;
    pub const DUP2: i64 = -1; // dup3 only
    pub const NANOSLEEP: i64 = 101;
    pub const GETPID: i64 = 172;
    pub const SOCKET: i64 = 198;
    pub const CONNECT: i64 = 203;
    pub const SENDTO: i64 = 206;
    pub const RECVFROM: i64 = 207;
    pub const SENDMSG: i64 = 211;
    pub const RECVMSG: i64 = 212;
    pub const SHUTDOWN: i64 = 210;
    pub const BIND: i64 = 200;
    pub const LISTEN: i64 = 201;
    pub const GETSOCKNAME: i64 = 204;
    pub const GETPEERNAME: i64 = 205;
    pub const SETSOCKOPT: i64 = 208;
    pub const GETSOCKOPT: i64 = 209;
    pub const CLONE: i64 = 220;
    pub const EXECVE: i64 = 221;
    pub const EXIT: i64 = 93;
    pub const FCNTL: i64 = 25;
    pub const GETTID: i64 = 178;
    pub const FUTEX: i64 = 98;
    pub const SCHED_GETAFFINITY: i64 = 123;
    pub const SET_TID_ADDRESS: i64 = 96;
    pub const RESTART_SYSCALL: i64 = 128;
    pub const CLOCK_GETTIME: i64 = 113;
    pub const CLOCK_NANOSLEEP: i64 = 115;
    pub const EXIT_GROUP: i64 = 94;
    pub const EPOLL_WAIT: i64 = -1; // epoll_pwait only
    pub const EPOLL_CTL: i64 = 21;
    pub const OPENAT: i64 = 56;
    pub const PSELECT6: i64 = 72;
    pub const PPOLL: i64 = 73;
    pub const SET_ROBUST_LIST: i64 = 99;
    pub const GET_ROBUST_LIST: i64 = 100;
    pub const EPOLL_PWAIT: i64 = 22;
    pub const ACCEPT4: i64 = 242;
    pub const EVENTFD2: i64 = 19;
    pub const EPOLL_CREATE1: i64 = 20;
    pub const DUP3: i64 = 24;
    pub const PIPE2: i64 = 59;
    pub const PRLIMIT64: i64 = 261;
    pub const GETRANDOM: i64 = 278;
    pub const MEMBARRIER: i64 = 283;
    pub const EXECVEAT: i64 = 281;
    pub const RSEQ: i64 = 293;
    pub const CLONE3: i64 = 435;
    pub const OPENAT2: i64 = 437;
    pub const PRCTL: i64 = 167;
    pub const SIGALTSTACK: i64 = 132;
    pub const MLOCK: i64 = 228;
    pub const MUNLOCK: i64 = 229;
    pub const MLOCKALL: i64 = 230;
    pub const OPEN: i64 = -1; // openat only
    pub const CREAT: i64 = -1;
}

/// Calls both workloads need: the Rust std runtime after main,
/// thread spawn/teardown, allocation, time, randomness, and
/// writing to already-open descriptors. Deliberately absent:
/// anything that names a path, creates a process image, or
/// talks to another process.
const COMMON_ALLOW: &[i64] = &[
    sysnr::READ,
    sysnr::WRITE,
    sysnr::WRITEV,
    sysnr::CLOSE,
    sysnr::FSTAT,
    sysnr::LSEEK,
    sysnr::PREAD64,
    sysnr::MUNMAP,
    sysnr::BRK,
    sysnr::MREMAP,
    sysnr::MADVISE,
    sysnr::MLOCK,
    sysnr::MUNLOCK,
    sysnr::MLOCKALL,
    sysnr::RT_SIGACTION,
    sysnr::RT_SIGPROCMASK,
    sysnr::RT_SIGRETURN,
    sysnr::SIGALTSTACK,
    sysnr::IOCTL,
    sysnr::DUP,
    sysnr::DUP2,
    sysnr::DUP3,
    sysnr::FCNTL,
    sysnr::PIPE2,
    sysnr::NANOSLEEP,
    sysnr::CLOCK_NANOSLEEP,
    sysnr::CLOCK_GETTIME,
    sysnr::GETPID,
    sysnr::GETTID,
    sysnr::SCHED_YIELD,
    sysnr::SCHED_GETAFFINITY,
    sysnr::FUTEX,
    sysnr::SET_TID_ADDRESS,
    sysnr::SET_ROBUST_LIST,
    sysnr::GET_ROBUST_LIST,
    sysnr::RESTART_SYSCALL,
    sysnr::RSEQ,
    sysnr::MEMBARRIER,
    sysnr::GETRANDOM,
    sysnr::EXIT,
    sysnr::EXIT_GROUP,
];

/// Extra calls for the mail daemon's network loop. prlimit64
/// is read-only in practice here (the daemon checks its own
/// MEMLOCK ceiling); it cannot raise a hard limit without
/// CAP_SYS_RESOURCE, and the soft core limit was already
/// pinned to 0 before the filter went on — but a compromised
/// process could raise its soft RLIMIT_CORE back up to the
/// hard limit, which is also 0, so the pin holds.
const MAIL_ALLOW: &[i64] = &[
    sysnr::SOCKET, // argument-filtered below, listed for the scan
    sysnr::CONNECT,
    sysnr::BIND,
    sysnr::LISTEN,
    sysnr::ACCEPT4,
    sysnr::SENDTO,
    sysnr::RECVFROM,
    sysnr::SENDMSG,
    sysnr::RECVMSG,
    sysnr::SHUTDOWN,
    sysnr::GETSOCKNAME,
    sysnr::GETPEERNAME,
    sysnr::SETSOCKOPT,
    sysnr::GETSOCKOPT,
    sysnr::EPOLL_CREATE1,
    sysnr::EPOLL_CTL,
    sysnr::EPOLL_WAIT,
    sysnr::EPOLL_PWAIT,
    sysnr::EVENTFD2,
    sysnr::PPOLL,
    sysnr::PSELECT6,
    sysnr::PRLIMIT64,
];

// CLONE_NEWNS|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET|NEWCGROUP|
// NEWTIME. Threads share the namespace set; creating any new
// namespace from inside the sandbox is refused.
const CLONE_NEW_ANY: u32 = 0x0002_0000
    | 0x0400_0000
    | 0x0800_0000
    | 0x1000_0000
    | 0x2000_0000
    | 0x4000_0000
    | 0x0200_0000
    | 0x0000_0080;

const PROT_EXEC: u32 = 4;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const SOCK_RAW: u32 = 3;
const PR_SET_NAME: u32 = 15;
const PR_GET_NAME: u32 = 16;

/// Build the filter program for a workload. Pure function:
/// unit tests inspect the exact instruction stream.
pub fn build_filter(workload: Workload, deny: DenyAction) -> Result<Vec<SockFilter>, &'static str> {
    let mut a = Asm::new();
    let l_allow = a.label();
    let l_eacces = a.label();
    let l_eperm = a.label();
    let l_enosys = a.label();
    let l_kill = a.label();
    let l_deny = match deny {
        DenyAction::ErrnoEacces => l_eacces,
        DenyAction::KillProcess => l_kill,
    };

    // 1. Architecture gate.
    let l_arch_ok = a.label();
    a.push(Insn::LdAbs(OFF_ARCH));
    a.push(Insn::Jeq {
        k: AUDIT_ARCH,
        jt: l_arch_ok,
        jf: l_kill,
    });
    a.place(l_arch_ok);

    // 2. Load syscall number; explicit denies first.
    a.push(Insn::LdAbs(OFF_NR));
    for n in [
        sysnr::EXECVE,
        sysnr::EXECVEAT,
        sysnr::OPEN,
        sysnr::OPENAT,
        sysnr::OPENAT2,
        sysnr::CREAT,
    ] {
        if n >= 0 {
            a.push(Insn::JeqFall {
                k: n as u32,
                jt: l_deny,
            });
        }
    }
    // clone3: ENOSYS forces the glibc fallback to clone(2),
    // whose flags live in a register we can filter. clone3's
    // flags hide behind a user pointer BPF cannot read.
    a.push(Insn::JeqFall {
        k: sysnr::CLONE3 as u32,
        jt: l_enosys,
    });

    // 3. Argument-filtered allows. Each block: match nr, load
    // the argument, decide, and on allow jump out. Non-matching
    // numbers fall through to the next block, so the number
    // must be reloaded after every argument check.
    // mmap / mprotect: no PROT_EXEC (W^X).
    for n in [sysnr::MMAP, sysnr::MPROTECT] {
        let l_next = a.label();
        let l_check = a.label();
        a.push(Insn::Jeq {
            k: n as u32,
            jt: l_check,
            jf: l_next,
        });
        a.place(l_check);
        a.push(Insn::LdAbs(OFF_ARG2));
        a.push(Insn::Jset {
            k: PROT_EXEC,
            jt: l_eacces,
            jf: l_allow,
        });
        a.place(l_next);
        a.push(Insn::LdAbs(OFF_NR));
    }
    // clone: no new namespaces.
    {
        let l_next = a.label();
        let l_check = a.label();
        a.push(Insn::Jeq {
            k: sysnr::CLONE as u32,
            jt: l_check,
            jf: l_next,
        });
        a.place(l_check);
        a.push(Insn::LdAbs(OFF_ARG0));
        a.push(Insn::Jset {
            k: CLONE_NEW_ANY,
            jt: l_eperm,
            jf: l_allow,
        });
        a.place(l_next);
        a.push(Insn::LdAbs(OFF_NR));
    }
    // prctl: thread naming only. PR_SET_DUMPABLE, PR_CAPBSET_*,
    // PR_SET_SECCOMP and friends are refused, so the process
    // cannot undo its own hardening.
    {
        let l_next = a.label();
        let l_check = a.label();
        let l_name2 = a.label();
        a.push(Insn::Jeq {
            k: sysnr::PRCTL as u32,
            jt: l_check,
            jf: l_next,
        });
        a.place(l_check);
        a.push(Insn::LdAbs(OFF_ARG0));
        a.push(Insn::Jeq {
            k: PR_SET_NAME,
            jt: l_allow,
            jf: l_name2,
        });
        a.place(l_name2);
        a.push(Insn::Jeq {
            k: PR_GET_NAME,
            jt: l_allow,
            jf: l_eperm,
        });
        a.place(l_next);
        a.push(Insn::LdAbs(OFF_NR));
    }
    // socket (mail only): AF_INET/AF_INET6, never SOCK_RAW.
    // For the activator, socket is not in any allowlist and
    // hits the default EPERM.
    if workload == Workload::MailEngine {
        let l_next = a.label();
        let l_check = a.label();
        let l_fam6 = a.label();
        let l_type = a.label();
        a.push(Insn::Jeq {
            k: sysnr::SOCKET as u32,
            jt: l_check,
            jf: l_next,
        });
        a.place(l_check);
        a.push(Insn::LdAbs(OFF_ARG0));
        a.push(Insn::Jeq {
            k: AF_INET,
            jt: l_type,
            jf: l_fam6,
        });
        a.place(l_fam6);
        a.push(Insn::Jeq {
            k: AF_INET6,
            jt: l_type,
            jf: l_eperm,
        });
        a.place(l_type);
        a.push(Insn::LdAbs(OFF_ARG1));
        a.push(Insn::And(0x0f));
        a.push(Insn::Jeq {
            k: SOCK_RAW,
            jt: l_eperm,
            jf: l_allow,
        });
        a.place(l_next);
        a.push(Insn::LdAbs(OFF_NR));
    }

    // 4. Plain allowlists.
    for n in COMMON_ALLOW {
        if *n >= 0 {
            a.push(Insn::JeqFall {
                k: *n as u32,
                jt: l_allow,
            });
        }
    }
    if workload == Workload::MailEngine {
        for n in MAIL_ALLOW {
            // SOCKET was argument-filtered above; a plain allow
            // entry here would bypass the family/type check.
            if *n >= 0 && *n != sysnr::SOCKET {
                a.push(Insn::JeqFall {
                    k: *n as u32,
                    jt: l_allow,
                });
            }
        }
    }

    // 5. Default deny, then the shared return stubs.
    a.place(l_eperm);
    a.push(Insn::Ret(SECCOMP_RET_ERRNO | errno::EPERM as u32));
    a.place(l_eacces);
    a.push(Insn::Ret(SECCOMP_RET_ERRNO | errno::EACCES as u32));
    a.place(l_enosys);
    a.push(Insn::Ret(SECCOMP_RET_ERRNO | errno::ENOSYS as u32));
    a.place(l_kill);
    a.push(Insn::Ret(SECCOMP_RET_KILL_PROCESS));
    a.place(l_allow);
    a.push(Insn::Ret(SECCOMP_RET_ALLOW));
    a.resolve()
}

/// Install the filter on the calling thread and, via
/// SECCOMP_FILTER_FLAG_TSYNC, atomically on every other thread
/// of the process. Requires PR_SET_NO_NEW_PRIVS (set by the
/// caller) or CAP_SYS_ADMIN. Fail-closed: any error is
/// returned and the caller must not continue unsandboxed.
pub fn install(workload: Workload, deny: DenyAction) -> Result<usize, i32> {
    let prog = build_filter(workload, deny).map_err(|_| errno::EINVAL)?;
    let fprog = SockFprog {
        len: u16::try_from(prog.len()).map_err(|_| errno::EINVAL)?,
        filter: prog.as_ptr(),
    };
    const SECCOMP_SET_MODE_FILTER: i64 = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: i64 = 1;
    // SAFETY: fprog points at a live instruction array for the
    // duration of the call; the kernel copies it.
    #[allow(unsafe_code)]
    unsafe {
        syscall3(
            nr::SECCOMP,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &fprog as *const SockFprog as i64,
        )
    }?;
    Ok(prog.len())
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    fn has_ret(prog: &[SockFilter], action: u32) -> bool {
        prog.iter()
            .any(|f| f.code == BPF_RET | BPF_K && f.k == action)
    }

    #[test]
    fn arch_gate_is_first_and_kills() {
        let p = build_filter(Workload::MailEngine, DenyAction::ErrnoEacces);
        let p = match p {
            Ok(p) => p,
            Err(e) => panic!("build failed: {e}"),
        };
        assert_eq!(p[0].code, BPF_LD | BPF_W | BPF_ABS);
        assert_eq!(p[0].k, OFF_ARCH);
        assert_eq!(p[1].k, AUDIT_ARCH);
        // jf target must be the KILL_PROCESS stub.
        let kill_idx = 1 + 1 + p[1].jf as usize;
        assert_eq!(p[kill_idx].k, SECCOMP_RET_KILL_PROCESS);
    }

    #[test]
    fn execve_denied_eacces_or_kill() {
        for (deny, action) in [
            (
                DenyAction::ErrnoEacces,
                SECCOMP_RET_ERRNO | errno::EACCES as u32,
            ),
            (DenyAction::KillProcess, SECCOMP_RET_KILL_PROCESS),
        ] {
            let p = build_filter(Workload::EdgeActivate, deny);
            let p = match p {
                Ok(p) => p,
                Err(e) => panic!("build failed: {e}"),
            };
            assert!(has_ret(&p, action));
            // execve appears as an explicit compare, never as
            // a fall-through into ALLOW.
            let pos = p.iter().position(|f| f.k == sysnr::EXECVE as u32);
            let pos = match pos {
                Some(v) => v,
                None => panic!("execve compare missing"),
            };
            let target = pos + 1 + p[pos].jt as usize;
            assert_eq!(p[target].k, action);
        }
    }

    #[test]
    fn default_is_eperm_and_allow_exists() {
        let p = build_filter(Workload::MailEngine, DenyAction::ErrnoEacces);
        let p = match p {
            Ok(p) => p,
            Err(e) => panic!("build failed: {e}"),
        };
        assert!(has_ret(&p, SECCOMP_RET_ERRNO | errno::EPERM as u32));
        assert!(has_ret(&p, SECCOMP_RET_ALLOW));
        assert!(p.len() < 200, "filter stays auditable: {} insns", p.len());
    }

    #[test]
    fn activator_has_no_socket_allow() {
        let p = build_filter(Workload::EdgeActivate, DenyAction::ErrnoEacces);
        let p = match p {
            Ok(p) => p,
            Err(e) => panic!("build failed: {e}"),
        };
        assert!(!p
            .iter()
            .any(|f| f.code == BPF_JMP | BPF_JEQ | BPF_K && f.k == sysnr::SOCKET as u32));
    }
}
