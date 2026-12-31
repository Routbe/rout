//! Raw syscall layer. This is the ONLY module in the crate with
//! `unsafe` code, and every unsafe block is a single `syscall`
//! instruction (x86_64 / aarch64) or a volatile wipe of memory
//! this crate allocated itself. No libc: the numbers below are
//! the kernel ABI, checked against the asm-generic table
//! (aarch64) and arch/x86/entry/syscalls (x86_64).
//!
//! Kernel return convention: a return value in [-4095, -1] is
//! -errno. `syscall6` normalises that to `Err(errno)`.

#![allow(unsafe_code)]

/// Errno values used by this crate (asm-generic, same on both
/// supported architectures).
pub mod errno {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const EACCES: i32 = 13;
    pub const EINVAL: i32 = 22;
    pub const ENOSYS: i32 = 38;
    pub const EOPNOTSUPP: i32 = 95;
}

/// Syscall numbers per architecture. Only the calls this crate
/// issues itself, plus the ones the probe binary needs for its
/// negative tests.
#[cfg(target_arch = "x86_64")]
pub mod nr {
    pub const READ: i64 = 0;
    pub const WRITE: i64 = 1;
    pub const OPEN: i64 = 2;
    pub const CLOSE: i64 = 3;
    pub const MMAP: i64 = 9;
    pub const MUNMAP: i64 = 11;
    pub const IOCTL: i64 = 16;
    pub const SOCKET: i64 = 41;
    pub const EXECVE: i64 = 59;
    pub const GETPID: i64 = 39;
    pub const MADVISE: i64 = 28;
    pub const MLOCK: i64 = 149;
    pub const MUNLOCK: i64 = 150;
    pub const MLOCKALL: i64 = 151;
    pub const PRCTL: i64 = 157;
    pub const SETRLIMIT: i64 = 160;
    pub const GETRLIMIT: i64 = 97;
    pub const OPENAT: i64 = 257;
    pub const SECCOMP: i64 = 317;
    pub const GETRANDOM: i64 = 318;
    pub const CLOSE_RANGE: i64 = 436;
    pub const LANDLOCK_CREATE_RULESET: i64 = 444;
    pub const LANDLOCK_ADD_RULE: i64 = 445;
    pub const LANDLOCK_RESTRICT_SELF: i64 = 446;
}

#[cfg(target_arch = "aarch64")]
pub mod nr {
    pub const READ: i64 = 63;
    pub const WRITE: i64 = 64;
    // aarch64 has no open(2); openat is the only entry point.
    pub const OPEN: i64 = -1;
    pub const CLOSE: i64 = 57;
    pub const MMAP: i64 = 222;
    pub const MUNMAP: i64 = 215;
    pub const IOCTL: i64 = 29;
    pub const SOCKET: i64 = 198;
    pub const EXECVE: i64 = 221;
    pub const GETPID: i64 = 172;
    pub const MADVISE: i64 = 233;
    pub const MLOCK: i64 = 228;
    pub const MUNLOCK: i64 = 229;
    pub const MLOCKALL: i64 = 230;
    pub const PRCTL: i64 = 167;
    pub const SETRLIMIT: i64 = 164;
    pub const GETRLIMIT: i64 = 163;
    pub const OPENAT: i64 = 56;
    pub const SECCOMP: i64 = 277;
    pub const GETRANDOM: i64 = 278;
    pub const CLOSE_RANGE: i64 = 436;
    pub const LANDLOCK_CREATE_RULESET: i64 = 444;
    pub const LANDLOCK_ADD_RULE: i64 = 445;
    pub const LANDLOCK_RESTRICT_SELF: i64 = 446;
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!(
    "rout-kernel-sandbox supports x86_64 and aarch64 only; refusing to guess syscall numbers"
);

/// Issue one syscall with up to six arguments.
///
/// # Safety
/// The caller must guarantee that every pointer argument is
/// valid for the kernel access the specific syscall performs,
/// for the duration of the call. All callers in this crate pass
/// pointers to live stack/heap buffers they own.
pub unsafe fn syscall6(
    n: i64,
    a1: i64,
    a2: i64,
    a3: i64,
    a4: i64,
    a5: i64,
    a6: i64,
) -> Result<i64, i32> {
    let ret: i64;
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: syscall instruction; rcx/r11 are clobbered by
        // the kernel per the x86_64 syscall ABI.
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") n => ret,
                in("rdi") a1,
                in("rsi") a2,
                in("rdx") a3,
                in("r10") a4,
                in("r8") a5,
                in("r9") a6,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: svc #0; x8 holds the syscall number per the
        // aarch64 kernel ABI.
        unsafe {
            core::arch::asm!(
                "svc #0",
                inlateout("x0") a1 => ret,
                in("x1") a2,
                in("x2") a3,
                in("x3") a4,
                in("x4") a5,
                in("x5") a6,
                in("x8") n,
                options(nostack),
            );
        }
    }
    if (-4095..=-1).contains(&ret) {
        Err((-ret) as i32)
    } else {
        Ok(ret)
    }
}

/// Convenience wrapper for syscalls with three arguments.
///
/// # Safety
/// Same contract as [`syscall6`].
pub unsafe fn syscall3(n: i64, a1: i64, a2: i64, a3: i64) -> Result<i64, i32> {
    // SAFETY: forwarded contract.
    unsafe { syscall6(n, a1, a2, a3, 0, 0, 0) }
}

/// prctl(2). Options used here: PR_SET_DUMPABLE=4,
/// PR_GET_DUMPABLE=3, PR_SET_NO_NEW_PRIVS=38,
/// PR_GET_NO_NEW_PRIVS=39, PR_SET_NAME=15.
pub fn prctl(option: i64, arg2: i64) -> Result<i64, i32> {
    // SAFETY: prctl with scalar arguments only; the options we
    // pass never dereference a user pointer.
    unsafe { syscall6(nr::PRCTL, option, arg2, 0, 0, 0, 0) }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Rlimit {
    pub cur: u64,
    pub max: u64,
}

/// RLIMIT_CORE = 4 on both architectures.
pub const RLIMIT_CORE: i64 = 4;
/// RLIMIT_MEMLOCK = 8.
pub const RLIMIT_MEMLOCK: i64 = 8;
/// RLIMIT_NOFILE = 7.
pub const RLIMIT_NOFILE: i64 = 7;
pub const RLIM_INFINITY: u64 = u64::MAX;

pub fn setrlimit(resource: i64, cur: u64, max: u64) -> Result<(), i32> {
    let lim = Rlimit { cur, max };
    // SAFETY: &lim is a live, correctly laid out struct rlimit.
    unsafe { syscall3(nr::SETRLIMIT, resource, &lim as *const Rlimit as i64, 0) }?;
    Ok(())
}

pub fn getrlimit(resource: i64) -> Result<Rlimit, i32> {
    let mut lim = Rlimit::default();
    // SAFETY: &mut lim is writable for sizeof(struct rlimit).
    unsafe { syscall3(nr::GETRLIMIT, resource, &mut lim as *mut Rlimit as i64, 0) }?;
    Ok(lim)
}

/// MCL_CURRENT=1, MCL_FUTURE=2, MCL_ONFAULT=4.
pub fn mlockall(flags: i64) -> Result<(), i32> {
    // SAFETY: scalar arguments only.
    unsafe { syscall3(nr::MLOCKALL, flags, 0, 0) }?;
    Ok(())
}

pub fn mlock(addr: *const u8, len: usize) -> Result<(), i32> {
    // SAFETY: caller guarantees [addr, addr+len) is mapped.
    unsafe { syscall3(nr::MLOCK, addr as i64, len as i64, 0) }?;
    Ok(())
}

pub fn munlock(addr: *const u8, len: usize) -> Result<(), i32> {
    // SAFETY: caller guarantees [addr, addr+len) is mapped.
    unsafe { syscall3(nr::MUNLOCK, addr as i64, len as i64, 0) }?;
    Ok(())
}

/// MADV_DONTDUMP=16, MADV_DONTFORK=10, MADV_WIPEONFORK=18,
/// MADV_DONTNEED=4.
pub fn madvise(addr: *const u8, len: usize, advice: i64) -> Result<(), i32> {
    // SAFETY: caller guarantees [addr, addr+len) is mapped.
    unsafe { syscall3(nr::MADVISE, addr as i64, len as i64, advice) }?;
    Ok(())
}

pub const PROT_READ: i64 = 1;
pub const PROT_WRITE: i64 = 2;
pub const PROT_EXEC: i64 = 4;
pub const MAP_PRIVATE: i64 = 0x02;
pub const MAP_ANONYMOUS: i64 = 0x20;
pub const MAP_NORESERVE: i64 = 0x4000;

/// Anonymous private mmap, read/write, never executable.
pub fn mmap_anon(len: usize) -> Result<*mut u8, i32> {
    // SAFETY: addr=NULL, fd=-1, offset=0: the kernel picks the
    // address; no user pointer is dereferenced.
    let r = unsafe {
        syscall6(
            nr::MMAP,
            0,
            len as i64,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
            -1,
            0,
        )
    }?;
    Ok(r as usize as *mut u8)
}

pub fn munmap(addr: *mut u8, len: usize) -> Result<(), i32> {
    // SAFETY: caller guarantees the mapping came from mmap_anon
    // with the same length and is not used after this call.
    unsafe { syscall3(nr::MUNMAP, addr as i64, len as i64, 0) }?;
    Ok(())
}

/// close_range(2): close every fd in [first, last]. Used to drop
/// inherited descriptors before the sandbox goes on, so a leaked
/// parent fd (log file, socket, kDrive handle) cannot become a
/// write channel out of the zero-disk process.
pub fn close_range(first: u32, last: u32) -> Result<(), i32> {
    // SAFETY: scalar arguments only; flags=0.
    unsafe { syscall3(nr::CLOSE_RANGE, first as i64, last as i64, 0) }?;
    Ok(())
}

pub fn close_fd(fd: i32) -> Result<(), i32> {
    // SAFETY: scalar argument only.
    unsafe { syscall3(nr::CLOSE, fd as i64, 0, 0) }?;
    Ok(())
}

/// Volatile zero wipe that the compiler may not elide, followed
/// by a compiler fence. For buffers this crate allocated.
///
/// # Safety
/// [ptr, ptr+len) must be writable and exclusively owned.
pub unsafe fn wipe(ptr: *mut u8, len: usize) {
    for i in 0..len {
        // SAFETY: in-bounds per caller contract; volatile so the
        // store is observable and cannot be optimised away.
        unsafe { core::ptr::write_volatile(ptr.add(i), 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
