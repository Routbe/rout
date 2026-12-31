//! rout-kernel-probe: executable proof for the kernel
//! zero-disk sandbox. Each mode applies one layer (or the
//! full profile) and then ATTEMPTS the forbidden operations,
//! asserting the kernel refuses them with the exact errno.
//! Exit 0 = every assertion held. Exit 2 = a check failed.
//! Exit 77 = BLOCKED (kernel cannot enforce Landlock); the
//! CI script treats 77 as a failure with a BLOCKED label,
//! never as a pass.
//!
//! Modes:
//!   abi                 print Landlock ABI or BLOCKED
//!   landlock-only       Landlock alone: /tmp write, /etc read
//!                       and execve all EACCES
//!   seccomp-only        seccomp alone (errno mode): execve
//!                       and openat EACCES, socket EPERM
//!   seccomp-kill        seccomp kill mode: execve must kill
//!                       the process with SIGSYS (the parent
//!                       script asserts signal 31)
//!   mail                full mail-engine profile + checks
//!   activate            full edge-activate profile + checks
//!   arena               SecretArena mlock/madvise/wipe

#![deny(unsafe_code)]

use rout_kernel_sandbox::landlock::{self, Grants};
use rout_kernel_sandbox::seccomp::{self, DenyAction, Workload};
use rout_kernel_sandbox::sys::{self, errno, nr};
use rout_kernel_sandbox::{apply, Profile, SecretArena};
use std::process::ExitCode;

const AT_FDCWD: i64 = -100;
const O_WRONLY: i64 = 1;
const O_CREAT: i64 = 0o100;
const O_RDONLY: i64 = 0;
const O_CLOEXEC: i64 = 0o2000000;

fn openat(path: &str, flags: i64) -> Result<i64, i32> {
    let mut buf = Vec::with_capacity(path.len() + 1);
    buf.extend_from_slice(path.as_bytes());
    buf.push(0);
    // SAFETY: buf is a live NUL-terminated path.
    #[allow(unsafe_code)]
    unsafe {
        sys::syscall6(
            nr::OPENAT,
            AT_FDCWD,
            buf.as_ptr() as i64,
            flags,
            0o600,
            0,
            0,
        )
    }
}

fn execve(path: &str) -> Result<i64, i32> {
    let mut buf = Vec::with_capacity(path.len() + 1);
    buf.extend_from_slice(path.as_bytes());
    buf.push(0);
    let argv: [i64; 2] = [buf.as_ptr() as i64, 0];
    let envp: [i64; 1] = [0];
    // SAFETY: buf/argv/envp are live and NUL-terminated. On
    // success this never returns; the negative tests assert
    // it always fails under the sandbox. /bin/false is the
    // target so even a catastrophic sandbox failure exits
    // non-zero instead of looking like a pass.
    #[allow(unsafe_code)]
    unsafe {
        sys::syscall6(
            nr::EXECVE,
            buf.as_ptr() as i64,
            argv.as_ptr() as i64,
            envp.as_ptr() as i64,
            0,
            0,
            0,
        )
    }
}

fn socket(family: i64, ty: i64) -> Result<i64, i32> {
    // SAFETY: scalar arguments only.
    #[allow(unsafe_code)]
    unsafe {
        sys::syscall3(nr::SOCKET, family, ty, 0)
    }
}

struct Checks {
    failed: u32,
}

impl Checks {
    fn expect_errno(&mut self, name: &str, got: Result<i64, i32>, want: i32) {
        match got {
            Err(e) if e == want => println!("PASS {name} errno={e}"),
            Err(e) => {
                println!("FAIL {name} errno={e} want={want}");
                self.failed += 1;
            }
            Ok(fd) => {
                println!("FAIL {name} unexpectedly succeeded ret={fd}");
                if fd > 2 {
                    let _ = sys::close_fd(fd as i32);
                }
                self.failed += 1;
            }
        }
    }
    fn expect_ok(&mut self, name: &str, got: Result<i64, i32>) {
        match got {
            Ok(v) => {
                println!("PASS {name} ret={v}");
                if v > 2 {
                    let _ = sys::close_fd(v as i32);
                }
            }
            Err(e) => {
                println!("FAIL {name} errno={e} want=ok");
                self.failed += 1;
            }
        }
    }
    fn finish(self, mode: &str) -> ExitCode {
        if self.failed == 0 {
            println!("RESULT {mode} PASS");
            ExitCode::SUCCESS
        } else {
            println!("RESULT {mode} FAIL failed={}", self.failed);
            ExitCode::from(2)
        }
    }
}

/// Checks shared by the full-profile modes.
fn full_checks(mode: &str, profile: Profile, mail: bool) -> ExitCode {
    let report = match apply(&profile) {
        Ok(r) => r,
        Err(e)
            if e.step == "landlock_restrict"
                && (e.errno == errno::ENOSYS || e.errno == errno::EOPNOTSUPP) =>
        {
            println!("BLOCKED {mode}: Landlock unavailable errno={}", e.errno);
            return ExitCode::from(77);
        }
        Err(e) => {
            println!("FAIL {mode}: apply: {e}");
            return ExitCode::from(2);
        }
    };
    println!("REPORT {mode} {report}");
    let mut c = Checks { failed: 0 };
    // Zero-disk: no path can be opened for write or read.
    c.expect_errno(
        "open_tmp_write_eacces",
        openat(
            "/tmp/rout-kernel-probe-should-not-exist",
            O_WRONLY | O_CREAT | O_CLOEXEC,
        ),
        errno::EACCES,
    );
    c.expect_errno(
        "open_etc_passwd_read_eacces",
        openat("/etc/passwd", O_RDONLY | O_CLOEXEC),
        errno::EACCES,
    );
    // No new program image.
    c.expect_errno("execve_eacces", execve("/bin/false"), errno::EACCES);
    // W^X: executable anonymous mapping refused.
    // SAFETY: scalar arguments; on unexpected success the
    // mapping is unmapped by expect_errno's fd close being a
    // no-op for pointers >2... it would close a bogus fd, so
    // handle mmap separately below instead.
    let mmap_exec = {
        // SAFETY: NULL addr, anon, fd=-1.
        #[allow(unsafe_code)]
        unsafe {
            sys::syscall6(
                nr::MMAP,
                0,
                4096,
                sys::PROT_READ | sys::PROT_WRITE | sys::PROT_EXEC,
                sys::MAP_PRIVATE | sys::MAP_ANONYMOUS,
                -1,
                0,
            )
        }
    };
    match mmap_exec {
        Err(e) if e == errno::EACCES => println!("PASS mmap_prot_exec_eacces errno={e}"),
        Err(e) => {
            println!("FAIL mmap_prot_exec errno={e} want={}", errno::EACCES);
            c.failed += 1;
        }
        Ok(addr) => {
            println!("FAIL mmap_prot_exec unexpectedly succeeded");
            let _ = sys::munmap(addr as usize as *mut u8, 4096);
            c.failed += 1;
        }
    }
    // Dumpable cannot be switched back on (prctl filter).
    c.expect_errno("prctl_set_dumpable_eperm", sys::prctl(4, 1), errno::EPERM);
    // Sockets: mail gets AF_INET/6 stream only; activate none.
    if mail {
        c.expect_ok("socket_af_inet_stream_ok", socket(2, 1));
        c.expect_errno("socket_af_unix_eperm", socket(1, 1), errno::EPERM);
        c.expect_errno("socket_af_inet_raw_eperm", socket(2, 3), errno::EPERM);
    } else {
        c.expect_errno("socket_af_inet_eperm", socket(2, 1), errno::EPERM);
        c.expect_errno("socket_af_unix_eperm", socket(1, 1), errno::EPERM);
    }
    // The runtime still works: threads (clone, not clone3),
    // getrandom, stdout write.
    let joined = std::thread::spawn(|| 40 + 2).join();
    match joined {
        Ok(42) => println!("PASS thread_spawn_clone_fallback"),
        _ => {
            println!("FAIL thread_spawn");
            c.failed += 1;
        }
    }
    let mut rnd = [0u8; 16];
    // SAFETY: rnd is a live writable buffer.
    #[allow(unsafe_code)]
    let gr = unsafe { sys::syscall3(nr::GETRANDOM, rnd.as_mut_ptr() as i64, rnd.len() as i64, 0) };
    c.expect_ok("getrandom_ok", gr);
    c.finish(mode)
}

fn main() -> ExitCode {
    let mode = std::env::args().nth(1).unwrap_or_default();
    match mode.as_str() {
        "abi" => match landlock::abi_version() {
            Ok(abi) => {
                println!("landlock_abi={abi}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!("BLOCKED landlock_abi errno={e}");
                ExitCode::from(77)
            }
        },
        "landlock-only" => {
            // NO_NEW_PRIVS is a Landlock prerequisite.
            if let Err(e) = sys::prctl(38, 1) {
                println!("FAIL prctl_no_new_privs errno={e}");
                return ExitCode::from(2);
            }
            match landlock::restrict(&Grants::default()) {
                Ok(abi) => println!("REPORT landlock-only abi={abi}"),
                Err(e) if e == errno::ENOSYS || e == errno::EOPNOTSUPP => {
                    println!("BLOCKED landlock-only errno={e}");
                    return ExitCode::from(77);
                }
                Err(e) => {
                    println!("FAIL landlock restrict errno={e}");
                    return ExitCode::from(2);
                }
            }
            let mut c = Checks { failed: 0 };
            c.expect_errno(
                "landlock_open_tmp_write_eacces",
                openat(
                    "/tmp/rout-kernel-probe-should-not-exist",
                    O_WRONLY | O_CREAT | O_CLOEXEC,
                ),
                errno::EACCES,
            );
            c.expect_errno(
                "landlock_open_etc_read_eacces",
                openat("/etc/passwd", O_RDONLY | O_CLOEXEC),
                errno::EACCES,
            );
            c.expect_errno(
                "landlock_execve_eacces",
                execve("/bin/false"),
                errno::EACCES,
            );
            c.finish("landlock-only")
        }
        "seccomp-only" => {
            if let Err(e) = sys::prctl(38, 1) {
                println!("FAIL prctl_no_new_privs errno={e}");
                return ExitCode::from(2);
            }
            match seccomp::install(Workload::EdgeActivate, DenyAction::ErrnoEacces) {
                Ok(n) => println!("REPORT seccomp-only insns={n}"),
                Err(e) => {
                    println!("FAIL seccomp install errno={e}");
                    return ExitCode::from(2);
                }
            }
            let mut c = Checks { failed: 0 };
            c.expect_errno("seccomp_execve_eacces", execve("/bin/false"), errno::EACCES);
            c.expect_errno(
                "seccomp_open_tmp_write_eacces",
                openat(
                    "/tmp/rout-kernel-probe-should-not-exist",
                    O_WRONLY | O_CREAT | O_CLOEXEC,
                ),
                errno::EACCES,
            );
            c.expect_errno("seccomp_socket_eperm", socket(2, 1), errno::EPERM);
            c.finish("seccomp-only")
        }
        "seccomp-kill" => {
            if let Err(e) = sys::prctl(38, 1) {
                println!("FAIL prctl_no_new_privs errno={e}");
                return ExitCode::from(2);
            }
            match seccomp::install(Workload::EdgeActivate, DenyAction::KillProcess) {
                Ok(n) => println!("REPORT seccomp-kill insns={n}"),
                Err(e) => {
                    println!("FAIL seccomp install errno={e}");
                    return ExitCode::from(2);
                }
            }
            println!("ATTEMPT execve (kernel must kill with SIGSYS)");
            // Flush before the attempt: std print to a pipe is
            // line-buffered only on a tty; force it out.
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let r = execve("/bin/false");
            // Reaching here means the kill did not happen.
            println!("FAIL seccomp-kill execve returned {r:?}");
            ExitCode::from(2)
        }
        "mail" => full_checks("mail", Profile::mail_engine(), true),
        "activate" => full_checks("activate", Profile::edge_activate(), false),
        "arena" => {
            let mut a = match SecretArena::new(8192) {
                Ok(a) => a,
                Err(e) => {
                    println!("BLOCKED arena: {e}");
                    return ExitCode::from(77);
                }
            };
            a.as_mut_slice()[..4].copy_from_slice(b"ROUT");
            let ok = &a.as_slice()[..4] == b"ROUT";
            a.wipe();
            let wiped = a.as_slice().iter().all(|b| *b == 0);
            if ok && wiped {
                println!("PASS arena_mlock_madvise_wipe");
                println!("RESULT arena PASS");
                ExitCode::SUCCESS
            } else {
                println!("FAIL arena ok={ok} wiped={wiped}");
                ExitCode::from(2)
            }
        }
        _ => {
            eprintln!(
                "usage: rout-kernel-probe abi|landlock-only|seccomp-only|seccomp-kill|mail|activate|arena"
            );
            ExitCode::from(2)
        }
    }
}
