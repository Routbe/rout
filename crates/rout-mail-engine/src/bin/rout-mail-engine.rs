//! rout-mail-engine daemon entry point (draft, gen59 frozen).
//!
//! The engine library stays Sans-IO and
//! `#![forbid(unsafe_code)]`; this binary is the process
//! boundary where the kernel zero-disk sandbox goes on:
//!
//! 1. Parse argv (no file access yet).
//! 2. `rout_kernel_sandbox::apply(Profile::mail_engine())` —
//!    RLIMIT_CORE=0, dumpable=0, inherited fds closed except
//!    stdio + the systemd listen socket (fd 3), mlockall,
//!    NO_NEW_PRIVS, Landlock (no path grants, TCP bind/connect
//!    only on 25/465/587), seccomp-bpf allowlist. Any failure
//!    exits 2: the daemon never runs unsandboxed, and there
//!    is no flag or env var to skip this.
//! 3. Only then touch hostile input: one SMTP session over
//!    stdin/stdout in this draft (socket activation + accept
//!    loop is the production wiring step, gated on its own
//!    GO). DATA completion is refused with 451 in this draft
//!    because no upstream proxy is wired yet — said out loud,
//!    not faked.
//!
//! `--self-check` applies the full profile, drives a greeting
//! + EHLO through the real SmtpSession, attempts a /tmp write
//!   and an execve, and asserts the kernel refuses both.
//!
//! CI runs it as the mail-engine leg of the Track B gate.

#![deny(unsafe_code)]

use rout_kernel_sandbox::{apply, MlockPolicy, Profile};
use rout_mail_engine::smtp::{Event, Reply, SmtpSession};
use std::io::{Read, Write};
use std::process::ExitCode;

const MAX_MESSAGE: usize = 25 * 1024 * 1024;

fn harden() -> Result<rout_kernel_sandbox::Report, ExitCode> {
    let mut profile = Profile::mail_engine();
    // Production (systemd unit) sets this so mlockall failure
    // aborts startup; CI leaves it unset because runner
    // RLIMIT_MEMLOCK caps are outside our control, and the
    // report prints the honest mlockall outcome either way.
    if std::env::var_os("ROUT_REQUIRE_MLOCKALL").is_some() {
        profile.mlock = MlockPolicy::Require;
    }
    match apply(&profile) {
        Ok(report) => Ok(report),
        Err(e) => {
            eprintln!("rout-mail-engine: kernel sandbox refused: {e}; not starting");
            Err(ExitCode::from(2))
        }
    }
}

fn self_check() -> ExitCode {
    let report = match harden() {
        Ok(r) => r,
        Err(code) => return code,
    };
    println!("rout-mail-engine self-check sandbox {report}");
    // Real engine path under the sandbox: greeting + EHLO.
    let mut session = SmtpSession::new(MAX_MESSAGE);
    let greeting = session.greeting();
    if greeting.code != 220 {
        eprintln!("self-check FAIL greeting code {}", greeting.code);
        return ExitCode::from(2);
    }
    let events = session.feed(b"EHLO probe.routmail.eu\r\n");
    let ehlo_ok = events
        .iter()
        .any(|e| matches!(e, Event::Reply(r) if r.code == 250));
    if !ehlo_ok {
        eprintln!("self-check FAIL EHLO not answered 250");
        return ExitCode::from(2);
    }
    // Zero-disk assertions through the std API a compromised
    // parser would reach for: both must fail in the kernel.
    match std::fs::write("/tmp/rout-mail-engine-should-not-exist", b"x") {
        Ok(()) => {
            eprintln!("self-check FAIL /tmp write succeeded under sandbox");
            return ExitCode::from(2);
        }
        Err(e) => println!("self-check PASS tmp_write_refused kind={:?}", e.kind()),
    }
    match std::process::Command::new("/bin/false").status() {
        Ok(s) => {
            eprintln!("self-check FAIL exec succeeded under sandbox: {s}");
            return ExitCode::from(2);
        }
        Err(e) => println!("self-check PASS exec_refused kind={:?}", e.kind()),
    }
    println!("rout-mail-engine self-check PASS");
    ExitCode::SUCCESS
}

fn serve_stdio() -> ExitCode {
    let report = match harden() {
        Ok(r) => r,
        Err(code) => return code,
    };
    eprintln!("rout-mail-engine sandbox {report}");
    let mut session = SmtpSession::new(MAX_MESSAGE);
    let mut out = std::io::stdout().lock();
    if out.write_all(&session.greeting().render()).is_err() {
        return ExitCode::from(2);
    }
    let _ = out.flush();
    let mut stdin = std::io::stdin().lock();
    let mut buf = [0u8; 8192];
    loop {
        let n = match stdin.read(&mut buf) {
            Ok(0) => return ExitCode::SUCCESS,
            Ok(n) => n,
            Err(_) => return ExitCode::from(2),
        };
        for event in session.feed(&buf[..n]) {
            let reply: Reply = match event {
                Event::Reply(r) | Event::Close(r) => r,
                Event::Message { .. } => {
                    // No upstream wired in this draft: refuse
                    // honestly instead of pretending to proxy.
                    session.complete_data(Reply {
                        code: 451,
                        text: "4.3.0 upstream not wired in draft".to_string(),
                    })
                }
            };
            if out.write_all(&reply.render()).is_err() {
                return ExitCode::from(2);
            }
        }
        let _ = out.flush();
    }
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("--self-check") => self_check(),
        None => serve_stdio(),
        Some(other) => {
            eprintln!("usage: rout-mail-engine [--self-check] (got {other})");
            ExitCode::from(2)
        }
    }
}
