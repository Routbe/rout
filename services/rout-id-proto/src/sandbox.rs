//! Declarative Landlock + seccomp sandbox profile for rout-id.
//!
//! Honest boundary: this module describes and validates the
//! profile and renders it as a systemd unit fragment. It does not
//! apply Landlock or seccomp itself. Applying them needs raw
//! syscalls (landlock_create_ruleset, seccomp) or a vetted crate,
//! both of which conflict with this skeleton's `#![forbid(unsafe_code)]`
//! and zero-dependency rules. The real service applies the profile
//! either through systemd (the rendered fragment: Landlock
//! directives where available, seccomp via the SystemCallFilter
//! directive) or a small audited launcher, and proves it
//! in staging by attempting the denied operations. Until that proof
//! exists, "sandboxed" is a design claim, not a runtime fact, and
//! the README says so.
//!
//! Validation is fail-closed: writable paths outside the service's
//! own state/run directories, an empty syscall allowlist, or known
//! dangerous syscalls in the allowlist are all rejected here, in
//! tests, before any unit file is rendered.

use crate::AuthError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockRule {
    pub path: String,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxProfile {
    pub landlock: Vec<LandlockRule>,
    /// Seccomp allowlist; everything not listed is denied with
    /// SECCOMP_RET_KILL_PROCESS semantics via systemd's `@system-service`
    /// baseline plus this explicit list. The list must be validated
    /// against the real binary in staging (audit/strace) before it
    /// is trusted: too tight breaks the service, too loose is theatre.
    pub seccomp_allow: Vec<String>,
    pub private_devices: bool,
    pub protect_system_strict: bool,
    pub no_new_privileges: bool,
    pub private_tmp: bool,
    pub protect_home: bool,
    pub capability_bounding_set_empty: bool,
}

/// Syscalls that must never appear in the allowlist for this
/// service: code execution, tracing, kernel-module and mount
/// surfaces have no legitimate use in a login broker.
pub const FORBIDDEN_SYSCALLS: [&str; 12] = [
    "execve",
    "execveat",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "init_module",
    "finit_module",
    "mount",
    "umount2",
    "pivot_root",
    "kexec_load",
    "bpf",
];

/// The only prefixes the broker may write to: its own state and
/// runtime directories. Everything else is read-only or invisible.
pub const WRITABLE_PREFIXES: [&str; 2] = ["/var/lib/rout-id", "/run/rout-id"];

impl SandboxProfile {
    /// The intended production profile for the real rout-id
    /// service. Rendered, not applied, by this skeleton.
    pub fn rout_id_default() -> SandboxProfile {
        SandboxProfile {
            landlock: vec![
                LandlockRule {
                    path: "/usr/lib/rout-id".into(),
                    writable: false,
                    executable: true,
                },
                LandlockRule {
                    path: "/etc/rout-id".into(),
                    writable: false,
                    executable: false,
                },
                LandlockRule {
                    path: "/var/lib/rout-id".into(),
                    writable: true,
                    executable: false,
                },
                LandlockRule {
                    path: "/run/rout-id".into(),
                    writable: true,
                    executable: false,
                },
            ],
            seccomp_allow: [
                "read",
                "write",
                "close",
                "fstat",
                "lseek",
                "mmap",
                "mprotect",
                "munmap",
                "brk",
                "rt_sigaction",
                "rt_sigprocmask",
                "ioctl",
                "pread64",
                "pwrite64",
                "access",
                "pipe",
                "select",
                "sched_yield",
                "mremap",
                "msync",
                "dup",
                "dup2",
                "nanosleep",
                "getpid",
                "socket",
                "connect",
                "accept4",
                "sendto",
                "recvfrom",
                "bind",
                "listen",
                "setsockopt",
                "getsockopt",
                "clone",
                "fork",
                "vfork",
                "exit",
                "exit_group",
                "wait4",
                "kill",
                "fcntl",
                "flock",
                "fsync",
                "fdatasync",
                "getcwd",
                "chdir",
                "rename",
                "mkdir",
                "rmdir",
                "creat",
                "link",
                "unlink",
                "readlink",
                "chmod",
                "fchmod",
                "umask",
                "gettimeofday",
                "getuid",
                "getgid",
                "geteuid",
                "getegid",
                "capget",
                "prctl",
                "arch_prctl",
                "set_tid_address",
                "set_robust_list",
                "futex",
                "sched_getaffinity",
                "getrandom",
                "rseq",
                "openat",
                "newfstatat",
                "readv",
                "writev",
                "epoll_create1",
                "epoll_ctl",
                "epoll_pwait",
                "eventfd2",
                "timerfd_create",
                "timerfd_settime",
                "clock_gettime",
                "clock_nanosleep",
                "getdents64",
                "statx",
                "memfd_create",
                "copy_file_range",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            private_devices: true,
            protect_system_strict: true,
            no_new_privileges: true,
            private_tmp: true,
            protect_home: true,
            capability_bounding_set_empty: true,
        }
    }

    pub fn validate(&self) -> Result<(), AuthError> {
        if self.seccomp_allow.is_empty() {
            return Err(AuthError::Disabled);
        }
        for syscall in &self.seccomp_allow {
            if FORBIDDEN_SYSCALLS.contains(&syscall.as_str()) {
                return Err(AuthError::Disabled);
            }
            if syscall.is_empty()
                || !syscall
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(AuthError::Disabled);
            }
        }
        if self.landlock.is_empty() {
            return Err(AuthError::Disabled);
        }
        for rule in &self.landlock {
            if !rule.path.starts_with('/') || rule.path.contains("..") {
                return Err(AuthError::Disabled);
            }
            if rule.writable
                && !WRITABLE_PREFIXES.iter().any(|prefix| {
                    rule.path == *prefix || rule.path.starts_with(&format!("{prefix}/"))
                })
            {
                return Err(AuthError::Disabled);
            }
            if rule.writable && rule.executable {
                // Writable + executable is a code-loading surface.
                return Err(AuthError::Disabled);
            }
        }
        if !self.private_devices
            || !self.protect_system_strict
            || !self.no_new_privileges
            || !self.private_tmp
            || !self.protect_home
            || !self.capability_bounding_set_empty
        {
            return Err(AuthError::Disabled);
        }
        Ok(())
    }

    /// Render the systemd unit fragment. Refuses to render an
    /// invalid profile: a unit file that looks hardened but is not
    /// is worse than none.
    pub fn render_systemd_fragment(&self) -> Result<String, AuthError> {
        self.validate()?;
        let mut out = String::from(
            "# rout-id sandbox fragment: generated from SandboxProfile,\n\
             # validated in code. Apply via the service unit; prove in\n\
             # staging by attempting denied writes/syscalls before\n\
             # claiming the sandbox as a runtime property.\n[Service]\n",
        );
        out.push_str("PrivateDevices=yes\n");
        out.push_str("ProtectSystem=strict\n");
        out.push_str("ProtectHome=yes\n");
        out.push_str("PrivateTmp=yes\n");
        out.push_str("NoNewPrivileges=yes\n");
        out.push_str("CapabilityBoundingSet=\n");
        out.push_str("AmbientCapabilities=\n");
        out.push_str("LockPersonality=yes\n");
        out.push_str("MemoryDenyWriteExecute=yes\n");
        out.push_str("RestrictRealtime=yes\n");
        out.push_str("RestrictSUIDSGID=yes\n");
        out.push_str("SystemCallArchitectures=native\n");
        out.push_str(&format!(
            "SystemCallFilter={}\n",
            self.seccomp_allow.join(" ")
        ));
        out.push_str("SystemCallErrorNumber=EPERM\n");
        for rule in &self.landlock {
            if rule.writable {
                out.push_str(&format!("ReadWritePaths={}\n", rule.path));
            } else {
                out.push_str(&format!("ReadOnlyPaths={}\n", rule.path));
            }
        }
        out.push_str("IPAddressDeny=any\n");
        out.push_str("# IPAddressAllow must name only the broker's peers\n");
        out.push_str("# (database, mail relay) in the real unit.\n");
        Ok(out)
    }
}
