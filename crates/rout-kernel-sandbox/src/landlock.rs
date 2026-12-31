//! Landlock LSM rulesets (kernel >= 5.13, ABI negotiated at
//! runtime).
//!
//! Zero-disk means the ruleset handles every filesystem access
//! right the running kernel knows and grants almost none of
//! them back: with no path rules at all, openat() for read,
//! write or execute under /tmp, /etc, anywhere, fails with
//! EACCES in the kernel, before any filesystem code runs.
//! Already-open descriptors are unaffected, which is exactly
//! the daemon shape we want: open config/certs/listen socket
//! first, then restrict, then parse hostile input.
//!
//! ABI negotiation is fail-closed and explicit:
//! - ABI query returns ENOSYS/EOPNOTSUPP -> BLOCKED error, the
//!   caller must refuse to run (never silently unsandboxed).
//! - Handled-access masks grow with the ABI (REFER v2,
//!   TRUNCATE v3, TCP bind/connect v4, IOCTL_DEV v5, scope
//!   v6). Claiming a right the kernel does not know would make
//!   ruleset creation fail with EINVAL; omitting a known right
//!   would leave it unrestricted. So the mask is built from
//!   the negotiated ABI, and the ABI is reported to the caller
//!   for the startup log / CI proof.

#![deny(unsafe_code)]

use crate::sys::{close_fd, errno, nr, syscall3, syscall6};

// landlock_create_ruleset flags.
const LANDLOCK_CREATE_RULESET_VERSION: i64 = 1;
// Rule types.
const LANDLOCK_RULE_PATH_BENEATH: i64 = 1;
const LANDLOCK_RULE_NET_PORT: i64 = 2;

// Filesystem access rights (linux/landlock.h).
pub mod fs {
    pub const EXECUTE: u64 = 1 << 0;
    pub const WRITE_FILE: u64 = 1 << 1;
    pub const READ_FILE: u64 = 1 << 2;
    pub const READ_DIR: u64 = 1 << 3;
    pub const REMOVE_DIR: u64 = 1 << 4;
    pub const REMOVE_FILE: u64 = 1 << 5;
    pub const MAKE_CHAR: u64 = 1 << 6;
    pub const MAKE_DIR: u64 = 1 << 7;
    pub const MAKE_REG: u64 = 1 << 8;
    pub const MAKE_SOCK: u64 = 1 << 9;
    pub const MAKE_FIFO: u64 = 1 << 10;
    pub const MAKE_BLOCK: u64 = 1 << 11;
    pub const MAKE_SYM: u64 = 1 << 12;
    pub const REFER: u64 = 1 << 13; // ABI 2
    pub const TRUNCATE: u64 = 1 << 14; // ABI 3
    pub const IOCTL_DEV: u64 = 1 << 15; // ABI 5
    /// Read-only view of a directory tree: list + read files.
    /// Never EXECUTE, never WRITE_FILE: a compromised parser
    /// that can read its config still cannot drop or run code.
    pub const READ_ONLY: u64 = READ_FILE | READ_DIR;
}

// Network access rights (ABI 4).
pub mod net {
    pub const BIND_TCP: u64 = 1 << 0;
    pub const CONNECT_TCP: u64 = 1 << 1;
}

// Scope rights (ABI 6): abstract unix sockets and signals to
// processes outside the domain.
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

#[repr(C)]
#[derive(Default)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
    _pad: u32,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// What the ruleset grants back. Everything not listed here is
/// denied. For the zero-disk profiles both path lists are
/// empty; the type exists so a future read-only config tree is
/// an explicit, reviewed grant, not a default.
#[derive(Clone, Debug, Default)]
pub struct Grants {
    /// (path, access mask) read grants. Write grants are not
    /// representable on purpose: zero-disk is the product
    /// invariant, and a type that cannot express WRITE_FILE
    /// cannot accidentally grant it. Callers needing a writable
    /// spool must change this type in review, not at runtime.
    pub read_paths: Vec<(String, u64)>,
    /// TCP ports the process may bind (ABI >= 4). Empty =
    /// bind denied on ABI >= 4 kernels. On older kernels
    /// Landlock cannot restrict bind at all; the seccomp
    /// profile and systemd IPAddress* rules carry that leg,
    /// and the report says so.
    pub bind_ports: Vec<u16>,
    /// TCP ports the process may connect to (ABI >= 4).
    pub connect_ports: Vec<u16>,
    /// Restrict abstract unix sockets + outbound signals
    /// (ABI >= 6).
    pub restrict_scope: bool,
}

fn handled_fs(abi: i64) -> u64 {
    let mut m = (1u64 << 13) - 1; // ABI 1: bits 0..=12
    if abi >= 2 {
        m |= fs::REFER;
    }
    if abi >= 3 {
        m |= fs::TRUNCATE;
    }
    if abi >= 5 {
        m |= fs::IOCTL_DEV;
    }
    m
}

/// Query the Landlock ABI version. Err(ENOSYS/EOPNOTSUPP)
/// means the kernel or LSM stack cannot enforce Landlock:
/// BLOCKED, never a silent pass.
pub fn abi_version() -> Result<i64, i32> {
    // SAFETY: NULL attr + VERSION flag is the documented ABI
    // query; no user pointer is dereferenced.
    #[allow(unsafe_code)]
    unsafe {
        syscall3(
            nr::LANDLOCK_CREATE_RULESET,
            0,
            0,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    }
}

/// Build and enforce a ruleset. Caller must have set
/// PR_SET_NO_NEW_PRIVS first (landlock_restrict_self requires
/// it for unprivileged processes). Returns the negotiated ABI.
pub fn restrict(grants: &Grants) -> Result<i64, i32> {
    // Refuse write-ish grants at the type boundary too: even
    // if a caller passes a mask with WRITE_FILE in read_paths,
    // fail closed instead of granting it.
    for (_, mask) in &grants.read_paths {
        if mask & !(fs::READ_FILE | fs::READ_DIR) != 0 {
            return Err(errno::EINVAL);
        }
    }
    let abi = abi_version()?;
    if abi < 1 {
        return Err(errno::EOPNOTSUPP);
    }
    let mut attr = RulesetAttr {
        handled_access_fs: handled_fs(abi),
        handled_access_net: 0,
        scoped: 0,
    };
    if abi >= 4 {
        attr.handled_access_net = net::BIND_TCP | net::CONNECT_TCP;
    }
    if abi >= 6 && grants.restrict_scope {
        attr.scoped = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL;
    }
    // SAFETY: attr is a live, correctly laid out
    // landlock_ruleset_attr; size is its exact size. Kernels
    // older than ABI 6 accept the trailing zero field via
    // copy_struct_from_user semantics.
    #[allow(unsafe_code)]
    let ruleset_fd = unsafe {
        syscall3(
            nr::LANDLOCK_CREATE_RULESET,
            &attr as *const RulesetAttr as i64,
            core::mem::size_of::<RulesetAttr>() as i64,
            0,
        )
    }? as i32;

    let result = add_rules_and_restrict(ruleset_fd, abi, grants);
    let _ = close_fd(ruleset_fd);
    result.map(|()| abi)
}

fn add_rules_and_restrict(ruleset_fd: i32, abi: i64, grants: &Grants) -> Result<(), i32> {
    for (path, mask) in &grants.read_paths {
        let fd = open_path(path)?;
        let rule = PathBeneathAttr {
            allowed_access: *mask,
            parent_fd: fd,
            _pad: 0,
        };
        // SAFETY: rule is live and correctly laid out; fd is an
        // O_PATH descriptor for the granted tree.
        #[allow(unsafe_code)]
        let r = unsafe {
            syscall6(
                nr::LANDLOCK_ADD_RULE,
                ruleset_fd as i64,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const PathBeneathAttr as i64,
                0,
                0,
                0,
            )
        };
        let _ = close_fd(fd);
        r?;
    }
    if abi >= 4 {
        for (ports, access) in [
            (&grants.bind_ports, net::BIND_TCP),
            (&grants.connect_ports, net::CONNECT_TCP),
        ] {
            for port in ports {
                let rule = NetPortAttr {
                    allowed_access: access,
                    port: *port as u64,
                };
                // SAFETY: rule is live and correctly laid out.
                #[allow(unsafe_code)]
                unsafe {
                    syscall6(
                        nr::LANDLOCK_ADD_RULE,
                        ruleset_fd as i64,
                        LANDLOCK_RULE_NET_PORT,
                        &rule as *const NetPortAttr as i64,
                        0,
                        0,
                        0,
                    )
                }?;
            }
        }
    }
    // SAFETY: scalar arguments only; flags=0.
    #[allow(unsafe_code)]
    unsafe { syscall3(nr::LANDLOCK_RESTRICT_SELF, ruleset_fd as i64, 0, 0) }?;
    Ok(())
}

/// O_PATH | O_CLOEXEC open for a Landlock parent descriptor.
/// O_PATH never grants read/write by itself.
fn open_path(path: &str) -> Result<i32, i32> {
    const AT_FDCWD: i64 = -100;
    const O_PATH: i64 = 0o10000000;
    const O_CLOEXEC: i64 = 0o2000000;
    let mut buf = Vec::with_capacity(path.len() + 1);
    buf.extend_from_slice(path.as_bytes());
    buf.push(0);
    // SAFETY: buf is a live NUL-terminated path.
    #[allow(unsafe_code)]
    let fd = unsafe {
        syscall6(
            nr::OPENAT,
            AT_FDCWD,
            buf.as_ptr() as i64,
            O_PATH | O_CLOEXEC,
            0,
            0,
            0,
        )
    }?;
    Ok(fd as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handled_mask_grows_with_abi() {
        assert_eq!(handled_fs(1), (1 << 13) - 1);
        assert!(handled_fs(2) & fs::REFER != 0);
        assert!(handled_fs(2) & fs::TRUNCATE == 0);
        assert!(handled_fs(3) & fs::TRUNCATE != 0);
        assert!(handled_fs(4) & fs::IOCTL_DEV == 0);
        assert!(handled_fs(5) & fs::IOCTL_DEV != 0);
        assert!(handled_fs(8) & fs::IOCTL_DEV != 0);
    }

    #[test]
    fn write_grant_is_refused() {
        let g = Grants {
            read_paths: vec![("/tmp".to_string(), fs::WRITE_FILE)],
            ..Grants::default()
        };
        assert_eq!(restrict(&g), Err(errno::EINVAL));
    }
}
