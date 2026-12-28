//! Seccomp socket-deny for `rout-activate` (feature `activate`).
//!
//! Installed as the very first action of the binary, before any
//! argument or file is parsed: every socket-family syscall
//! (socket, connect, accept/accept4, bind, listen, send*/recv*,
//! shutdown, getsock*/setsock*, socketpair) returns EPERM, and
//! `PR_SET_NO_NEW_PRIVS` is set by the filter installer. All
//! other syscalls stay allowed (this is a network deny, not a
//! full syscall allowlist -- that is a later, separate gate).
//! Own code stays `#![forbid(unsafe_code)]`: the BPF program is
//! built and installed through `seccompiler` (Tier 0 audited,
//! no `json` feature, so no serde in this graph) and syscall
//! numbers come from `libc` constants only.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};

use crate::{refuse, Refused};

/// Socket-family syscalls denied with EPERM. Kept as data so the
/// unit test can assert the set is complete and duplicate-free
/// without installing a filter in the test process.
pub fn denied_socket_syscalls() -> Vec<i64> {
    vec![
        libc::SYS_socket,
        libc::SYS_connect,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_shutdown,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_socketpair,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_sendmmsg,
        libc::SYS_recvmmsg,
    ]
}

/// Install the socket-deny filter. Fail-closed: any error refuses
/// and the caller must not proceed to parse or activate.
pub fn deny_sockets() -> Result<(), Refused> {
    let rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = denied_socket_syscalls()
        .into_iter()
        .map(|syscall| (syscall, Vec::new()))
        .collect();
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH
            .try_into()
            .map_err(|_| refuse("seccomp: unsupported architecture"))?,
    )
    .map_err(|_| refuse("seccomp: filter build failed"))?
    .try_into()
    .map_err(|_| refuse("seccomp: filter compile failed"))?;
    seccompiler::apply_filter(&filter).map_err(|_| refuse("seccomp: filter install failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denied_set_is_complete_and_unique() {
        let denied = denied_socket_syscalls();
        let mut sorted = denied.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(denied.len(), sorted.len(), "no duplicate syscalls");
        for required in [
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_accept4,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_sendmsg,
            libc::SYS_recvmsg,
        ] {
            assert!(denied.contains(&required));
        }
        // Filesystem syscalls activation needs must NOT be denied.
        for allowed in [libc::SYS_openat, libc::SYS_read, libc::SYS_write] {
            assert!(!denied.contains(&allowed));
        }
    }
}
