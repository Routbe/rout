//! Fd-relative filesystem primitives: every path resolution after
//! the operator-supplied root goes through `openat` with
//! `O_NOFOLLOW` (and `O_DIRECTORY` for directories), so a symlink
//! swapped into any component refuses instead of redirecting the
//! write. Durability is explicit: file fsync, then directory
//! fsync, at every step that must survive a crash. Own code is
//! `forbid(unsafe_code)`; rustix provides the safe syscall wrappers.
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags, RenameFlags};
use sha2::{Digest, Sha256};

use crate::{check_path, hex, refuse, Refused};

pub(crate) fn io_refuse(_: impl std::fmt::Debug) -> Refused {
    // Static reason only: OS error strings can contain paths.
    refuse("filesystem operation failed")
}

fn mode(raw: u32) -> Mode {
    Mode::from_raw_mode(raw)
}

/// Open an operator-supplied root directory. The root itself may be
/// reached through symlinks (operator choice, e.g. /var/lib/...);
/// everything below it is resolved fd-relative with O_NOFOLLOW.
pub fn open_root(path: &Path) -> Result<OwnedFd, Refused> {
    let file = File::open(path).map_err(io_refuse)?;
    let fd: OwnedFd = file.into();
    let stat = rustix::fs::fstat(&fd).map_err(io_refuse)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Directory {
        return Err(refuse("root is not a directory"));
    }
    Ok(fd)
}

/// Create-or-open a single directory component below `parent`
/// (mkdirat, then openat O_NOFOLLOW|O_DIRECTORY). An existing
/// symlink or file at that name refuses.
pub fn ensure_dir(parent: &OwnedFd, name: &str) -> Result<OwnedFd, Refused> {
    check_component(name)?;
    match rustix::fs::mkdirat(parent, name, mode(0o700)) {
        Ok(()) => fsync_dir(parent)?,
        Err(e) if e == rustix::io::Errno::EXIST => {}
        Err(e) => return Err(io_refuse(e)),
    }
    open_dir(parent, name)
}

pub fn open_dir(parent: &OwnedFd, name: &str) -> Result<OwnedFd, Refused> {
    check_component(name)?;
    rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode(0),
    )
    .map_err(io_refuse)
}

/// Open (creating if needed) each component of a relative
/// directory path below `root`, fd by fd.
pub fn ensure_dir_path(root: &OwnedFd, rel: &str) -> Result<OwnedFd, Refused> {
    check_path(rel)?;
    let mut current = dup_fd(root)?;
    for component in rel.split('/') {
        current = ensure_dir(&current, component)?;
    }
    Ok(current)
}

pub fn dup_fd(fd: &OwnedFd) -> Result<OwnedFd, Refused> {
    rustix::io::dup(fd).map_err(io_refuse)
}

pub fn check_component(name: &str) -> Result<(), Refused> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(|c| c.is_control())
        || name.len() > 255
    {
        return Err(refuse("unsafe path component"));
    }
    Ok(())
}

pub fn fsync_dir(fd: &OwnedFd) -> Result<(), Refused> {
    rustix::fs::fsync(fd).map_err(io_refuse)
}

/// Create a new file below `dir` with O_EXCL|O_NOFOLLOW, write all
/// bytes, fsync the file, fsync the directory. Refuses if the name
/// already exists in any form (file, symlink, directory).
pub fn create_file_excl(
    dir: &OwnedFd,
    name: &str,
    data: &[u8],
    raw_mode: u32,
) -> Result<(), Refused> {
    check_component(name)?;
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode(raw_mode),
    )
    .map_err(io_refuse)?;
    write_fsync(&fd, data)?;
    fsync_dir(dir)
}

pub fn write_fsync(fd: &OwnedFd, data: &[u8]) -> Result<(), Refused> {
    let mut file = File::from(dup_fd(fd)?);
    file.write_all(data).map_err(io_refuse)?;
    rustix::fs::fsync(fd).map_err(io_refuse)
}

/// Read a regular file below `dir` (O_NOFOLLOW), capped. A symlink,
/// directory, fifo or oversized file refuses.
pub fn read_file_capped(dir: &OwnedFd, name: &str, cap: usize) -> Result<Vec<u8>, Refused> {
    check_component(name)?;
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        mode(0),
    )
    .map_err(io_refuse)?;
    read_fd_capped(&fd, cap)
}

pub fn read_fd_capped(fd: &OwnedFd, cap: usize) -> Result<Vec<u8>, Refused> {
    let stat = rustix::fs::fstat(fd).map_err(io_refuse)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(refuse("not a regular file"));
    }
    if stat.st_size < 0 || stat.st_size as u64 > cap as u64 {
        return Err(refuse("file too large"));
    }
    let mut buf = Vec::with_capacity(stat.st_size as usize);
    File::from(dup_fd(fd)?)
        .take((cap + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(io_refuse)?;
    if buf.len() > cap {
        return Err(refuse("file too large"));
    }
    Ok(buf)
}

/// SHA-256 of a regular file below `dir`, streamed through the fd
/// (never re-opened by path), capped.
pub fn hash_file_capped(dir: &OwnedFd, name: &str, cap: u64) -> Result<([u8; 32], u64), Refused> {
    check_component(name)?;
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        mode(0),
    )
    .map_err(io_refuse)?;
    hash_fd_capped(&fd, cap)
}

pub fn hash_fd_capped(fd: &OwnedFd, cap: u64) -> Result<([u8; 32], u64), Refused> {
    let stat = rustix::fs::fstat(fd).map_err(io_refuse)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(refuse("not a regular file"));
    }
    let mut file = File::from(dup_fd(fd)?);
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut chunk).map_err(io_refuse)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or(refuse("file too large"))?;
        if total > cap {
            return Err(refuse("file too large"));
        }
        hasher.update(&chunk[..n]);
    }
    Ok((hasher.finalize().into(), total))
}

pub fn exists(dir: &OwnedFd, name: &str) -> Result<bool, Refused> {
    check_component(name)?;
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(e) if e == rustix::io::Errno::NOENT => Ok(false),
        Err(e) => Err(io_refuse(e)),
    }
}

/// renameat within one directory fd. With `no_replace`, uses
/// RENAME_NOREPLACE so an existing destination refuses instead of
/// being silently overwritten. Directory fsync after.
pub fn rename_in_dir(dir: &OwnedFd, from: &str, to: &str, no_replace: bool) -> Result<(), Refused> {
    check_component(from)?;
    check_component(to)?;
    if no_replace {
        rustix::fs::renameat_with(dir, from, dir, to, RenameFlags::NOREPLACE).map_err(io_refuse)?;
    } else {
        rustix::fs::renameat(dir, from, dir, to).map_err(io_refuse)?;
    }
    fsync_dir(dir)
}

/// Atomically point symlink `name` in `dir` at `target`:
/// symlinkat to a unique temp name (O_EXCL semantics), renameat
/// over `name`, fsync the directory. Readers see the old or the
/// new target, never a missing or partial link. Refuses when
/// `name` exists and is not a symlink (never clobbers a real
/// file/directory an operator placed there).
pub fn flip_symlink(dir: &OwnedFd, name: &str, target: &str, nonce: &str) -> Result<(), Refused> {
    check_component(name)?;
    check_path(target)?;
    check_component(nonce)?;
    if let Ok(stat) = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Symlink {
            return Err(refuse("activation link exists and is not a symlink"));
        }
    }
    let tmp = format!(".{name}.tmp-{nonce}");
    check_component(&tmp)?;
    rustix::fs::symlinkat(target, dir, &tmp).map_err(io_refuse)?;
    // renameat over the old symlink is the atomic flip. On failure
    // remove the temp link so a retry is not blocked by our debris.
    if let Err(e) = rustix::fs::renameat(dir, &tmp, dir, name) {
        let _ = rustix::fs::unlinkat(dir, &tmp, AtFlags::empty());
        return Err(io_refuse(e));
    }
    fsync_dir(dir)
}

/// Read a symlink target below `dir`; refuses non-symlinks and
/// targets that are not safe relative paths.
pub fn read_symlink(dir: &OwnedFd, name: &str) -> Result<Option<String>, Refused> {
    check_component(name)?;
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(e) if e == rustix::io::Errno::NOENT => return Ok(None),
        Err(e) => return Err(io_refuse(e)),
        Ok(stat) => {
            if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Symlink {
                return Err(refuse("activation link is not a symlink"));
            }
        }
    }
    let target = rustix::fs::readlinkat(dir, name, Vec::new()).map_err(io_refuse)?;
    let target = target
        .to_str()
        .map_err(|_| refuse("symlink target is not utf8"))?
        .to_string();
    check_path(&target)?;
    Ok(Some(target))
}

pub fn unlink_in_dir(dir: &OwnedFd, name: &str) -> Result<(), Refused> {
    check_component(name)?;
    rustix::fs::unlinkat(dir, name, AtFlags::empty()).map_err(io_refuse)?;
    fsync_dir(dir)
}

/// Exclusive advisory lock on a lock file below `dir`
/// (create 0600 if needed, O_NOFOLLOW, flock LOCK_EX). Held until
/// the returned fd drops. Serializes state read-check-write
/// across processes; the kernel releases it on crash.
pub fn lock_file(dir: &OwnedFd, name: &str) -> Result<OwnedFd, Refused> {
    check_component(name)?;
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode(0o600),
    )
    .map_err(io_refuse)?;
    let stat = rustix::fs::fstat(&fd).map_err(io_refuse)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(refuse("lock is not a regular file"));
    }
    rustix::fs::flock(&fd, FlockOperation::LockExclusive).map_err(io_refuse)?;
    Ok(fd)
}

/// Write `data` to `name` in `dir` atomically: temp file O_EXCL
/// (unique nonce), fsync, renameat over `name`, fsync directory.
/// A crash leaves the old or the new contents, never a torn file.
pub fn write_atomic(dir: &OwnedFd, name: &str, data: &[u8], nonce: &str) -> Result<(), Refused> {
    check_component(name)?;
    check_component(nonce)?;
    let tmp = format!(".{name}.tmp-{nonce}");
    create_file_excl(dir, &tmp, data, 0o600)?;
    if let Err(e) = rename_in_dir(dir, &tmp, name, false) {
        let _ = rustix::fs::unlinkat(dir, &tmp, AtFlags::empty());
        return Err(e);
    }
    Ok(())
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Nonce from pid + monotonic-ish clock for temp names. Temp names
/// are O_EXCL-created, so a collision refuses rather than
/// overwriting; the nonce only needs to be practically unique.
pub fn nonce() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{now}", std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> (std::path::PathBuf, OwnedFd) {
        let dir = std::env::temp_dir().join(format!(
            "rout-pull-fd-{tag}-{}-{}",
            std::process::id(),
            nonce()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let fd = open_root(&dir).expect("open root");
        (dir, fd)
    }

    #[test]
    fn symlink_component_refuses() {
        let (dir, root) = temp_root("symlink");
        std::fs::create_dir(dir.join("real")).expect("real");
        std::os::unix::fs::symlink("real", dir.join("link")).expect("symlink");
        assert!(open_dir(&root, "link").is_err());
        assert!(ensure_dir(&root, "link").is_err());
        assert!(read_file_capped(&root, "link", 10).is_err());
        // Symlink as file component also refuses.
        std::fs::write(dir.join("real/f"), b"x").expect("write");
        std::os::unix::fs::symlink("real/f", dir.join("flink")).expect("flink");
        assert!(read_file_capped(&root, "flink", 10).is_err());
        assert!(create_file_excl(&root, "flink", b"y", 0o600).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_and_flip() {
        let (dir, root) = temp_root("atomic");
        write_atomic(&root, "state.json", b"one", &nonce()).expect("write one");
        write_atomic(&root, "state.json", b"two", &nonce()).expect("write two");
        assert_eq!(
            read_file_capped(&root, "state.json", 100).expect("read"),
            b"two"
        );
        let gen = ensure_dir_path(&root, "generations/1").expect("gen dir");
        create_file_excl(&gen, "f", b"data", 0o644).expect("gen file");
        flip_symlink(&root, "current", "generations/1", &nonce()).expect("flip");
        assert_eq!(
            read_symlink(&root, "current").expect("readlink").as_deref(),
            Some("generations/1")
        );
        // Refuses to clobber a regular file with a symlink flip.
        create_file_excl(&root, "regular", b"x", 0o600).expect("regular");
        assert!(flip_symlink(&root, "regular", "generations/1", &nonce()).is_err());
        // NOREPLACE rename refuses an existing destination.
        create_file_excl(&root, "a", b"a", 0o600).expect("a");
        create_file_excl(&root, "b", b"b", 0o600).expect("b");
        assert!(rename_in_dir(&root, "a", "b", true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
