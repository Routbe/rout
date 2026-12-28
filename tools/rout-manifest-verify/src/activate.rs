//! Atomic fd-based activation of a verified manifest's files.
//!
//! Layout under the operator-supplied root:
//! ```text
//! generations/<generation>/...files...
//! generations/<generation>/.rout-manifest-digest
//! current -> generations/<generation>
//! ```
//! Every step is fd-relative (`openat`, `O_NOFOLLOW`):
//! 1. Stage into `generations/.staging-<generation>-<nonce>`
//!    (mkdirat, must not pre-exist), creating subdirectories
//!    component by component. Each file is written O_EXCL, its
//!    SHA-256 must equal the manifest digest, then fsync(file).
//!    Directories are fsynced bottom-up.
//! 2. `renameat` staging -> `generations/<generation>` with
//!    RENAME_NOREPLACE (an existing generation is never
//!    overwritten), fsync `generations/`.
//! 3. Flip `current` via symlinkat(temp) + renameat + fsync(root):
//!    readers see the old or new generation, never a partial tree.
//!
//! Refusals: generation not greater than the currently activated
//! one (replay is handled by the caller as an exact-digest no-op
//! before reaching here), digest mismatch, symlink anywhere in a
//! staged path, extra/missing files in a local staging source.
//! A failed activation leaves `current` untouched; staging debris
//! is left for operator inspection rather than silently deleted
//! (it is named, bounded, and never linked from `current`).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;

use crate::fd;
use crate::store::{AppliedState, CheckOutcome, StateStore};
use crate::{
    check_path, hex, refuse, verify_manifest, Refused, VerifiedManifest, MAX_MANIFEST_BYTES,
};

pub const MAX_FILE_BYTES: u64 = 64 << 20;
pub const DIGEST_FILE: &str = ".rout-manifest-digest";

/// Currently activated generation + manifest digest, if any.
/// Refuses a malformed `current` link or missing digest file
/// rather than guessing (guessing genesis would allow rollback).
pub fn current(root: &OwnedFd) -> Result<Option<(u64, String)>, Refused> {
    let Some(target) = fd::read_symlink(root, "current")? else {
        return Ok(None);
    };
    let generation = parse_generation_target(&target)?;
    let generations = fd::open_dir(root, "generations")?;
    let gen_dir = fd::open_dir(&generations, &generation.to_string())?;
    let digest = fd::read_file_capped(&gen_dir, DIGEST_FILE, 128)?;
    let digest = String::from_utf8(digest).map_err(|_| refuse("activated digest is corrupt"))?;
    let digest = digest.trim().to_string();
    if !crate::is_sha256_hex(&digest) {
        return Err(refuse("activated digest is corrupt"));
    }
    Ok(Some((generation, digest)))
}

fn parse_generation_target(target: &str) -> Result<u64, Refused> {
    let rest = target
        .strip_prefix("generations/")
        .ok_or(refuse("activation link target is malformed"))?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(refuse("activation link target is malformed"));
    }
    let generation: u64 = rest
        .parse()
        .map_err(|_| refuse("activation link target is malformed"))?;
    if generation < 1 || rest != generation.to_string() {
        return Err(refuse("activation link target is malformed"));
    }
    Ok(generation)
}

/// Activate already-fetched file contents (path -> bytes) for a
/// verified manifest. Every manifest file must be present with an
/// exact digest match; extra files refuse.
pub fn activate_bytes(
    root: &OwnedFd,
    manifest: &VerifiedManifest,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), Refused> {
    if files.len() != manifest.files.len() {
        return Err(refuse("staged file set does not match manifest"));
    }
    for (path, digest) in &manifest.files {
        let data = files
            .get(path)
            .ok_or(refuse("staged file set does not match manifest"))?;
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(refuse("staged file too large"));
        }
        let expected = digest
            .strip_prefix("sha256:")
            .ok_or(refuse("bad file digest"))?;
        if fd::sha256_hex(data) != expected {
            return Err(refuse("staged file digest mismatch"));
        }
    }
    let staging = begin_staging(root, manifest)?;
    for (path, data) in files {
        write_staged(&staging.fd, path, data)?;
    }
    finish_staging(root, manifest, &staging)
}

/// Activate from a local staging directory (fd-relative read,
/// O_NOFOLLOW per component). The source must contain exactly the
/// manifest files; digest verification happens on the bytes read
/// through the fd, and the staged copy is re-hashed after writing.
pub fn activate_dir(
    root: &OwnedFd,
    manifest: &VerifiedManifest,
    source: &OwnedFd,
) -> Result<(), Refused> {
    let staging = begin_staging(root, manifest)?;
    for (path, digest) in &manifest.files {
        check_path(path)?;
        let (parent_rel, name) = split_parent(path);
        let parent = match parent_rel {
            Some(rel) => open_dir_path(source, rel)?,
            None => fd::dup_fd(source)?,
        };
        let data = fd::read_file_capped(&parent, name, MAX_FILE_BYTES as usize)?;
        let expected = digest
            .strip_prefix("sha256:")
            .ok_or(refuse("bad file digest"))?;
        if fd::sha256_hex(&data) != expected {
            return Err(refuse("staged file digest mismatch"));
        }
        write_staged(&staging.fd, path, &data)?;
    }
    finish_staging(root, manifest, &staging)
}

fn split_parent(path: &str) -> (Option<&str>, &str) {
    match path.rsplit_once('/') {
        Some((parent, name)) => (Some(parent), name),
        None => (None, path),
    }
}

fn open_dir_path(root: &OwnedFd, rel: &str) -> Result<OwnedFd, Refused> {
    check_path(rel)?;
    let mut current = fd::dup_fd(root)?;
    for component in rel.split('/') {
        current = fd::open_dir(&current, component)?;
    }
    Ok(current)
}

struct Staging {
    fd: OwnedFd,
    name: String,
}

fn begin_staging(root: &OwnedFd, manifest: &VerifiedManifest) -> Result<Staging, Refused> {
    if let Some((current_generation, _)) = current(root)? {
        if manifest.generation <= current_generation {
            return Err(refuse("generation rollback refused"));
        }
    }
    let generations = fd::ensure_dir(root, "generations")?;
    if fd::exists(&generations, &manifest.generation.to_string())? {
        return Err(refuse("generation already exists"));
    }
    let staging_name = format!(".staging-{}-{}", manifest.generation, fd::nonce());
    let fd = fd::ensure_dir(&generations, &staging_name)?;
    Ok(Staging {
        fd,
        name: staging_name,
    })
}

fn write_staged(staging: &OwnedFd, path: &str, data: &[u8]) -> Result<(), Refused> {
    check_path(path)?;
    let (parent_rel, name) = split_parent(path);
    let parent = match parent_rel {
        Some(rel) => fd::ensure_dir_path(staging, rel)?,
        None => fd::dup_fd(staging)?,
    };
    fd::create_file_excl(&parent, name, data, 0o644)?;
    // Re-hash through the fd: what is on disk, not what we meant
    // to write, is what activation will link to.
    let (digest, size) = fd::hash_file_capped(&parent, name, MAX_FILE_BYTES)?;
    if size != data.len() as u64 || hex(&digest) != fd::sha256_hex(data) {
        return Err(refuse("staged file digest mismatch after write"));
    }
    fd::fsync_dir(&parent)
}

fn finish_staging(
    root: &OwnedFd,
    manifest: &VerifiedManifest,
    staging: &Staging,
) -> Result<(), Refused> {
    // Digest marker inside the generation, fsynced before the
    // rename, so `current` can never point at a generation whose
    // manifest digest is not durable.
    fd::create_file_excl(
        &staging.fd,
        DIGEST_FILE,
        format!("{}\n", manifest.digest_hex()).as_bytes(),
        0o644,
    )?;
    fd::fsync_dir(&staging.fd)?;
    let generations = fd::open_dir(root, "generations")?;
    fd::rename_in_dir(
        &generations,
        &staging.name,
        &manifest.generation.to_string(),
        true,
    )?;
    fd::flip_symlink(
        root,
        "current",
        &format!("generations/{}", manifest.generation),
        &fd::nonce(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivateOutcome {
    Applied {
        epoch: u64,
        generation: u64,
        digest: String,
    },
    AlreadyApplied {
        epoch: u64,
        generation: u64,
        digest: String,
    },
}

/// Activate one staged frame (`<staging>/manifest.bin` +
/// `<staging>/files/...` as written by `rout-fetch`), trusting
/// nothing about how it got there: re-verify BOTH signature legs
/// against the pin, anti-replay state check, per-file digest
/// verification inside `activate_dir`, then record state.
/// Exact replay is a no-op only when the activated tree's digest
/// marker matches; same generation with a different digest and
/// any rollback refuse. A crash between the `current` flip and
/// the state record is recovered as that same exact replay.
pub fn activate_staged(
    root: &OwnedFd,
    staging: &OwnedFd,
    pin: &[u8; 32],
) -> Result<ActivateOutcome, Refused> {
    let manifest_bytes = fd::read_file_capped(staging, "manifest.bin", MAX_MANIFEST_BYTES)?;
    let manifest = verify_manifest(&manifest_bytes, pin)?;
    let next_state = AppliedState {
        epoch: manifest.epoch,
        generation: manifest.generation,
        digest: manifest.digest_hex(),
    };
    let state = StateStore::open(root)?;
    let already = |manifest: &VerifiedManifest| ActivateOutcome::AlreadyApplied {
        epoch: manifest.epoch,
        generation: manifest.generation,
        digest: manifest.digest_hex(),
    };
    if state.check(&next_state)? == CheckOutcome::Replay {
        return match current(root)? {
            Some((generation, digest))
                if generation == manifest.generation && digest == manifest.digest_hex() =>
            {
                Ok(already(&manifest))
            }
            _ => Err(refuse("state replay without activated generation")),
        };
    }
    if let Some((generation, digest)) = current(root)? {
        if generation == manifest.generation {
            if digest != manifest.digest_hex() {
                return Err(refuse("same generation with different manifest refused"));
            }
            state.record(&next_state)?;
            return Ok(already(&manifest));
        }
        if manifest.generation < generation {
            return Err(refuse("generation rollback refused"));
        }
    }
    let source = fd::open_dir(staging, "files")?;
    activate_dir(root, &manifest, &source)?;
    state.record(&next_state)?;
    Ok(ActivateOutcome::Applied {
        epoch: manifest.epoch,
        generation: manifest.generation,
        digest: manifest.digest_hex(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn manifest(generation: u64, files: BTreeMap<String, String>) -> VerifiedManifest {
        VerifiedManifest {
            epoch: 1,
            generation,
            digest: [generation as u8; 32],
            epoch_key_sha256: [0; 32],
            prev_checkpoint_sha256: "b".repeat(64),
            next_epoch_key_sha256: "c".repeat(64),
            files,
        }
    }

    fn files_map(entries: &[(&str, &[u8])]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(path, data)| (path.to_string(), format!("sha256:{}", fd::sha256_hex(data))))
            .collect()
    }

    #[test]
    fn activate_flip_and_rollback_refusal() {
        let dir = std::env::temp_dir().join(format!(
            "rout-pull-activate-{}-{}",
            std::process::id(),
            fd::nonce()
        ));
        std::fs::create_dir_all(&dir).expect("temp");
        let root = fd::open_root(&dir).expect("root");
        assert_eq!(current(&root).expect("current"), None);

        let data1: BTreeMap<String, Vec<u8>> = BTreeMap::from([
            ("scripts/rout-pull.py".to_string(), b"v1".to_vec()),
            ("Caddyfile".to_string(), b"caddy1".to_vec()),
        ]);
        let m1 = manifest(
            60,
            files_map(&[("scripts/rout-pull.py", b"v1"), ("Caddyfile", b"caddy1")]),
        );
        activate_bytes(&root, &m1, &data1).expect("activate 60");
        let (generation, digest) = current(&root).expect("current").expect("some");
        assert_eq!(generation, 60);
        assert_eq!(digest, m1.digest_hex());
        assert_eq!(
            std::fs::read(dir.join("current/scripts/rout-pull.py")).expect("read through link"),
            b"v1"
        );

        // Replay / rollback generations refuse, current untouched.
        assert!(activate_bytes(&root, &m1, &data1).is_err());
        let m_old = manifest(59, files_map(&[("Caddyfile", b"old")]));
        let data_old: BTreeMap<String, Vec<u8>> =
            BTreeMap::from([("Caddyfile".to_string(), b"old".to_vec())]);
        assert!(activate_bytes(&root, &m_old, &data_old).is_err());

        // Digest mismatch refuses before flip.
        let m2 = manifest(61, files_map(&[("Caddyfile", b"caddy2")]));
        let data_bad: BTreeMap<String, Vec<u8>> =
            BTreeMap::from([("Caddyfile".to_string(), b"tampered".to_vec())]);
        assert!(activate_bytes(&root, &m2, &data_bad).is_err());
        assert_eq!(current(&root).expect("current").expect("some").0, 60);

        // Next generation flips atomically.
        let data2: BTreeMap<String, Vec<u8>> =
            BTreeMap::from([("Caddyfile".to_string(), b"caddy2".to_vec())]);
        activate_bytes(&root, &m2, &data2).expect("activate 61");
        assert_eq!(current(&root).expect("current").expect("some").0, 61);
        assert_eq!(
            std::fs::read(dir.join("current/Caddyfile")).expect("read"),
            b"caddy2"
        );
        // Previous generation remains intact for rollback.
        assert_eq!(
            std::fs::read(dir.join("generations/60/Caddyfile")).expect("read old"),
            b"caddy1"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn activate_dir_symlink_source_refuses() {
        let dir = std::env::temp_dir().join(format!(
            "rout-pull-activate-dir-{}-{}",
            std::process::id(),
            fd::nonce()
        ));
        let source = dir.join("source");
        std::fs::create_dir_all(source.join("scripts")).expect("source");
        std::fs::write(dir.join("outside"), b"secret").expect("outside");
        std::os::unix::fs::symlink("../../outside", source.join("scripts/rout-pull.py"))
            .expect("symlink");
        std::fs::create_dir_all(dir.join("root")).expect("root dir");
        let root = fd::open_root(&dir.join("root")).expect("root");
        let source_fd = fd::open_root(&source).expect("source fd");
        let m = manifest(60, files_map(&[("scripts/rout-pull.py", b"secret")]));
        assert!(activate_dir(&root, &m, &source_fd).is_err());
        assert_eq!(current(&root).expect("current"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
