//! Fetch-side staging (feature `fetch`, `rout-fetch` only):
//! fetch manifest frame -> verify BOTH legs against the pin ->
//! fetch each file by digest -> write staging dir. Nothing here
//! activates, flips `current`, or touches anti-replay state:
//! a compromised `rout-fetch` can only stage bytes that
//! `rout-activate` will independently re-verify and refuse.
//!
//! Staging layout (written fd-relative, O_EXCL, fsynced):
//! ```text
//! <staging>/manifest.bin
//! <staging>/files/<manifest paths...>
//! ```
//! The staging dir must be empty of these names; a second stage
//! into the same dir refuses instead of overwriting.
#![forbid(unsafe_code)]

use std::os::fd::OwnedFd;

use crate::fd;
use crate::fetch::Fetcher;
use crate::{refuse, verify_manifest, Refused, MAX_MANIFEST_BYTES};

pub const MAX_FILE_BYTES: u64 = 64 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    pub epoch: u64,
    pub generation: u64,
    pub digest: String,
    pub files: usize,
}

pub struct Stager<'a> {
    pub fetcher: &'a Fetcher,
    pub pin: [u8; 32],
}

impl Stager<'_> {
    pub fn stage(
        &self,
        staging: &OwnedFd,
        manifest_url: &str,
        base_url: &str,
    ) -> Result<Staged, Refused> {
        if base_url.ends_with('/') {
            return Err(refuse("base url must not end with slash"));
        }
        crate::fetch::parse_url(&format!("{base_url}/x"), self.fetcher.allow_loopback_http)?;
        let manifest_bytes = self.fetcher.get(manifest_url, MAX_MANIFEST_BYTES)?;
        // Verify before fetching any file: an unsigned or
        // wrong-pin frame costs one fetch and stages nothing.
        let manifest = verify_manifest(&manifest_bytes, &self.pin)?;
        let files_dir = fd::ensure_dir(staging, "files")?;
        for (path, digest) in &manifest.files {
            crate::check_path(path)?;
            let url = format!("{base_url}/{path}");
            let data = self.fetcher.get(&url, MAX_FILE_BYTES as usize)?;
            let expected = digest
                .strip_prefix("sha256:")
                .ok_or(refuse("bad file digest"))?;
            if fd::sha256_hex(&data) != expected {
                return Err(refuse("fetched file digest mismatch"));
            }
            let (parent_rel, name) = match path.rsplit_once('/') {
                Some((parent, name)) => (Some(parent), name),
                None => (None, path.as_str()),
            };
            let parent = match parent_rel {
                Some(rel) => fd::ensure_dir_path(&files_dir, rel)?,
                None => fd::dup_fd(&files_dir)?,
            };
            fd::create_file_excl(&parent, name, &data, 0o644)?;
            fd::fsync_dir(&parent)?;
        }
        // Manifest last: its presence marks a complete stage.
        fd::create_file_excl(staging, "manifest.bin", &manifest_bytes, 0o644)?;
        fd::fsync_dir(staging)?;
        Ok(Staged {
            epoch: manifest.epoch,
            generation: manifest.generation,
            digest: manifest.digest_hex(),
            files: manifest.files.len(),
        })
    }
}
