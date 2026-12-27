//! Pull orchestration: fetch -> verify (AND) -> anti-replay check
//! -> fetch files by digest -> atomic activation -> record state.
//!
//! Ordering invariants:
//! - Nothing is fetched for files before the manifest's BOTH
//!   signatures verify against the out-of-band pin.
//! - The monotonic state check runs before file fetches, so a
//!   rollback/replay manifest costs one manifest fetch only.
//! - State is recorded after activation. A crash between the
//!   `current` flip and the state record is recovered on the next
//!   pull: the same generation+digest is an exact replay no-op
//!   (confirmed against the activated tree's digest marker), and
//!   the state record is then completed. A same-generation
//!   different-digest manifest always refuses.
//! - File URLs are `base + "/" + path` with the manifest path
//!   re-validated; the fetcher's host allowlist applies to the
//!   base host, redirects refuse, and every file's SHA-256 must
//!   match the manifest before activation begins.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;

use crate::activate::{self, MAX_FILE_BYTES};
use crate::fetch::Fetcher;
use crate::store::{AppliedState, CheckOutcome, StateStore};
use crate::{refuse, verify_manifest, Refused, MAX_MANIFEST_BYTES};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullOutcome {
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

pub struct Puller<'a> {
    pub fetcher: &'a Fetcher,
    pub pin: [u8; 32],
}

impl Puller<'_> {
    /// Pull `manifest_url`, fetching files relative to `base_url`
    /// (no trailing slash), activating under `root`.
    pub fn pull(
        &self,
        root: &OwnedFd,
        manifest_url: &str,
        base_url: &str,
    ) -> Result<PullOutcome, Refused> {
        if base_url.ends_with('/') {
            return Err(refuse("base url must not end with slash"));
        }
        // Validate base URL shape up front (host allowlist is
        // enforced per fetch).
        crate::fetch::parse_url(&format!("{base_url}/x"), self.fetcher.allow_loopback_http)?;
        let manifest_bytes = self.fetcher.get(manifest_url, MAX_MANIFEST_BYTES)?;
        let manifest = verify_manifest(&manifest_bytes, &self.pin)?;
        let next_state = AppliedState {
            epoch: manifest.epoch,
            generation: manifest.generation,
            digest: manifest.digest_hex(),
        };
        let state = StateStore::open(root)?;
        match state.check(&next_state)? {
            CheckOutcome::Replay => {
                // Exact replay: confirm the activated tree really
                // is this generation+digest before calling it a
                // no-op (state alone could be ahead of a crash).
                match activate::current(root)? {
                    Some((generation, digest))
                        if generation == manifest.generation && digest == manifest.digest_hex() =>
                    {
                        return Ok(PullOutcome::AlreadyApplied {
                            epoch: manifest.epoch,
                            generation: manifest.generation,
                            digest: manifest.digest_hex(),
                        });
                    }
                    _ => return Err(refuse("state replay without activated generation")),
                }
            }
            CheckOutcome::Fresh => {}
        }
        // Crash recovery: activated but state not yet recorded.
        if let Some((generation, digest)) = activate::current(root)? {
            if generation == manifest.generation {
                if digest != manifest.digest_hex() {
                    return Err(refuse("same generation with different manifest refused"));
                }
                state.record(&next_state)?;
                return Ok(PullOutcome::AlreadyApplied {
                    epoch: manifest.epoch,
                    generation: manifest.generation,
                    digest: manifest.digest_hex(),
                });
            }
            if manifest.generation < generation {
                return Err(refuse("generation rollback refused"));
            }
        }
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (path, digest) in &manifest.files {
            crate::check_path(path)?;
            let url = format!("{base_url}/{path}");
            let data = self.fetcher.get(&url, MAX_FILE_BYTES as usize)?;
            let expected = digest
                .strip_prefix("sha256:")
                .ok_or(refuse("bad file digest"))?;
            if crate::fd::sha256_hex(&data) != expected {
                return Err(refuse("fetched file digest mismatch"));
            }
            files.insert(path.clone(), data);
        }
        activate::activate_bytes(root, &manifest, &files)?;
        state.record(&next_state)?;
        Ok(PullOutcome::Applied {
            epoch: manifest.epoch,
            generation: manifest.generation,
            digest: manifest.digest_hex(),
        })
    }
}
