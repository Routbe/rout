//! Anti-replay stores, persisted fd-relative with fsync.
//!
//! Grant store: one record file per grant, named by the SHA-256 of
//! the presented value (`<token_sha256>.bin`, hash-only: the
//! presented value itself is never stored). Consumption is the
//! atomic creation of `<token_sha256>.used` with `O_EXCL` +
//! fsync(file) + fsync(dir) *before* success is returned, so:
//! - two concurrent consumers: exactly one wins the O_EXCL race;
//! - crash after the marker but before the upload: the grant is
//!   burned (fail-closed), never reusable;
//! - a pre-existing marker, record symlink, or corrupt record
//!   refuses; nothing is ever reset or overwritten.
//!
//! Manifest state store: fixed binary `{epoch, generation, digest}` of the last
//! applied manifest, read-check-written under an exclusive flock
//! with atomic rename + fsync. Generation must strictly increase
//! (same generation only as an exact-digest replay no-op, decided
//! by the caller against the activated tree), epoch never
//! decreases, and a corrupt/symlinked state file refuses instead
//! of resetting to genesis (which would re-enable rollback).
#![forbid(unsafe_code)]

use std::os::fd::OwnedFd;

use sha2::{Digest, Sha256};

use crate::fd;
use crate::{
    encode_grant_record, hex, is_sha256_hex, parse_grant_record, parse_sha256_hex, refuse,
    validate_grant_record, GrantRecord, Refused, MAX_GRANT_RECORD_BYTES, MAX_UPLOAD_BYTES,
    UPLOAD_SLOTS,
};

pub struct GrantStore {
    dir: OwnedFd,
}

impl GrantStore {
    pub fn open(root: &OwnedFd) -> Result<Self, Refused> {
        Ok(GrantStore {
            dir: fd::ensure_dir(root, "grants")?,
        })
    }

    /// Create a grant record. `presented` is hashed immediately
    /// and never stored. Refuses duplicates (same presented value
    /// can never be re-issued) and out-of-policy bindings.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        presented: &[u8],
        slot: &str,
        sha256_hex: &str,
        size: u64,
        expires_at: i64,
        now: i64,
    ) -> Result<String, Refused> {
        if presented.is_empty() || presented.len() > 512 {
            return Err(refuse("grant presented value out of bounds"));
        }
        if !UPLOAD_SLOTS.contains(&slot) {
            return Err(refuse("grant slot mismatch"));
        }
        if !is_sha256_hex(sha256_hex) {
            return Err(refuse("grant object sha256 mismatch"));
        }
        if !(1..=MAX_UPLOAD_BYTES).contains(&size) {
            return Err(refuse("grant size mismatch"));
        }
        let window = expires_at
            .checked_sub(now)
            .ok_or(refuse("grant expiry out of bounds"))?;
        if window <= 0 || window > crate::MAX_GRANT_TTL_SECONDS {
            return Err(refuse("grant expired or ttl too long"));
        }
        let token_hash: [u8; 32] = Sha256::digest(presented).into();
        let token_sha256 = hex(&token_hash);
        let bytes = encode_grant_record(&GrantRecord {
            token_sha256: token_hash,
            slot: slot.to_string(),
            sha256: parse_sha256_hex(sha256_hex)?,
            size,
            expires_at,
            used_at: None,
        })?;
        // O_EXCL: re-creating the same grant refuses, and a
        // leftover .used marker from a previous life also refuses
        // (checked explicitly, since the record name differs).
        if fd::exists(&self.dir, &format!("{token_sha256}.used"))? {
            return Err(refuse("grant already consumed"));
        }
        fd::create_file_excl(&self.dir, &format!("{token_sha256}.bin"), &bytes, 0o600)?;
        Ok(token_sha256)
    }

    /// Consume a grant exactly once. Validates the full policy
    /// (PUT, slot, object digest/size, TTL, hash) and then claims
    /// the O_EXCL marker. Only the marker winner returns Ok.
    #[allow(clippy::too_many_arguments)]
    pub fn consume(
        &self,
        presented: &[u8],
        method: &str,
        slot: &str,
        sha256_hex: &str,
        size: u64,
        now: i64,
    ) -> Result<(), Refused> {
        if presented.is_empty() || presented.len() > 512 {
            return Err(refuse("grant presented value out of bounds"));
        }
        let token_sha256 = hex(&Sha256::digest(presented));
        let record_bytes = fd::read_file_capped(
            &self.dir,
            &format!("{token_sha256}.bin"),
            MAX_GRANT_RECORD_BYTES,
        )
        .map_err(|_| refuse("grant not found"))?;
        let record = parse_grant_record(&record_bytes)?;
        if hex(&record.token_sha256) != token_sha256 {
            return Err(refuse("grant record name mismatch"));
        }
        validate_grant_record(&record, presented, method, slot, sha256_hex, size, now)?;
        // The atomic claim. Marker content is only the consume
        // timestamp; the presented value is never written.
        let marker = format!("used_at={now}\n");
        fd::create_file_excl(
            &self.dir,
            &format!("{token_sha256}.used"),
            marker.as_bytes(),
            0o600,
        )
        .map_err(|_| refuse("grant already consumed"))?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedState {
    pub epoch: u64,
    pub generation: u64,
    /// Manifest digest hex of the applied generation.
    pub digest: String,
}

/// Applied-state frame: magic `ROUTST01`, epoch u64 BE,
/// generation u64 BE, digest 32 raw. Exact 56 bytes, no JSON.
fn encode_applied_state(state: &AppliedState) -> Result<Vec<u8>, Refused> {
    let mut out = Vec::with_capacity(56);
    out.extend_from_slice(b"ROUTST01");
    out.extend_from_slice(&state.epoch.to_be_bytes());
    out.extend_from_slice(&state.generation.to_be_bytes());
    out.extend_from_slice(&parse_sha256_hex(&state.digest)?);
    Ok(out)
}

fn decode_applied_state(bytes: &[u8]) -> Result<AppliedState, Refused> {
    let bad = || refuse("applied state is corrupt");
    if bytes.len() != 56 || &bytes[..8] != b"ROUTST01" {
        return Err(bad());
    }
    let epoch = u64::from_be_bytes(bytes[8..16].try_into().map_err(|_| bad())?);
    let generation = u64::from_be_bytes(bytes[16..24].try_into().map_err(|_| bad())?);
    let digest: [u8; 32] = bytes[24..56].try_into().map_err(|_| bad())?;
    if epoch < 1 || generation < 1 {
        return Err(bad());
    }
    Ok(AppliedState {
        epoch,
        generation,
        digest: hex(&digest),
    })
}

pub struct StateStore {
    dir: OwnedFd,
}

impl StateStore {
    pub fn open(root: &OwnedFd) -> Result<Self, Refused> {
        Ok(StateStore {
            dir: fd::ensure_dir(root, "state")?,
        })
    }

    pub fn read(&self) -> Result<Option<AppliedState>, Refused> {
        if !fd::exists(&self.dir, "applied.bin")? {
            return Ok(None);
        }
        let bytes = fd::read_file_capped(&self.dir, "applied.bin", 256)?;
        decode_applied_state(&bytes).map(Some)
    }

    /// Record a newly applied manifest under flock. Refuses
    /// rollback (generation not strictly greater than the stored
    /// one, unless it is the exact same epoch+generation+digest
    /// already recorded) and epoch decrease. Returns true when
    /// this call recorded a new state.
    pub fn record(&self, next: &AppliedState) -> Result<bool, Refused> {
        if next.epoch < 1 || next.generation < 1 || !is_sha256_hex(&next.digest) {
            return Err(refuse("applied state is corrupt"));
        }
        let _lock = fd::lock_file(&self.dir, "applied.lock")?;
        if let Some(current) = self.read()? {
            if current == *next {
                return Ok(false);
            }
            if next.generation <= current.generation {
                return Err(refuse("generation rollback refused"));
            }
            if next.epoch < current.epoch {
                return Err(refuse("epoch rollback refused"));
            }
        }
        let bytes = encode_applied_state(next)?;
        fd::write_atomic(&self.dir, "applied.bin", &bytes, &fd::nonce())?;
        Ok(true)
    }

    /// Pre-flight monotonicity check without recording (the pull
    /// flow checks before fetching files, records after
    /// activation). Same refusal rules as `record`, except an
    /// exact replay is reported as `Replay` for the caller to
    /// confirm against the activated tree.
    pub fn check(&self, next: &AppliedState) -> Result<CheckOutcome, Refused> {
        match self.read()? {
            None => Ok(CheckOutcome::Fresh),
            Some(current) if current == *next => Ok(CheckOutcome::Replay),
            Some(current) => {
                if next.generation <= current.generation {
                    return Err(refuse("generation rollback refused"));
                }
                if next.epoch < current.epoch {
                    return Err(refuse("epoch rollback refused"));
                }
                Ok(CheckOutcome::Fresh)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckOutcome {
    Fresh,
    Replay,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> (std::path::PathBuf, OwnedFd) {
        let dir = std::env::temp_dir().join(format!(
            "rout-pull-store-{tag}-{}-{}",
            std::process::id(),
            fd::nonce()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let root = fd::open_root(&dir).expect("root");
        (dir, root)
    }

    #[test]
    fn grant_single_use_across_instances_and_races() {
        let (dir, root) = temp_root("grant");
        let object = hex(&Sha256::digest(b"object"));
        let store = GrantStore::open(&root).expect("store");
        store
            .create(
                b"presented-value",
                "rout_overlay_internal",
                &object,
                512,
                2000,
                1000,
            )
            .expect("create");
        // Duplicate create refuses.
        assert!(store
            .create(
                b"presented-value",
                "rout_overlay_internal",
                &object,
                512,
                2000,
                1000
            )
            .is_err());
        // Wrong binding refuses and does not burn the grant.
        assert!(store
            .consume(
                b"presented-value",
                "GET",
                "rout_overlay_internal",
                &object,
                512,
                1000
            )
            .is_err());
        assert!(store
            .consume(
                b"presented-value",
                "PUT",
                "rout_overlay_audit",
                &object,
                512,
                1000
            )
            .is_err());
        // Concurrent consumers through separate store handles:
        // exactly one wins.
        let root2 = fd::dup_fd(&root).expect("dup");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let root = fd::dup_fd(&root2).expect("dup");
                let object = object.clone();
                std::thread::spawn(move || {
                    let store = GrantStore::open(&root).expect("store");
                    store
                        .consume(
                            b"presented-value",
                            "PUT",
                            "rout_overlay_internal",
                            &object,
                            512,
                            1000,
                        )
                        .is_ok()
                })
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .filter(|ok| *ok)
            .count();
        assert_eq!(wins, 1);
        // Second use after the race refuses, also via a fresh handle.
        let store = GrantStore::open(&root).expect("store");
        assert!(store
            .consume(
                b"presented-value",
                "PUT",
                "rout_overlay_internal",
                &object,
                512,
                1000
            )
            .is_err());
        // Unknown grant refuses.
        assert!(store
            .consume(
                b"never-issued",
                "PUT",
                "rout_overlay_internal",
                &object,
                512,
                1000
            )
            .is_err());
        // The presented value is nowhere on disk.
        let grants = dir.join("grants");
        for entry in std::fs::read_dir(&grants).expect("read grants") {
            let path = entry.expect("entry").path();
            let content = std::fs::read(&path).expect("read file");
            assert!(
                !content
                    .windows(b"presented-value".len())
                    .any(|w| w == b"presented-value"),
                "presented value leaked into {path:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_monotonic_and_corrupt_refuses() {
        let (dir, root) = temp_root("state");
        let store = StateStore::open(&root).expect("store");
        let gen60 = AppliedState {
            epoch: 1,
            generation: 60,
            digest: "a".repeat(64),
        };
        assert_eq!(store.check(&gen60).expect("check"), CheckOutcome::Fresh);
        assert!(store.record(&gen60).expect("record"));
        assert_eq!(store.check(&gen60).expect("check"), CheckOutcome::Replay);
        assert!(!store.record(&gen60).expect("record replay"));
        // Same generation, different digest: rollback-shaped.
        let mut other = gen60.clone();
        other.digest = "b".repeat(64);
        assert!(store.check(&other).is_err());
        assert!(store.record(&other).is_err());
        // Older generation refuses.
        let mut older = gen60.clone();
        older.generation = 59;
        assert!(store.record(&older).is_err());
        // Epoch decrease with newer generation refuses.
        let epoch2 = AppliedState {
            epoch: 2,
            generation: 61,
            digest: "c".repeat(64),
        };
        assert!(store.record(&epoch2).expect("epoch2"));
        let back = AppliedState {
            epoch: 1,
            generation: 62,
            digest: "d".repeat(64),
        };
        assert!(store.record(&back).is_err());
        // Corrupt state refuses instead of resetting.
        std::fs::write(dir.join("state/applied.bin"), b"not a frame").expect("corrupt");
        assert!(store.read().is_err());
        assert!(store.check(&epoch2).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
