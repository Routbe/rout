//! WORM Merkle tombstone log: deleted aliases are never recycled.
//!
//! When an alias is deleted, a tombstone is appended to an
//! append-only hash-chained log and the alias address can never be
//! minted again — otherwise mail meant for the previous owner (or
//! password resets bound to that alias) would land with a stranger.
//! The log stores only SHA-256 of the alias address, never the
//! address itself.
//!
//! Properties, all enforced in code and tests:
//! * append-only: entries are hash-chained (`prev_hash`), sequence
//!   numbers are contiguous, and there is no removal API;
//! * non-recycling: [`TombstoneLog::assert_mintable`] fails for any
//!   tombstoned alias, forever (no expiry path exists);
//! * inclusion proofs: a Merkle root over entry hashes with
//!   O(log n) proofs, so an external witness can pin the root and
//!   anyone can verify a tombstone is in the log;
//! * crash rebuild: the journal is fixed-size records; rebuilding
//!   verifies every hash and the chain, recovers the longest valid
//!   prefix after a torn final write, and refuses a corrupted
//!   middle record instead of silently skipping it.
//!
//! This crate is the log mechanics only. Durable WORM storage
//! (Object Lock / append-only volume) and external root witnessing
//! are deployment concerns outside the zero-disk engine; the journal
//! bytes produced here are what that layer persists.

use crate::util::{ct_eq, sha256_parts};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TombstoneReason {
    OwnerDeleted = 1,
    Abuse = 2,
    Leaked = 3,
    Expired = 4,
}

impl TombstoneReason {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::OwnerDeleted),
            2 => Some(Self::Abuse),
            3 => Some(Self::Leaked),
            4 => Some(Self::Expired),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub timestamp: u64,
    pub alias_hash: [u8; 32],
    pub reason: TombstoneReason,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
}

pub const RECORD_LEN: usize = 8 + 8 + 32 + 1 + 32 + 32;

fn entry_hash(
    seq: u64,
    timestamp: u64,
    alias_hash: &[u8; 32],
    reason: TombstoneReason,
    prev_hash: &[u8; 32],
) -> [u8; 32] {
    sha256_parts(&[
        b"rout-mail/tombstone/v1\0",
        &seq.to_be_bytes(),
        &timestamp.to_be_bytes(),
        alias_hash,
        &[reason as u8],
        prev_hash,
    ])
}

#[must_use]
pub fn alias_hash(alias_address: &str) -> [u8; 32] {
    sha256_parts(&[
        b"rout-mail/alias-hash/v1\0",
        alias_address.to_ascii_lowercase().as_bytes(),
    ])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WormError {
    AlreadyTombstoned,
    CorruptJournal,
    BadProof,
}

#[derive(Debug, Default, Clone)]
pub struct TombstoneLog {
    entries: Vec<Entry>,
}

impl TombstoneLog {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn is_tombstoned(&self, alias_address: &str) -> bool {
        let h = alias_hash(alias_address);
        // Constant-time over the log: which alias was deleted is
        // not something a minting oracle should leak by timing.
        let mut found = false;
        for e in &self.entries {
            found |= ct_eq(&e.alias_hash, &h);
        }
        found
    }

    /// The non-recycling gate every alias mint must pass.
    pub fn assert_mintable(&self, alias_address: &str) -> Result<(), WormError> {
        if self.is_tombstoned(alias_address) {
            Err(WormError::AlreadyTombstoned)
        } else {
            Ok(())
        }
    }

    pub fn append(
        &mut self,
        alias_address: &str,
        reason: TombstoneReason,
        timestamp: u64,
    ) -> Result<&Entry, WormError> {
        // Re-tombstoning the same alias is refused: one canonical
        // tombstone per alias keeps inclusion proofs unambiguous.
        self.assert_mintable(alias_address)?;
        let seq = self.entries.len() as u64;
        let prev_hash = self.entries.last().map_or([0u8; 32], |e| e.hash);
        let ah = alias_hash(alias_address);
        let hash = entry_hash(seq, timestamp, &ah, reason, &prev_hash);
        self.entries.push(Entry {
            seq,
            timestamp,
            alias_hash: ah,
            reason,
            prev_hash,
            hash,
        });
        Ok(self.entries.last().unwrap_or_else(|| unreachable_entry()))
    }

    #[must_use]
    pub fn head_hash(&self) -> [u8; 32] {
        self.entries.last().map_or([0u8; 32], |e| e.hash)
    }

    /// Merkle root over entry hashes (odd node promoted unchanged,
    /// domain-separated leaf/node hashing).
    #[must_use]
    pub fn merkle_root(&self) -> [u8; 32] {
        if self.entries.is_empty() {
            return sha256_parts(&[b"rout-mail/tombstone/empty"]);
        }
        let mut level: Vec<[u8; 32]> = self
            .entries
            .iter()
            .map(|e| sha256_parts(&[b"leaf\0", &e.hash]))
            .collect();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                if pair.len() == 2 {
                    next.push(sha256_parts(&[b"node\0", &pair[0], &pair[1]]));
                } else {
                    next.push(pair[0]);
                }
            }
            level = next;
        }
        level[0]
    }

    /// Inclusion proof for entry `seq`: sibling hashes bottom-up,
    /// each with a flag whether the sibling is on the left.
    #[must_use]
    pub fn inclusion_proof(&self, seq: u64) -> Option<Vec<([u8; 32], bool)>> {
        let mut idx = usize::try_from(seq).ok()?;
        if idx >= self.entries.len() {
            return None;
        }
        let mut level: Vec<[u8; 32]> = self
            .entries
            .iter()
            .map(|e| sha256_parts(&[b"leaf\0", &e.hash]))
            .collect();
        let mut proof = Vec::new();
        while level.len() > 1 {
            if idx % 2 == 1 {
                proof.push((level[idx - 1], true));
            } else if idx + 1 < level.len() {
                proof.push((level[idx + 1], false));
            }
            // Odd promoted node: no sibling at this level.
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                if pair.len() == 2 {
                    next.push(sha256_parts(&[b"node\0", &pair[0], &pair[1]]));
                } else {
                    next.push(pair[0]);
                }
            }
            level = next;
            idx /= 2;
        }
        Some(proof)
    }

    /// Serialise the journal (fixed-size records, append-friendly).
    #[must_use]
    pub fn journal_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.entries.len() * RECORD_LEN);
        for e in &self.entries {
            out.extend_from_slice(&e.seq.to_be_bytes());
            out.extend_from_slice(&e.timestamp.to_be_bytes());
            out.extend_from_slice(&e.alias_hash);
            out.push(e.reason as u8);
            out.extend_from_slice(&e.prev_hash);
            out.extend_from_slice(&e.hash);
        }
        out
    }

    /// Crash rebuild: verify and load the longest valid prefix.
    /// Returns `(log, dropped_tail_bytes)`. A torn final record
    /// (partial write) is dropped and reported; a corrupted
    /// complete record anywhere is a hard error, because silently
    /// skipping it could resurrect a tombstoned alias.
    pub fn rebuild(journal: &[u8]) -> Result<(Self, usize), WormError> {
        let complete = journal.len() / RECORD_LEN;
        let dropped = journal.len() % RECORD_LEN;
        let mut log = Self::new();
        for i in 0..complete {
            let rec = &journal[i * RECORD_LEN..(i + 1) * RECORD_LEN];
            let seq = u64::from_be_bytes(
                rec[0..8]
                    .try_into()
                    .map_err(|_| WormError::CorruptJournal)?,
            );
            let timestamp = u64::from_be_bytes(
                rec[8..16]
                    .try_into()
                    .map_err(|_| WormError::CorruptJournal)?,
            );
            let mut ah = [0u8; 32];
            ah.copy_from_slice(&rec[16..48]);
            let reason = TombstoneReason::from_u8(rec[48]).ok_or(WormError::CorruptJournal)?;
            let mut prev_hash = [0u8; 32];
            prev_hash.copy_from_slice(&rec[49..81]);
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&rec[81..113]);
            if seq != i as u64
                || prev_hash != log.head_hash()
                || hash != entry_hash(seq, timestamp, &ah, reason, &prev_hash)
            {
                return Err(WormError::CorruptJournal);
            }
            // Duplicate alias_hash in journal = corrupted/forged.
            if log.entries.iter().any(|e| e.alias_hash == ah) {
                return Err(WormError::CorruptJournal);
            }
            log.entries.push(Entry {
                seq,
                timestamp,
                alias_hash: ah,
                reason,
                prev_hash,
                hash,
            });
        }
        Ok((log, dropped))
    }
}

fn unreachable_entry() -> &'static Entry {
    std::process::abort()
}

/// Verify an inclusion proof against a pinned root, without the log.
pub fn verify_inclusion(
    entry_hash: &[u8; 32],
    proof: &[([u8; 32], bool)],
    root: &[u8; 32],
) -> Result<(), WormError> {
    let mut cur = sha256_parts(&[b"leaf\0", entry_hash]);
    for (sibling, sibling_is_left) in proof {
        cur = if *sibling_is_left {
            sha256_parts(&[b"node\0", sibling, &cur])
        } else {
            sha256_parts(&[b"node\0", &cur, sibling])
        };
    }
    if ct_eq(&cur, root) {
        Ok(())
    } else {
        Err(WormError::BadProof)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn log_with(n: usize) -> TombstoneLog {
        let mut log = TombstoneLog::new();
        for i in 0..n {
            log.append(
                &format!("alias{i}@routmail.eu"),
                TombstoneReason::OwnerDeleted,
                1000 + i as u64,
            )
            .unwrap();
        }
        log
    }

    #[test]
    fn non_recycling_is_forever() {
        let mut log = log_with(3);
        assert!(log.is_tombstoned("alias1@routmail.eu"));
        assert!(log.is_tombstoned("ALIAS1@ROUTMAIL.EU"));
        assert_eq!(
            log.assert_mintable("alias1@routmail.eu"),
            Err(WormError::AlreadyTombstoned)
        );
        assert!(log.assert_mintable("fresh@routmail.eu").is_ok());
        assert_eq!(
            log.append("alias1@routmail.eu", TombstoneReason::Abuse, 2000),
            Err(WormError::AlreadyTombstoned)
        );
    }

    #[test]
    fn merkle_inclusion_for_all_sizes() {
        for n in 1..=17usize {
            let log = log_with(n);
            let root = log.merkle_root();
            for seq in 0..n as u64 {
                let proof = log.inclusion_proof(seq).unwrap();
                verify_inclusion(&log.entries[seq as usize].hash, &proof, &root)
                    .unwrap_or_else(|_| panic!("n={n} seq={seq}"));
                // Wrong entry against this proof fails.
                let other = sha256_parts(&[b"not-in-log", &seq.to_be_bytes()]);
                assert!(verify_inclusion(&other, &proof, &root).is_err());
            }
            assert!(log.inclusion_proof(n as u64).is_none());
        }
    }

    #[test]
    fn crash_rebuild_prefix_and_corruption() {
        let log = log_with(5);
        let journal = log.journal_bytes();
        let (rebuilt, dropped) = TombstoneLog::rebuild(&journal).unwrap();
        assert_eq!(dropped, 0);
        assert_eq!(rebuilt.merkle_root(), log.merkle_root());
        assert!(rebuilt.is_tombstoned("alias4@routmail.eu"));
        // Torn final write: partial record dropped, prefix intact.
        let mut torn = journal.clone();
        torn.truncate(journal.len() - 40);
        let (rebuilt, dropped) = TombstoneLog::rebuild(&torn).unwrap();
        assert_eq!(rebuilt.len(), 4);
        assert_eq!(dropped, RECORD_LEN - 40);
        // Corrupted middle record: hard error, never silent skip.
        let mut corrupt = journal.clone();
        corrupt[RECORD_LEN + 20] ^= 0xff;
        assert_eq!(
            TombstoneLog::rebuild(&corrupt).unwrap_err(),
            WormError::CorruptJournal
        );
        // Reordered records break the chain.
        let mut reordered = journal.clone();
        let (a, b) = (
            journal[..RECORD_LEN].to_vec(),
            journal[RECORD_LEN..2 * RECORD_LEN].to_vec(),
        );
        reordered[..RECORD_LEN].copy_from_slice(&b);
        reordered[RECORD_LEN..2 * RECORD_LEN].copy_from_slice(&a);
        assert_eq!(
            TombstoneLog::rebuild(&reordered).unwrap_err(),
            WormError::CorruptJournal
        );
    }
}
