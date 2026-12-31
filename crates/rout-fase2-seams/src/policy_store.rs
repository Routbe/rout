//! #369 caller seam: persistence + key pinning/rotation.
//! Append-only hash-chained records; rotation only with an attestation
//! verified under the *currently pinned* key (verifier is caller crypto:
//! Ed25519 AND ML-DSA-65 in #369). Rollback, fork/equivocation at the same
//! epoch, and unpinned-key substitution all fail closed.
use crate::hash::{ct_eq, sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    Rollback,
    Fork,
    BadChain,
    BadPin,
    BadAttestation,
    Io,
    Corrupt,
    QuotaFull,
}
impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for StoreError {}

pub trait HybridVerifier {
    /// Must return true only if BOTH signatures verify (AND, never OR).
    fn verify_hybrid(&self, pinned_key_id: &[u8; 32], msg: &[u8], attestation: &[u8]) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub epoch: u64,
    pub prev: [u8; 32],
    pub payload_hash: [u8; 32],
    pub key_id: [u8; 32],
}
impl Record {
    pub fn hash(&self) -> [u8; 32] {
        let mut m = Vec::with_capacity(104);
        m.extend_from_slice(b"ROUT-POLICY-STORE-v1");
        m.extend_from_slice(&self.epoch.to_be_bytes());
        m.extend_from_slice(&self.prev);
        m.extend_from_slice(&self.payload_hash);
        m.extend_from_slice(&self.key_id);
        sha256(&m)
    }
    fn encode(&self) -> [u8; 104] {
        let mut o = [0u8; 104];
        o[0..8].copy_from_slice(&self.epoch.to_be_bytes());
        o[8..40].copy_from_slice(&self.prev);
        o[40..72].copy_from_slice(&self.payload_hash);
        o[72..104].copy_from_slice(&self.key_id);
        o
    }
    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != 104 {
            return None;
        }
        let mut r = Record {
            epoch: u64::from_be_bytes(b[0..8].try_into().ok()?),
            prev: [0; 32],
            payload_hash: [0; 32],
            key_id: [0; 32],
        };
        r.prev.copy_from_slice(&b[8..40]);
        r.payload_hash.copy_from_slice(&b[40..72]);
        r.key_id.copy_from_slice(&b[72..104]);
        Some(r)
    }
}

#[derive(Debug, Default)]
pub struct PinSet {
    pins: BTreeMap<String, [u8; 32]>,
    retired: Vec<[u8; 32]>,
}
impl PinSet {
    pub fn new() -> Self {
        Self::default()
    }
    /// First-use pinning is explicit (ceremony), never implicit TOFU in code paths below.
    pub fn pin_ceremony(&mut self, name: &str, key_id: [u8; 32]) -> Result<(), StoreError> {
        if let Some(old) = self.pins.get(name) {
            if !ct_eq(old, &key_id) {
                return Err(StoreError::BadPin);
            }
            return Ok(());
        }
        if self.retired.iter().any(|r| ct_eq(r, &key_id)) {
            return Err(StoreError::BadPin);
        }
        self.pins.insert(name.into(), key_id);
        Ok(())
    }
    pub fn check(&self, name: &str, key_id: &[u8; 32]) -> Result<(), StoreError> {
        match self.pins.get(name) {
            Some(p) if ct_eq(p, key_id) => Ok(()),
            _ => Err(StoreError::BadPin),
        }
    }
    /// Rotation: attestation over (name, old, new, epoch) verified under old pin.
    /// Old key is retired forever (no resurrection).
    pub fn rotate<V: HybridVerifier>(
        &mut self,
        name: &str,
        new_key: [u8; 32],
        epoch: u64,
        attestation: &[u8],
        verifier: &V,
    ) -> Result<(), StoreError> {
        let old = *self.pins.get(name).ok_or(StoreError::BadPin)?;
        if ct_eq(&old, &new_key) || self.retired.iter().any(|r| ct_eq(r, &new_key)) {
            return Err(StoreError::BadPin);
        }
        let mut msg = Vec::new();
        msg.extend_from_slice(b"ROUT-PIN-ROTATE-v1");
        msg.extend_from_slice(name.as_bytes());
        msg.extend_from_slice(&old);
        msg.extend_from_slice(&new_key);
        msg.extend_from_slice(&epoch.to_be_bytes());
        if !verifier.verify_hybrid(&old, &msg, attestation) {
            return Err(StoreError::BadAttestation);
        }
        self.retired.push(old);
        self.pins.insert(name.into(), new_key);
        Ok(())
    }
    pub fn retired_count(&self) -> usize {
        self.retired.len()
    }
}

#[derive(Debug, Default)]
pub struct Chain {
    records: Vec<Record>,
}
impl Chain {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn head(&self) -> Option<&Record> {
        self.records.last()
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    pub fn append(
        &mut self,
        epoch: u64,
        payload: &[u8],
        key_id: [u8; 32],
    ) -> Result<[u8; 32], StoreError> {
        if let Some(h) = self.head() {
            if epoch < h.epoch {
                return Err(StoreError::Rollback);
            }
            if epoch == h.epoch {
                return Err(StoreError::Fork);
            }
        } else if epoch != 0 && epoch != 1 {
            return Err(StoreError::BadChain);
        }
        let prev = self.head().map(|r| r.hash()).unwrap_or([0u8; 32]);
        let rec = Record {
            epoch,
            prev,
            payload_hash: sha256(payload),
            key_id,
        };
        let h = rec.hash();
        self.records.push(rec);
        Ok(h)
    }
    /// Accept a peer head only if it extends us; same epoch different hash = equivocation.
    pub fn check_peer_head(&self, epoch: u64, hash: &[u8; 32]) -> Result<(), StoreError> {
        match self.records.iter().find(|r| r.epoch == epoch) {
            Some(r) if ct_eq(&r.hash(), hash) => Ok(()),
            Some(_) => Err(StoreError::Fork),
            None if self.head().map(|h| epoch < h.epoch).unwrap_or(false) => {
                Err(StoreError::Rollback)
            }
            None => Ok(()),
        }
    }
    pub fn verify(&self) -> Result<(), StoreError> {
        let mut prev = [0u8; 32];
        let mut last_epoch: Option<u64> = None;
        for r in &self.records {
            if !ct_eq(&r.prev, &prev) {
                return Err(StoreError::BadChain);
            }
            if let Some(e) = last_epoch {
                if r.epoch <= e {
                    return Err(StoreError::Rollback);
                }
            }
            last_epoch = Some(r.epoch);
            prev = r.hash();
        }
        Ok(())
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(8 + self.records.len() * 104);
        o.extend_from_slice(b"RPS1");
        o.extend_from_slice(&(self.records.len() as u32).to_be_bytes());
        for r in &self.records {
            o.extend_from_slice(&r.encode());
        }
        let c = sha256(&o);
        o.extend_from_slice(&c);
        o
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, StoreError> {
        if b.len() < 40 || &b[0..4] != b"RPS1" {
            return Err(StoreError::Corrupt);
        }
        let n = u32::from_be_bytes(b[4..8].try_into().map_err(|_| StoreError::Corrupt)?) as usize;
        if b.len() != 8 + n * 104 + 32 {
            return Err(StoreError::Corrupt);
        }
        if !ct_eq(&sha256(&b[..b.len() - 32]), &b[b.len() - 32..]) {
            return Err(StoreError::Corrupt);
        }
        let mut records = Vec::with_capacity(n);
        for i in 0..n {
            records.push(
                Record::decode(&b[8 + i * 104..8 + (i + 1) * 104]).ok_or(StoreError::Corrupt)?,
            );
        }
        let c = Chain { records };
        c.verify()?;
        Ok(c)
    }
}

/// File persistence: write tmp in same dir, fsync file, rename, fsync dir.
/// A crash leaves either the old or the new complete file, never a torn one.
/// `quota_bytes` models the 99%-full abort: refuse before touching anything.
pub struct FileStore {
    path: PathBuf,
    pub quota_bytes: u64,
}
impl FileStore {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().into(),
            quota_bytes: u64::MAX,
        }
    }
    pub fn save(&self, chain: &Chain) -> Result<(), StoreError> {
        let bytes = chain.to_bytes();
        if bytes.len() as u64 > self.quota_bytes {
            return Err(StoreError::QuotaFull);
        }
        let dir = self.path.parent().ok_or(StoreError::Io)?;
        fs::create_dir_all(dir).map_err(|_| StoreError::Io)?;
        let tmp = dir.join(format!(".tmp-{}", std::process::id()));
        {
            let mut f = fs::File::create(&tmp).map_err(|_| StoreError::Io)?;
            f.write_all(&bytes).map_err(|_| StoreError::Io)?;
            f.sync_all().map_err(|_| StoreError::Io)?;
        }
        fs::rename(&tmp, &self.path).map_err(|_| StoreError::Io)?;
        fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| StoreError::Io)?;
        Ok(())
    }
    pub fn load(&self) -> Result<Chain, StoreError> {
        match fs::read(&self.path) {
            Ok(b) => Chain::from_bytes(&b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Chain::new()),
            Err(_) => Err(StoreError::Io),
        }
    }
}
