//! Exit D backup diode: chunked, content-addressed, hybrid-signed
//! backup objects whose writer can only *put* ciphertext and can never
//! read, delete or decrypt it back.
//!
//! Design: `docs/security/BACKUP-DIODE.md`. In short, per backup object
//! (a pgBackRest/WAL segment or dump stream):
//!
//! - a fresh random 32-byte DEK, wrapped twice: by OpenBao Transit
//!   (encrypt-only role on the writer, decrypt-only role on restore)
//!   and by a disaster-recovery root key that exists only as a 2-of-3
//!   Shamir split across jurisdictions, so losing OpenBao *or* one
//!   jurisdiction never loses the backup, and one share alone is
//!   information-theoretically useless;
//! - fixed-size chunks, each under a BLAKE3-derived per-chunk subkey
//!   of the DEK, AES-256-GCM-SIV (default, nonce-misuse resistant) or
//!   XChaCha20-Poly1305, with AAD binding object id, algorithm, chunk
//!   index, final-chunk flag and plaintext length (no truncation, no
//!   reordering, no transplant between objects);
//! - chunks addressed by BLAKE3(ciphertext) in an Object-Lock store
//!   (put-if-absent only), a BLAKE3 Merkle root over the chunk hashes
//!   plus the previous manifest root (a DAG chain of snapshots), and a
//!   manifest signed with **both** Ed25519 and ML-DSA-65 — restore
//!   verifies both signatures, every chunk hash and the Merkle root
//!   before any key is unwrapped or any plaintext is released.
//!
//! Capability separation is by trait: the writer holds
//! [`PutStore`] + [`TransitEncrypt`] (no get, no delete, no decrypt
//! method exists on those traits), restore holds [`GetStore`] +
//! [`TransitDecrypt`] or two Shamir shares. Transit and the object
//! store are caller-supplied traits; entropy is the OS CSPRNG via
//! `getrandom` ([`OsEntropy`], fallible, fail-closed) and Shamir is
//! `vsss-rs` GF(256) — no hand-rolled field arithmetic anywhere.
//! CI proves the flow against mocks *and* against real OpenBao
//! Transit + VersityGW Object Lock COMPLIANCE containers
//! (`infra/tests/run-backup-diode-e2e.sh`), zero live secrets.

use alloc::{string::String, vec::Vec};
use zeroize::Zeroize;

/// Default plaintext chunk size: 1 MiB.
pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;
/// Smallest accepted chunk size (tests use small chunks; production
/// callers use [`DEFAULT_CHUNK_SIZE`]).
pub const MIN_CHUNK_SIZE: u32 = 16;
/// Largest accepted chunk size: 16 MiB, bounding per-chunk memory.
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;
const MAGIC: &[u8; 4] = b"RBD1";
const VERSION: u8 = 1;
const SIGN_DOMAIN: &[u8] = b"rout-backup-diode manifest v1\0";
const MLDSA_CTX: &[u8] = b"rout-backup-diode-v1";

/// AEAD algorithm for chunk encryption. AES-256-GCM-SIV is the
/// default: even if a caller ever reused a DEK, nonce misuse leaks
/// only plaintext equality, never the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    /// AES-256-GCM-SIV (RFC 8452), 12-byte nonce.
    Aes256GcmSiv,
    /// XChaCha20-Poly1305, 24-byte nonce.
    XChaCha20Poly1305,
}

impl Alg {
    fn code(self) -> u8 {
        match self {
            Alg::Aes256GcmSiv => 1,
            Alg::XChaCha20Poly1305 => 2,
        }
    }
    fn from_code(code: u8) -> Result<Self, Error> {
        match code {
            1 => Ok(Alg::Aes256GcmSiv),
            2 => Ok(Alg::XChaCha20Poly1305),
            _ => Err(Error::Malformed),
        }
    }
}

/// Every failure is a hard stop: restore never releases partial or
/// unverified plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Caller input out of bounds (chunk size, share count, …).
    InvalidInput,
    /// Entropy source failed; sealing must not continue.
    Entropy,
    /// Object store refused or failed an operation.
    Store,
    /// Transit wrap/unwrap failed (sealed, policy, wrong context).
    Transit,
    /// Manifest bytes do not parse strictly.
    Malformed,
    /// A hybrid signature leg is missing, malformed or invalid.
    Signature,
    /// Stored bytes do not match their content address / Merkle root.
    Tampered,
    /// AEAD authentication failed.
    Decrypt,
    /// Shamir shares are insufficient, duplicated or inconsistent.
    Shares,
}

/// Caller-supplied CSPRNG (OS RNG in production, deterministic mock in
/// tests). Filling must be all-or-nothing.
pub trait Entropy {
    /// Fill `out` completely or return [`Error::Entropy`].
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error>;
}

/// OS CSPRNG entropy (`getrandom`, the platform system source).
/// This is the production [`Entropy`]; failure is
/// [`Error::Entropy`] and sealing/splitting must not continue —
/// there is no deterministic or caller-seeded fallback.
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        #[cfg(kani)]
        {
            // Kani proves pure predicates; the OS RNG is modelled as
            // failure so no proof can depend on entropy succeeding.
            let _ = out;
            Err(Error::Entropy)
        }
        #[cfg(all(not(kani), target_arch = "wasm32"))]
        {
            // The backup service is native; the wasm engines never
            // enable `backup`. Fail closed rather than pull a JS
            // entropy backend into the reproducible wasm graph.
            let _ = out;
            Err(Error::Entropy)
        }
        #[cfg(all(not(kani), not(target_arch = "wasm32")))]
        getrandom::fill(out).map_err(|_| Error::Entropy)
    }
}

/// OpenBao Transit encrypt capability (writer role: `encrypt` only,
/// derived non-exportable key, context bound). No decrypt method
/// exists here on purpose.
pub trait TransitEncrypt {
    /// Wrap `dek` under the Transit key bound to `context`.
    fn wrap(&self, context: &[u8], dek: &[u8; 32]) -> Result<Vec<u8>, Error>;
}

/// OpenBao Transit decrypt capability (restore role only, separate
/// policy identity from the writer).
pub trait TransitDecrypt {
    /// Unwrap a DEK previously wrapped for exactly this `context`.
    fn unwrap(&self, context: &[u8], wrapped: &[u8]) -> Result<[u8; 32], Error>;
}

/// Write-only object store (S3 Object Lock COMPLIANCE, put-if-absent).
/// There is deliberately no get and no delete: a compromised writer
/// cannot read or destroy backups it already wrote.
pub trait PutStore {
    /// Store `bytes` at `key` iff absent; refuse overwrite.
    fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<(), Error>;
}

/// Read-only object store for restore.
pub trait GetStore {
    /// Fetch `key`, or [`Error::Store`] when absent.
    fn get(&self, key: &str) -> Result<Vec<u8>, Error>;
}

fn hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// Content address of a chunk in the object store.
pub fn chunk_key(chunk_hash: &[u8; 32]) -> String {
    let mut key = String::from("chunks/");
    key.push_str(&hex(chunk_hash));
    key
}

/// Content address of a signed manifest (by Merkle root).
pub fn manifest_key(merkle_root: &[u8; 32]) -> String {
    let mut key = String::from("manifests/");
    key.push_str(&hex(merkle_root));
    key
}

/// BLAKE3 Merkle root over chunk content hashes. Odd nodes are
/// promoted unchanged; the chunk count is bound in the signed
/// manifest, so promotion cannot be used to truncate or extend.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return hash(b"rout-backup-diode empty merkle v1");
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                let mut h = blake3::Hasher::new();
                h.update(b"rout-backup-diode merkle node v1\0");
                h.update(&pair[0]);
                h.update(&pair[1]);
                next.push(*h.finalize().as_bytes());
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

fn chunk_aad(
    object_id: &[u8; 16],
    alg: Alg,
    index: u64,
    is_final: bool,
    plain_len: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(b"rout-backup-diode chunk v1\0");
    aad.extend_from_slice(object_id);
    aad.push(alg.code());
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(u8::from(is_final));
    aad.extend_from_slice(&plain_len.to_be_bytes());
    aad
}

fn chunk_key_material(dek: &[u8; 32], object_id: &[u8; 16], alg: Alg, index: u64) -> [u8; 32] {
    let mut material = Vec::with_capacity(57);
    material.extend_from_slice(dek);
    material.extend_from_slice(object_id);
    material.push(alg.code());
    material.extend_from_slice(&index.to_be_bytes());
    let key = blake3::derive_key("rout backup diode chunk subkey v1", &material);
    material.zeroize();
    key
}

fn aead_encrypt(
    alg: Alg,
    key: &[u8; 32],
    index: u64,
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
    match alg {
        Alg::Aes256GcmSiv => {
            let cipher = aes_gcm_siv::Aes256GcmSiv::new(key.into());
            let mut nonce = [0u8; 12];
            nonce[4..].copy_from_slice(&index.to_be_bytes());
            cipher
                .encrypt((&nonce).into(), Payload { msg: plain, aad })
                .map_err(|_| Error::Decrypt)
        }
        Alg::XChaCha20Poly1305 => {
            let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
            let mut nonce = [0u8; 24];
            nonce[16..].copy_from_slice(&index.to_be_bytes());
            cipher
                .encrypt((&nonce).into(), Payload { msg: plain, aad })
                .map_err(|_| Error::Decrypt)
        }
    }
}

fn aead_decrypt(
    alg: Alg,
    key: &[u8; 32],
    index: u64,
    aad: &[u8],
    cipher_text: &[u8],
) -> Result<Vec<u8>, Error> {
    use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
    match alg {
        Alg::Aes256GcmSiv => {
            let cipher = aes_gcm_siv::Aes256GcmSiv::new(key.into());
            let mut nonce = [0u8; 12];
            nonce[4..].copy_from_slice(&index.to_be_bytes());
            cipher
                .decrypt(
                    (&nonce).into(),
                    Payload {
                        msg: cipher_text,
                        aad,
                    },
                )
                .map_err(|_| Error::Decrypt)
        }
        Alg::XChaCha20Poly1305 => {
            let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
            let mut nonce = [0u8; 24];
            nonce[16..].copy_from_slice(&index.to_be_bytes());
            cipher
                .decrypt(
                    (&nonce).into(),
                    Payload {
                        msg: cipher_text,
                        aad,
                    },
                )
                .map_err(|_| Error::Decrypt)
        }
    }
}

fn transit_context(epoch: u64, object_id: &[u8; 16], alg: Alg) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(56);
    ctx.extend_from_slice(b"rout-backup-diode/v1\0");
    ctx.extend_from_slice(&epoch.to_be_bytes());
    ctx.extend_from_slice(object_id);
    ctx.push(alg.code());
    ctx
}

/// Wrap the DEK under the DR root key (XChaCha20-Poly1305, key and
/// nonce derived from root + epoch + object id, so the wrap is bound
/// to this object and useless transplanted).
fn dr_wrap(
    root: &[u8; 32],
    epoch: u64,
    object_id: &[u8; 16],
    alg: Alg,
    dek: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let mut material = Vec::with_capacity(57);
    material.extend_from_slice(root);
    material.extend_from_slice(&epoch.to_be_bytes());
    material.extend_from_slice(object_id);
    material.push(alg.code());
    let mut key = blake3::derive_key("rout backup diode dr wrap v1", &material);
    material.zeroize();
    let aad = transit_context(epoch, object_id, alg);
    let out = aead_encrypt(Alg::XChaCha20Poly1305, &key, 0, &aad, dek);
    key.zeroize();
    out
}

fn dr_unwrap(
    root: &[u8; 32],
    epoch: u64,
    object_id: &[u8; 16],
    alg: Alg,
    wrapped: &[u8],
) -> Result<[u8; 32], Error> {
    let mut material = Vec::with_capacity(57);
    material.extend_from_slice(root);
    material.extend_from_slice(&epoch.to_be_bytes());
    material.extend_from_slice(object_id);
    material.push(alg.code());
    let mut key = blake3::derive_key("rout backup diode dr wrap v1", &material);
    material.zeroize();
    let aad = transit_context(epoch, object_id, alg);
    let plain = aead_decrypt(Alg::XChaCha20Poly1305, &key, 0, &aad, wrapped);
    key.zeroize();
    let mut plain = plain?;
    let dek: [u8; 32] = plain.as_slice().try_into().map_err(|_| Error::Decrypt)?;
    plain.zeroize();
    Ok(dek)
}

// ---------------------------------------------------------------------
// Shamir 2-of-3 over GF(256) via vsss-rs (constant-time, zeroize
// feature). No hand-rolled field arithmetic: split/combine are
// `Gf256::split_bytes_with_participant_ids_iter` / `combine_bytes`.
// One share is information-theoretically independent of the secret.
// ---------------------------------------------------------------------

/// Share-set shape rule, pure and Kani-proven below: 2 or 3 shares,
/// indices distinct and in 1..=3, one epoch. Tag verification and
/// reconstruction happen only after this passes.
fn share_set_shape_ok(indices: &[u8], epochs: &[u64]) -> bool {
    if indices.len() != epochs.len() || indices.len() < 2 || indices.len() > 3 {
        return false;
    }
    let mut i = 0;
    while i < indices.len() {
        if indices[i] < 1 || indices[i] > 3 || epochs[i] != epochs[0] {
            return false;
        }
        let mut j = 0;
        while j < i {
            if indices[j] == indices[i] {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

/// One Shamir share of the DR root key for one epoch. Custody: one
/// share per jurisdiction (e.g. CH / EU-EEA / BE offline), never two
/// in one place, never in the backup store itself. Share bytes are
/// zeroized on drop; clones are independent copies that also
/// zeroize, so custody code must still treat every clone as secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    /// Key epoch this share belongs to.
    pub epoch: u64,
    /// Share index, 1..=3 (the vsss-rs participant identifier).
    pub index: u8,
    /// Share bytes (same length as the root key).
    pub y: [u8; 32],
    /// Corruption tag: first 16 bytes of BLAKE3 over the share.
    /// Detects bit-rot/transcription damage; authenticity of the
    /// reconstructed root is proven by the AEAD DEK wrap.
    pub tag: [u8; 16],
}

impl Zeroize for Share {
    fn zeroize(&mut self) {
        self.y.zeroize();
        self.tag.zeroize();
        self.index.zeroize();
        self.epoch.zeroize();
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Share {
    fn tag_for(epoch: u64, index: u8, y: &[u8; 32]) -> [u8; 16] {
        let mut h = blake3::Hasher::new();
        h.update(b"rout-backup-diode shamir share v2\0");
        h.update(&epoch.to_be_bytes());
        h.update(&[index]);
        h.update(y);
        let digest = h.finalize();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&digest.as_bytes()[..16]);
        tag
    }

    /// Serialise for offline custody (57 bytes). The returned buffer
    /// is secret material: zeroize it after transcription.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(57);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.push(self.index);
        out.extend_from_slice(&self.y);
        out.extend_from_slice(&self.tag);
        out
    }

    /// Parse and corruption-check a serialised share.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 57 {
            return Err(Error::Shares);
        }
        let epoch = u64::from_be_bytes(bytes[0..8].try_into().map_err(|_| Error::Shares)?);
        let index = bytes[8];
        if !(1..=3).contains(&index) {
            return Err(Error::Shares);
        }
        let mut y = [0u8; 32];
        y.copy_from_slice(&bytes[9..41]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&bytes[41..57]);
        if !crate::ct_eq(&tag, &Self::tag_for(epoch, index, &y)) {
            y.zeroize();
            return Err(Error::Shares);
        }
        Ok(Share {
            epoch,
            index,
            y,
            tag,
        })
    }
}

/// Split with an explicit CSPRNG. Production code uses
/// [`shamir_split`] (OS-seeded); this entry point exists so property
/// tests can drive the exact production path deterministically.
pub fn shamir_split_with_rng(
    root: &[u8; 32],
    epoch: u64,
    rng: impl rand_core::CryptoRng,
) -> Result<[Share; 3], Error> {
    use vsss_rs::{Gf256, IdentifierGf256};
    let ids = [
        IdentifierGf256(Gf256(1)),
        IdentifierGf256(Gf256(2)),
        IdentifierGf256(Gf256(3)),
    ];
    let mut raw = Gf256::split_bytes_with_participant_ids_iter(2, 3, root, rng, ids)
        .map_err(|_| Error::Shares)?;
    let mut shares: Vec<Share> = Vec::with_capacity(3);
    for part in raw.iter_mut() {
        if part.len() != 33 || !(1..=3).contains(&part[0]) {
            raw.zeroize();
            return Err(Error::Shares);
        }
        let index = part[0];
        let mut y = [0u8; 32];
        y.copy_from_slice(&part[1..33]);
        shares.push(Share {
            epoch,
            index,
            y,
            tag: Share::tag_for(epoch, index, &y),
        });
    }
    raw.zeroize();
    if shares.len() != 3 {
        return Err(Error::Shares);
    }
    // Participant order is the iterator order (1, 2, 3); sort by index
    // so callers can rely on shares[i].index == i + 1 regardless.
    shares.sort_by_key(|share| share.index);
    let mut iter = shares.into_iter();
    Ok([
        iter.next().ok_or(Error::Shares)?,
        iter.next().ok_or(Error::Shares)?,
        iter.next().ok_or(Error::Shares)?,
    ])
}

/// Split the DR root key into three shares; any two reconstruct it,
/// one reveals nothing. Coefficients come from a ChaCha20 CSPRNG
/// seeded with 32 fresh OS bytes via `getrandom`; OS RNG failure is
/// [`Error::Entropy`] before any share exists. Seed and vsss-rs
/// intermediate share buffers are zeroized.
pub fn shamir_split(root: &[u8; 32], epoch: u64) -> Result<[Share; 3], Error> {
    use rand_core::SeedableRng as _;
    let mut seed = [0u8; 32];
    OsEntropy.fill(&mut seed)?;
    let rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    shamir_split_with_rng(root, epoch, rng)
}

/// Reconstruct the DR root key from two (or three, cross-checked)
/// distinct shares of one epoch. One share, duplicates, mixed epochs
/// or inconsistent triples are refused before reconstruction.
pub fn shamir_combine(shares: &[Share]) -> Result<[u8; 32], Error> {
    let indices: Vec<u8> = shares.iter().map(|s| s.index).collect();
    let epochs: Vec<u64> = shares.iter().map(|s| s.epoch).collect();
    if !share_set_shape_ok(&indices, &epochs) {
        return Err(Error::Shares);
    }
    for share in shares {
        if !crate::ct_eq(
            &share.tag,
            &Share::tag_for(share.epoch, share.index, &share.y),
        ) {
            return Err(Error::Shares);
        }
    }
    let combine_subset = |subset: &[Share]| -> Result<[u8; 32], Error> {
        let mut raw: Vec<Vec<u8>> = subset
            .iter()
            .map(|share| {
                let mut part = Vec::with_capacity(33);
                part.push(share.index);
                part.extend_from_slice(&share.y);
                part
            })
            .collect();
        let mut secret = vsss_rs::Gf256::combine_bytes(&raw).map_err(|_| Error::Shares)?;
        raw.zeroize();
        if secret.len() != 32 {
            secret.zeroize();
            return Err(Error::Shares);
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(&secret);
        secret.zeroize();
        Ok(root)
    };
    let root = combine_subset(&shares[..2])?;
    if shares.len() == 3 {
        let mut cross = combine_subset(&[shares[0].clone(), shares[2].clone()])?;
        let consistent = crate::ct_eq(&cross, &root);
        cross.zeroize();
        if !consistent {
            let mut root = root;
            root.zeroize();
            return Err(Error::Shares);
        }
    }
    Ok(root)
}

#[cfg(kani)]
mod kani_backup_proofs {
    use super::share_set_shape_ok;

    #[kani::proof]
    #[kani::unwind(5)]
    fn accepted_share_sets_are_two_or_three_distinct_same_epoch() {
        let n: usize = kani::any();
        kani::assume(n <= 4);
        let indices: [u8; 4] = kani::any();
        let epochs: [u64; 4] = kani::any();
        if share_set_shape_ok(&indices[..n], &epochs[..n]) {
            assert!(n == 2 || n == 3);
            assert!(indices[0] >= 1 && indices[0] <= 3);
            assert!(indices[1] >= 1 && indices[1] <= 3);
            assert!(indices[0] != indices[1]);
            assert!(epochs[0] == epochs[1]);
            if n == 3 {
                assert!(indices[2] >= 1 && indices[2] <= 3);
                assert!(indices[2] != indices[0] && indices[2] != indices[1]);
                assert!(epochs[2] == epochs[0]);
            }
        }
    }

    #[kani::proof]
    fn one_share_and_duplicates_never_pass() {
        let index: u8 = kani::any();
        let epoch: u64 = kani::any();
        assert!(!share_set_shape_ok(&[index], &[epoch]));
        assert!(!share_set_shape_ok(&[index, index], &[epoch, epoch]));
        assert!(!share_set_shape_ok(&[], &[]));
    }
}

// ---------------------------------------------------------------------
// Hybrid manifest signing: Ed25519 AND ML-DSA-65, both required.
// ---------------------------------------------------------------------

/// Manifest signer, from two 32-byte seeds held by the backup
/// service identity (HSM/enclave custody at activation; never on a
/// database node, never in the store).
pub struct HybridSigner {
    ed: ed25519_dalek::SigningKey,
    ml: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
}

impl HybridSigner {
    /// Build from Ed25519 and ML-DSA-65 seeds.
    pub fn from_seeds(ed_seed: [u8; 32], ml_seed: [u8; 32]) -> Self {
        let signer = HybridSigner {
            ed: ed25519_dalek::SigningKey::from_bytes(&ed_seed),
            ml: ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_seed.into()),
        };
        let mut ed_seed = ed_seed;
        let mut ml_seed = ml_seed;
        ed_seed.zeroize();
        ml_seed.zeroize();
        signer
    }

    /// The pinned verifier material for restore hosts.
    pub fn verifier(&self) -> HybridVerifier {
        use ml_dsa::Keypair;
        HybridVerifier {
            ed: self.ed.verifying_key().to_bytes(),
            ml: self.ml.verifying_key().encode().to_vec(),
        }
    }

    fn sign(&self, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use ed25519_dalek::Signer as _;
        let ed_sig = self.ed.sign(message).to_bytes().to_vec();
        let ml_sig = self
            .ml
            .expanded_key()
            .sign_deterministic(message, MLDSA_CTX)
            .expect("ML-DSA context is within bounds")
            .encode()
            .to_vec();
        (ed_sig, ml_sig)
    }
}

/// Pinned hybrid verifying keys. Both legs must verify; there is no
/// classical-only fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridVerifier {
    /// Ed25519 verifying key (32 bytes).
    pub ed: [u8; 32],
    /// ML-DSA-65 verifying key (1952 bytes).
    pub ml: Vec<u8>,
}

impl HybridVerifier {
    fn verify(&self, message: &[u8], ed_sig: &[u8], ml_sig: &[u8]) -> Result<(), Error> {
        use ed25519_dalek::Verifier as _;
        let ed_key =
            ed25519_dalek::VerifyingKey::from_bytes(&self.ed).map_err(|_| Error::Signature)?;
        let ed_signature: [u8; 64] = ed_sig.try_into().map_err(|_| Error::Signature)?;
        ed_key
            .verify(
                message,
                &ed25519_dalek::Signature::from_bytes(&ed_signature),
            )
            .map_err(|_| Error::Signature)?;
        let ml_key_bytes: &ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa65> = self
            .ml
            .as_slice()
            .try_into()
            .map_err(|_| Error::Signature)?;
        let ml_key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(ml_key_bytes);
        let ml_signature =
            ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(ml_sig).map_err(|_| Error::Signature)?;
        if ml_key.verify_with_context(message, MLDSA_CTX, &ml_signature) {
            Ok(())
        } else {
            Err(Error::Signature)
        }
    }
}

// ---------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------

/// One sealed backup object. The canonical encoding is what both
/// hybrid signatures cover; the store holds encoding + signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Chunk AEAD algorithm.
    pub alg: Alg,
    /// Plaintext chunk size used.
    pub chunk_size: u32,
    /// Total plaintext length.
    pub total_len: u64,
    /// BLAKE3 of the full plaintext.
    pub plain_hash: [u8; 32],
    /// Caller-unique object id (snapshot/WAL segment identity).
    pub object_id: [u8; 16],
    /// Merkle root of the previous snapshot manifest, forming the DAG.
    pub prev_root: Option<[u8; 32]>,
    /// Merkle root over chunk content hashes.
    pub merkle_root: [u8; 32],
    /// DR key epoch.
    pub epoch: u64,
    /// DEK wrapped by OpenBao Transit (opaque `vault:v1:…` bytes).
    pub transit_wrap: Vec<u8>,
    /// DEK wrapped by the Shamir-split DR root key.
    pub dr_wrap: Vec<u8>,
    /// Per chunk: (BLAKE3(ciphertext), ciphertext length).
    pub chunks: Vec<([u8; 32], u32)>,
}

impl Manifest {
    /// Canonical bytes covered by the hybrid signatures.
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(self.alg.code());
        out.extend_from_slice(&self.chunk_size.to_be_bytes());
        out.extend_from_slice(&self.total_len.to_be_bytes());
        out.extend_from_slice(&self.plain_hash);
        out.extend_from_slice(&self.object_id);
        match &self.prev_root {
            Some(root) => {
                out.push(1);
                out.extend_from_slice(root);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.merkle_root);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&(self.transit_wrap.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.transit_wrap);
        out.extend_from_slice(&(self.dr_wrap.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.dr_wrap);
        out.extend_from_slice(&(self.chunks.len() as u64).to_be_bytes());
        for (chunk_hash, len) in &self.chunks {
            out.extend_from_slice(chunk_hash);
            out.extend_from_slice(&len.to_be_bytes());
        }
        out
    }

    fn sign_message(&self) -> Vec<u8> {
        let mut message = Vec::from(SIGN_DOMAIN);
        message.extend_from_slice(&self.canonical());
        message
    }

    /// Stored form: canonical manifest + length-prefixed Ed25519 and
    /// ML-DSA-65 signatures (both mandatory).
    pub fn encode_signed(&self, signer: &HybridSigner) -> Vec<u8> {
        let (ed_sig, ml_sig) = signer.sign(&self.sign_message());
        let mut out = self.canonical();
        out.extend_from_slice(&(ed_sig.len() as u32).to_be_bytes());
        out.extend_from_slice(&ed_sig);
        out.extend_from_slice(&(ml_sig.len() as u32).to_be_bytes());
        out.extend_from_slice(&ml_sig);
        out
    }

    /// Parse a stored manifest and verify **both** signature legs
    /// against the pinned verifier. Any deviation is a hard error.
    pub fn decode_signed(bytes: &[u8], verifier: &HybridVerifier) -> Result<Self, Error> {
        let mut cursor = Cursor { bytes, pos: 0 };
        if cursor.take(4)? != MAGIC.as_slice() || cursor.u8()? != VERSION {
            return Err(Error::Malformed);
        }
        let alg = Alg::from_code(cursor.u8()?)?;
        let chunk_size = cursor.u32()?;
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(Error::Malformed);
        }
        let total_len = cursor.u64()?;
        let plain_hash = cursor.array32()?;
        let mut object_id = [0u8; 16];
        object_id.copy_from_slice(cursor.take(16)?);
        let prev_root = match cursor.u8()? {
            0 => None,
            1 => Some(cursor.array32()?),
            _ => return Err(Error::Malformed),
        };
        let merkle_root = cursor.array32()?;
        let epoch = cursor.u64()?;
        let transit_wrap = cursor.blob()?;
        let dr_wrap = cursor.blob()?;
        let chunk_count = cursor.u64()?;
        // Bound allocation by remaining bytes before trusting the count.
        if chunk_count > (bytes.len() as u64) / 36 + 1 {
            return Err(Error::Malformed);
        }
        let mut chunks = Vec::with_capacity(chunk_count as usize);
        for _ in 0..chunk_count {
            let chunk_hash = cursor.array32()?;
            let len = cursor.u32()?;
            chunks.push((chunk_hash, len));
        }
        let manifest_end = cursor.pos;
        let ed_sig = cursor.blob()?;
        let ml_sig = cursor.blob()?;
        if cursor.pos != bytes.len() {
            return Err(Error::Malformed);
        }
        let manifest = Manifest {
            alg,
            chunk_size,
            total_len,
            plain_hash,
            object_id,
            prev_root,
            merkle_root,
            epoch,
            transit_wrap,
            dr_wrap,
            chunks,
        };
        // The signed bytes must be exactly the canonical re-encoding,
        // so no parser differential can smuggle unsigned fields.
        if manifest.canonical() != bytes[..manifest_end] {
            return Err(Error::Malformed);
        }
        verifier.verify(&manifest.sign_message(), &ed_sig, &ml_sig)?;
        Ok(manifest)
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Malformed)?;
        let slice = self.bytes.get(self.pos..end).ok_or(Error::Malformed)?;
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| Error::Malformed)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Malformed)?,
        ))
    }
    fn array32(&mut self) -> Result<[u8; 32], Error> {
        self.take(32)?.try_into().map_err(|_| Error::Malformed)
    }
    fn blob(&mut self) -> Result<Vec<u8>, Error> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }
}

// ---------------------------------------------------------------------
// Seal (writer / diode side) and restore (separate capability set)
// ---------------------------------------------------------------------

/// Inputs for sealing one backup object.
pub struct SealParams<'a> {
    /// Chunk AEAD algorithm.
    pub alg: Alg,
    /// Plaintext chunk size ([`DEFAULT_CHUNK_SIZE`] in production).
    pub chunk_size: u32,
    /// Caller-unique object id.
    pub object_id: [u8; 16],
    /// Previous snapshot Merkle root, if any.
    pub prev_root: Option<[u8; 32]>,
    /// DR key epoch.
    pub epoch: u64,
    /// DR root key for the second DEK wrap. On the writer this is
    /// present only inside the sealing service during epoch setup /
    /// rotation ceremonies — see the design doc for the custody split
    /// (the diode relay itself never holds it).
    pub dr_root: &'a [u8; 32],
}

/// Seal `plaintext` into the put-only store and return its manifest.
/// The writer needs no read, delete or decrypt capability.
pub fn seal_object(
    plaintext: &[u8],
    params: &SealParams<'_>,
    entropy: &mut dyn Entropy,
    transit: &dyn TransitEncrypt,
    signer: &HybridSigner,
    store: &dyn PutStore,
) -> Result<Manifest, Error> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&params.chunk_size) {
        return Err(Error::InvalidInput);
    }
    let mut dek = [0u8; 32];
    entropy.fill(&mut dek)?;
    let result = seal_with_dek(plaintext, params, &dek, transit, signer, store);
    dek.zeroize();
    result
}

fn seal_with_dek(
    plaintext: &[u8],
    params: &SealParams<'_>,
    dek: &[u8; 32],
    transit: &dyn TransitEncrypt,
    signer: &HybridSigner,
    store: &dyn PutStore,
) -> Result<Manifest, Error> {
    let chunk_size = params.chunk_size as usize;
    let chunk_count = if plaintext.is_empty() {
        1
    } else {
        plaintext.len().div_ceil(chunk_size)
    };
    let mut chunks = Vec::with_capacity(chunk_count);
    for index in 0..chunk_count {
        let start = index * chunk_size;
        let end = core::cmp::min(start + chunk_size, plaintext.len());
        let plain_chunk = &plaintext[start..end];
        let is_final = index + 1 == chunk_count;
        let aad = chunk_aad(
            &params.object_id,
            params.alg,
            index as u64,
            is_final,
            plain_chunk.len() as u32,
        );
        let mut subkey = chunk_key_material(dek, &params.object_id, params.alg, index as u64);
        let cipher_text = aead_encrypt(params.alg, &subkey, index as u64, &aad, plain_chunk);
        subkey.zeroize();
        let cipher_text = cipher_text?;
        let chunk_hash = hash(&cipher_text);
        store.put_if_absent(&chunk_key(&chunk_hash), &cipher_text)?;
        chunks.push((chunk_hash, cipher_text.len() as u32));
    }
    let leaves: Vec<[u8; 32]> = chunks.iter().map(|(h, _)| *h).collect();
    let manifest = Manifest {
        alg: params.alg,
        chunk_size: params.chunk_size,
        total_len: plaintext.len() as u64,
        plain_hash: hash(plaintext),
        object_id: params.object_id,
        prev_root: params.prev_root,
        merkle_root: merkle_root(&leaves),
        epoch: params.epoch,
        transit_wrap: transit.wrap(
            &transit_context(params.epoch, &params.object_id, params.alg),
            dek,
        )?,
        dr_wrap: dr_wrap(
            params.dr_root,
            params.epoch,
            &params.object_id,
            params.alg,
            dek,
        )?,
        chunks,
    };
    store.put_if_absent(
        &manifest_key(&manifest.merkle_root),
        &manifest.encode_signed(signer),
    )?;
    Ok(manifest)
}

/// How restore unwraps the DEK: OpenBao Transit decrypt role, or the
/// Shamir-reconstructed DR root (OpenBao lost / jurisdiction DR).
pub enum DekSource<'a> {
    /// Transit decrypt capability.
    Transit(&'a dyn TransitDecrypt),
    /// Two or three Shamir shares of the manifest epoch.
    Shamir(&'a [Share]),
}

/// Restore one backup object. Verification order is binding: hybrid
/// signatures first, then every chunk content hash and the Merkle
/// root, only then DEK unwrap and decryption, finally plaintext
/// length + BLAKE3. Nothing is released on any failure.
pub fn restore_object(
    merkle_root_expected: &[u8; 32],
    store: &dyn GetStore,
    verifier: &HybridVerifier,
    dek_source: DekSource<'_>,
) -> Result<Vec<u8>, Error> {
    let stored = store.get(&manifest_key(merkle_root_expected))?;
    let manifest = Manifest::decode_signed(&stored, verifier)?;
    if !crate::ct_eq(&manifest.merkle_root, merkle_root_expected) {
        return Err(Error::Tampered);
    }
    let leaves: Vec<[u8; 32]> = manifest.chunks.iter().map(|(h, _)| *h).collect();
    if !crate::ct_eq(&merkle_root(&leaves), &manifest.merkle_root) {
        return Err(Error::Tampered);
    }
    let mut cipher_chunks = Vec::with_capacity(manifest.chunks.len());
    for (chunk_hash, len) in &manifest.chunks {
        let bytes = store.get(&chunk_key(chunk_hash))?;
        if bytes.len() as u64 != u64::from(*len) || !crate::ct_eq(&hash(&bytes), chunk_hash) {
            return Err(Error::Tampered);
        }
        cipher_chunks.push(bytes);
    }
    let mut dek = match dek_source {
        DekSource::Transit(transit) => transit.unwrap(
            &transit_context(manifest.epoch, &manifest.object_id, manifest.alg),
            &manifest.transit_wrap,
        )?,
        DekSource::Shamir(shares) => {
            if shares.iter().any(|s| s.epoch != manifest.epoch) {
                return Err(Error::Shares);
            }
            let mut root = shamir_combine(shares)?;
            let dek = dr_unwrap(
                &root,
                manifest.epoch,
                &manifest.object_id,
                manifest.alg,
                &manifest.dr_wrap,
            );
            root.zeroize();
            dek?
        }
    };
    let chunk_size = manifest.chunk_size as usize;
    let mut plaintext = Vec::with_capacity(manifest.total_len as usize);
    let result = (|| -> Result<Vec<u8>, Error> {
        for (index, cipher_text) in cipher_chunks.iter().enumerate() {
            let is_final = index + 1 == cipher_chunks.len();
            let plain_len = if is_final {
                let done = index * chunk_size;
                (manifest.total_len as usize)
                    .checked_sub(done)
                    .ok_or(Error::Tampered)?
            } else {
                chunk_size
            };
            if plain_len > chunk_size || (!is_final && plain_len != chunk_size) {
                return Err(Error::Tampered);
            }
            let aad = chunk_aad(
                &manifest.object_id,
                manifest.alg,
                index as u64,
                is_final,
                plain_len as u32,
            );
            let mut subkey =
                chunk_key_material(&dek, &manifest.object_id, manifest.alg, index as u64);
            let plain_chunk = aead_decrypt(manifest.alg, &subkey, index as u64, &aad, cipher_text);
            subkey.zeroize();
            let plain_chunk = plain_chunk?;
            if plain_chunk.len() != plain_len {
                return Err(Error::Tampered);
            }
            plaintext.extend_from_slice(&plain_chunk);
        }
        if plaintext.len() as u64 != manifest.total_len
            || !crate::ct_eq(&hash(&plaintext), &manifest.plain_hash)
        {
            return Err(Error::Tampered);
        }
        Ok(plaintext)
    })();
    dek.zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{collections::BTreeMap, vec};
    use core::cell::RefCell;

    /// Deterministic entropy mock (CI only): distinct bytes per call.
    struct MockEntropy(u8);
    impl Entropy for MockEntropy {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
            for byte in out.iter_mut() {
                self.0 = self.0.wrapping_add(1);
                *byte = self.0;
            }
            Ok(())
        }
    }

    /// Mock OpenBao Transit: AES-256-GCM-SIV under a KEK with the
    /// context as AAD, mirroring derived-key context binding. The
    /// encrypt and decrypt capabilities are separate types, as the
    /// OpenBao policies are separate identities.
    struct MockTransitEncrypt([u8; 32]);
    struct MockTransitDecrypt([u8; 32]);
    impl TransitEncrypt for MockTransitEncrypt {
        fn wrap(&self, context: &[u8], dek: &[u8; 32]) -> Result<Vec<u8>, Error> {
            // SIV: deterministic nonce is safe for this mock.
            aead_encrypt(Alg::Aes256GcmSiv, &self.0, 0, context, dek).map_err(|_| Error::Transit)
        }
    }
    impl TransitDecrypt for MockTransitDecrypt {
        fn unwrap(&self, context: &[u8], wrapped: &[u8]) -> Result<[u8; 32], Error> {
            let plain = aead_decrypt(Alg::Aes256GcmSiv, &self.0, 0, context, wrapped)
                .map_err(|_| Error::Transit)?;
            plain.as_slice().try_into().map_err(|_| Error::Transit)
        }
    }

    /// Mock S3 with Object Lock semantics: put-if-absent, overwrite
    /// refused. `tamper` simulates a hostile/corrupt store backend.
    #[derive(Default)]
    struct MockS3 {
        objects: RefCell<BTreeMap<String, Vec<u8>>>,
    }
    impl PutStore for MockS3 {
        fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<(), Error> {
            let mut objects = self.objects.borrow_mut();
            match objects.get(key) {
                Some(existing) if existing == bytes => Ok(()), // idempotent re-put
                Some(_) => Err(Error::Store),
                None => {
                    objects.insert(String::from(key), bytes.to_vec());
                    Ok(())
                }
            }
        }
    }
    impl GetStore for MockS3 {
        fn get(&self, key: &str) -> Result<Vec<u8>, Error> {
            self.objects.borrow().get(key).cloned().ok_or(Error::Store)
        }
    }
    impl MockS3 {
        fn tamper(&self, key: &str) {
            let mut objects = self.objects.borrow_mut();
            let bytes = objects.get_mut(key).expect("object exists");
            bytes[0] ^= 0xff;
        }
        fn remove(&self, key: &str) {
            self.objects.borrow_mut().remove(key);
        }
    }

    struct Fixture {
        store: MockS3,
        signer: HybridSigner,
        verifier: HybridVerifier,
        dr_root: [u8; 32],
        shares: [Share; 3],
        manifest: Manifest,
        plaintext: Vec<u8>,
    }

    fn fixture(alg: Alg) -> Fixture {
        let store = MockS3::default();
        let signer = HybridSigner::from_seeds([7u8; 32], [9u8; 32]);
        let verifier = signer.verifier();
        let dr_root = [42u8; 32];
        let shares = shamir_split(&dr_root, 3).unwrap();
        // 200 bytes over 64-byte chunks: 3 full + 8-byte final chunk.
        let plaintext: Vec<u8> = (0..200u32).map(|i| (i % 251) as u8).collect();
        let params = SealParams {
            alg,
            chunk_size: 64,
            object_id: [1u8; 16],
            prev_root: Some([5u8; 32]),
            epoch: 3,
            dr_root: &dr_root,
        };
        let manifest = seal_object(
            &plaintext,
            &params,
            &mut MockEntropy(0),
            &MockTransitEncrypt([3u8; 32]),
            &signer,
            &store,
        )
        .unwrap();
        Fixture {
            store,
            signer,
            verifier,
            dr_root,
            shares,
            manifest,
            plaintext,
        }
    }

    #[test]
    fn roundtrip_both_algorithms_via_transit() {
        for alg in [Alg::Aes256GcmSiv, Alg::XChaCha20Poly1305] {
            let f = fixture(alg);
            assert_eq!(f.manifest.chunks.len(), 4);
            let restored = restore_object(
                &f.manifest.merkle_root,
                &f.store,
                &f.verifier,
                DekSource::Transit(&MockTransitDecrypt([3u8; 32])),
            )
            .unwrap();
            assert_eq!(restored, f.plaintext);
        }
    }

    #[test]
    fn restore_via_any_two_of_three_shares() {
        let f = fixture(Alg::Aes256GcmSiv);
        for pair in [[0usize, 1], [0, 2], [1, 2]] {
            let shares = vec![f.shares[pair[0]].clone(), f.shares[pair[1]].clone()];
            let restored = restore_object(
                &f.manifest.merkle_root,
                &f.store,
                &f.verifier,
                DekSource::Shamir(&shares),
            )
            .unwrap();
            assert_eq!(restored, f.plaintext);
        }
        // All three, cross-checked.
        let restored = restore_object(
            &f.manifest.merkle_root,
            &f.store,
            &f.verifier,
            DekSource::Shamir(&f.shares),
        )
        .unwrap();
        assert_eq!(restored, f.plaintext);
        // Serialised shares survive offline custody round-trip.
        let decoded: Vec<Share> = f
            .shares
            .iter()
            .map(|s| Share::decode(&s.encode()).unwrap())
            .collect();
        assert_eq!(shamir_combine(&decoded[..2]).unwrap(), f.dr_root);
    }

    #[test]
    fn one_share_duplicate_and_wrong_epoch_are_refused() {
        let f = fixture(Alg::Aes256GcmSiv);
        assert_eq!(shamir_combine(&f.shares[..1]), Err(Error::Shares));
        let dup = vec![f.shares[0].clone(), f.shares[0].clone()];
        assert_eq!(shamir_combine(&dup), Err(Error::Shares));
        let mut wrong_epoch = f.shares[1].clone();
        wrong_epoch.epoch = 4;
        wrong_epoch.tag = Share::tag_for(4, wrong_epoch.index, &wrong_epoch.y);
        assert_eq!(
            shamir_combine(&[f.shares[0].clone(), wrong_epoch]),
            Err(Error::Shares)
        );
        // Corrupted share bytes fail the tag before reconstruction.
        let mut encoded = f.shares[0].encode();
        encoded[10] ^= 1;
        assert_eq!(Share::decode(&encoded), Err(Error::Shares));
        // A forged share (valid tag, wrong y) reconstructs a wrong
        // root and the AEAD DR wrap refuses it: no plaintext.
        let mut forged = f.shares[1].clone();
        forged.y[0] ^= 1;
        forged.tag = Share::tag_for(forged.epoch, forged.index, &forged.y);
        let shares = vec![f.shares[0].clone(), forged];
        assert_eq!(
            restore_object(
                &f.manifest.merkle_root,
                &f.store,
                &f.verifier,
                DekSource::Shamir(&shares)
            ),
            Err(Error::Decrypt)
        );
    }

    #[test]
    fn tampered_chunk_manifest_and_missing_chunk_are_detected() {
        // Chunk tamper: content address no longer matches.
        let f = fixture(Alg::Aes256GcmSiv);
        f.store.tamper(&chunk_key(&f.manifest.chunks[1].0));
        assert_eq!(
            restore_object(
                &f.manifest.merkle_root,
                &f.store,
                &f.verifier,
                DekSource::Transit(&MockTransitDecrypt([3u8; 32])),
            ),
            Err(Error::Tampered)
        );
        // Manifest tamper: hybrid signature fails.
        let f = fixture(Alg::Aes256GcmSiv);
        f.store.tamper(&manifest_key(&f.manifest.merkle_root));
        assert!(matches!(
            restore_object(
                &f.manifest.merkle_root,
                &f.store,
                &f.verifier,
                DekSource::Transit(&MockTransitDecrypt([3u8; 32])),
            ),
            Err(Error::Signature) | Err(Error::Malformed)
        ));
        // Missing chunk: hard error, no partial plaintext.
        let f = fixture(Alg::XChaCha20Poly1305);
        f.store.remove(&chunk_key(&f.manifest.chunks[0].0));
        assert_eq!(
            restore_object(
                &f.manifest.merkle_root,
                &f.store,
                &f.verifier,
                DekSource::Shamir(&f.shares[..2]),
            ),
            Err(Error::Store)
        );
    }

    #[test]
    fn either_signature_leg_alone_never_verifies() {
        let f = fixture(Alg::Aes256GcmSiv);
        let stored = f.store.get(&manifest_key(&f.manifest.merkle_root)).unwrap();
        // Flip a byte in the trailing ML-DSA-65 signature.
        let mut bad_ml = stored.clone();
        let last = bad_ml.len() - 1;
        bad_ml[last] ^= 1;
        assert_eq!(
            Manifest::decode_signed(&bad_ml, &f.verifier),
            Err(Error::Signature)
        );
        // Flip a byte in the Ed25519 signature (64 bytes + 4-byte ML
        // length prefix + 3309-byte ML signature before the end).
        let mut bad_ed = stored.clone();
        let ed_pos = bad_ed.len() - 4 - 3309 - 64;
        bad_ed[ed_pos] ^= 1;
        assert_eq!(
            Manifest::decode_signed(&bad_ed, &f.verifier),
            Err(Error::Signature)
        );
        // Wrong pinned verifier (different signer) is refused.
        let other = HybridSigner::from_seeds([8u8; 32], [9u8; 32]).verifier();
        assert_eq!(
            Manifest::decode_signed(&stored, &other),
            Err(Error::Signature)
        );
        // Truncation and trailing garbage are malformed, never parsed.
        assert_eq!(
            Manifest::decode_signed(&stored[..stored.len() - 1], &f.verifier),
            Err(Error::Malformed)
        );
        let mut trailing = stored;
        trailing.push(0);
        assert_eq!(
            Manifest::decode_signed(&trailing, &f.verifier),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn object_lock_refuses_overwrite_and_dek_is_per_object() {
        let f = fixture(Alg::Aes256GcmSiv);
        let key = chunk_key(&f.manifest.chunks[0].0);
        assert_eq!(
            f.store.put_if_absent(&key, b"attacker bytes"),
            Err(Error::Store)
        );
        // Same plaintext sealed again gets a fresh DEK: different
        // chunk addresses and wraps (no cross-object equality leak).
        let params = SealParams {
            alg: Alg::Aes256GcmSiv,
            chunk_size: 64,
            object_id: [2u8; 16],
            prev_root: Some(f.manifest.merkle_root),
            epoch: 3,
            dr_root: &f.dr_root,
        };
        let second = seal_object(
            &f.plaintext,
            &params,
            &mut MockEntropy(50),
            &MockTransitEncrypt([3u8; 32]),
            &f.signer,
            &f.store,
        )
        .unwrap();
        assert_ne!(second.chunks, f.manifest.chunks);
        assert_ne!(second.transit_wrap, f.manifest.transit_wrap);
        assert_eq!(second.prev_root, Some(f.manifest.merkle_root));
    }

    #[test]
    fn empty_and_exact_boundary_objects_roundtrip() {
        for plaintext in [Vec::new(), vec![9u8; 128]] {
            let store = MockS3::default();
            let signer = HybridSigner::from_seeds([7u8; 32], [9u8; 32]);
            let dr_root = [42u8; 32];
            let params = SealParams {
                alg: Alg::XChaCha20Poly1305,
                chunk_size: 64,
                object_id: [3u8; 16],
                prev_root: None,
                epoch: 3,
                dr_root: &dr_root,
            };
            let manifest = seal_object(
                &plaintext,
                &params,
                &mut MockEntropy(0),
                &MockTransitEncrypt([3u8; 32]),
                &signer,
                &store,
            )
            .unwrap();
            let restored = restore_object(
                &manifest.merkle_root,
                &store,
                &signer.verifier(),
                DekSource::Transit(&MockTransitDecrypt([3u8; 32])),
            )
            .unwrap();
            assert_eq!(restored, plaintext);
        }
    }

    #[test]
    fn wrong_transit_context_or_key_cannot_unwrap() {
        let f = fixture(Alg::Aes256GcmSiv);
        assert_eq!(
            restore_object(
                &f.manifest.merkle_root,
                &f.store,
                &f.verifier,
                DekSource::Transit(&MockTransitDecrypt([4u8; 32])),
            ),
            Err(Error::Transit)
        );
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(64))]
        /// Any root/epoch/CSPRNG seed: every 2-of-3 pair and the
        /// cross-checked triple reconstruct exactly; one share and
        /// duplicates are refused; serialised shares round-trip and
        /// a flipped byte fails the corruption tag.
        #[test]
        fn prop_shamir_two_of_three(
            root in proptest::array::uniform32(proptest::prelude::any::<u8>()),
            seed in proptest::array::uniform32(proptest::prelude::any::<u8>()),
            epoch in proptest::prelude::any::<u64>(),
            pair in 0usize..3,
        ) {
            use rand_core::SeedableRng as _;
            let shares = shamir_split_with_rng(
                &root,
                epoch,
                rand_chacha::ChaCha20Rng::from_seed(seed),
            )
            .unwrap();
            proptest::prop_assert_eq!(
                [shares[0].index, shares[1].index, shares[2].index],
                [1, 2, 3]
            );
            let pairs = [[0usize, 1], [0, 2], [1, 2]];
            let chosen = pairs[pair];
            let subset = vec![shares[chosen[0]].clone(), shares[chosen[1]].clone()];
            proptest::prop_assert_eq!(shamir_combine(&subset).unwrap(), root);
            proptest::prop_assert_eq!(shamir_combine(&shares).unwrap(), root);
            proptest::prop_assert_eq!(shamir_combine(&shares[..1]), Err(Error::Shares));
            let dup = vec![shares[0].clone(), shares[0].clone()];
            proptest::prop_assert_eq!(shamir_combine(&dup), Err(Error::Shares));
            for share in &shares {
                let decoded = Share::decode(&share.encode()).unwrap();
                proptest::prop_assert_eq!(&decoded, share);
                let mut corrupted = share.encode();
                corrupted[20] ^= 1;
                proptest::prop_assert_eq!(Share::decode(&corrupted), Err(Error::Shares));
            }
            // A share from another epoch (valid tag) is refused.
            let other = shamir_split_with_rng(
                &root,
                epoch.wrapping_add(1),
                rand_chacha::ChaCha20Rng::from_seed(seed),
            )
            .unwrap();
            let mixed = vec![shares[0].clone(), other[1].clone()];
            proptest::prop_assert_eq!(shamir_combine(&mixed), Err(Error::Shares));
        }
    }
}
