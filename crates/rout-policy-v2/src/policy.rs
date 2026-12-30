//! ROUT-POLICY-V2 canonical wire format (fixed order, big-endian, exactly
//! one encoding per policy, no trailing bytes):
//!
//! ```text
//! magic              8   "ROUTPOL2"   (V1 "ROUTPOL1" is rejected: no downgrade)
//! version            1   = 2
//! flags              1   bit0 Native-Only Lock, bit1 PGP present,
//!                        bit2 WebAuthn COSE envelope present; rest MUST be 0
//! sig_alg_pair       2   fixed [0x01, 0x02] = Ed25519 AND ML-DSA-65
//! policy_epoch       8   u64 monotone (anti-rollback)
//! issued_at          8   u64 unix seconds
//! expires_at         8   u64, > issued_at, span <= 366 days
//! subject            2+  u16 len (1..=64) + ASCII handle
//! mail_bcc           2+  u16 len (0..=254) + ASCII address; 0 = no BCC
//! pgp_fingerprint   32   zero iff bit1 clear, non-zero iff set
//! prev_anchor_hash  32   previous policy anchor (hash chain)
//! log_tree_size      8   u64 RFC 6962 tree size at checkpoint
//! checkpoint_root   32   RFC 6962 root hash bound into the signed object
//! cose_key_hash     32   SHA-256(COSE_Key bytes); zero iff bit2 clear
//! cose_alg           4   i32 COSE alg; 0 iff bit2 clear, else allowlisted
//! signer_key_id     16   identifies the pinned hybrid key pair
//! --- canonical ends; both signatures are over the canonical bytes ---
//! ed25519_sig       64   over "ROUT-POLICY-V2\0" || canonical
//! ml_dsa65_sig    3309   ML-DSA-65 over canonical, ctx "ROUT-POLICY-V2"
//! ```
//! Both signature slots are fixed-size and mandatory. Acceptance is AND:
//! either signature failing rejects the whole object and leaves store
//! state untouched (fail-closed).

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use ml_dsa::{MlDsa65, Signature as MlDsaSignature, VerifyingKey as MlDsaVerifyingKey};
use sha2::{Digest, Sha256};

use crate::checkpoint;
use crate::cose::{cose_alg_allowed, parse_cose_key, CoseKey};

pub const MAGIC: &[u8; 8] = b"ROUTPOL2";
pub const VERSION: u8 = 2;
pub const FLAG_NATIVE_ONLY_LOCK: u8 = 0b0000_0001;
pub const FLAG_PGP_PRESENT: u8 = 0b0000_0010;
pub const FLAG_COSE_PRESENT: u8 = 0b0000_0100;
const KNOWN_FLAGS: u8 = FLAG_NATIVE_ONLY_LOCK | FLAG_PGP_PRESENT | FLAG_COSE_PRESENT;
/// Fixed algorithm pair: 0x01 Ed25519, 0x02 ML-DSA-65. Any other pair
/// (including a single-algorithm or swapped pair) is non-canonical.
pub const SIG_ALG_PAIR: [u8; 2] = [0x01, 0x02];
pub const MAX_CANONICAL_BYTES: usize = 1024;
pub const MAX_SUBJECT_LEN: usize = 64;
pub const MAX_BCC_LEN: usize = 254;
pub const ED25519_SIG_LEN: usize = 64;
pub const ML_DSA65_SIG_LEN: usize = 3309;
pub const ML_DSA65_VK_LEN: usize = 1952;
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + ML_DSA65_SIG_LEN;
pub const MAX_SIGNED_BYTES: usize = MAX_CANONICAL_BYTES + HYBRID_SIG_LEN;
pub const MAX_VALIDITY_SECS: u64 = 366 * 24 * 3600;
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
const ED_DOMAIN: &[u8] = b"ROUT-POLICY-V2\0";
const MLDSA_CTX: &[u8] = b"ROUT-POLICY-V2";
const ANCHOR_DOMAIN: &[u8] = b"ROUT-POLICY-ANCHOR-V2\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    TooLarge,
    Truncated,
    BadMagic,
    BadVersion(u8),
    ReservedFlags(u8),
    /// Algorithm pair is not exactly Ed25519 AND ML-DSA-65 (downgrade).
    AlgDowngrade([u8; 2]),
    TrailingBytes,
    SubjectInvalid,
    BccInvalid,
    PgpFlagMismatch,
    CoseFlagMismatch,
    CoseAlgNotAllowed(i32),
    CoseEnvelopeMismatch,
    ValidityWindowInvalid,
    Expired,
    NotYetValid,
    /// At least one of the two hybrid signatures failed (AND semantics;
    /// deliberately not distinguishing which one to callers).
    BadHybridSignature,
    Rollback {
        accepted: u64,
        offered: u64,
    },
    ChainMismatch,
    /// Checkpoint tree shrank, or same size with a different root
    /// (equivocation), or growth without a valid consistency proof.
    CheckpointRollback,
    CheckpointProofInvalid,
    NativeOnlyLock,
}

impl core::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PolicyError {}

// ---------------------------------------------------------------------------
// Pure decision functions. These are the compositional Kani targets: small,
// loop-free or explicitly bounded, no allocation, no crypto. The crypto
// verify calls are the only abstracted step (KAT-tested separately); every
// accept/reject decision around them is proved over these functions and
// over `accept_signed` with an oracle verifier (see kani_harnesses.rs).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochDecision {
    AcceptNew,
    IdempotentRedelivery,
    Rollback,
}

/// Monotone epoch rule: strictly greater wins; equal is only the exact
/// same anchor (idempotent re-delivery); everything else is rollback.
pub fn epoch_decision(
    has_accepted: bool,
    accepted_epoch: u64,
    offered_epoch: u64,
    same_anchor: bool,
) -> EpochDecision {
    if !has_accepted {
        return EpochDecision::AcceptNew;
    }
    if offered_epoch > accepted_epoch {
        EpochDecision::AcceptNew
    } else if offered_epoch == accepted_epoch && same_anchor {
        EpochDecision::IdempotentRedelivery
    } else {
        EpochDecision::Rollback
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointDecision {
    /// First checkpoint seen, or identical (size, root) re-assertion.
    AcceptSameOrFirst,
    /// Tree grew: acceptable only with a valid RFC 6962 consistency proof.
    AcceptGrowthWithProof,
    /// Shrinkage or same-size different root: rollback / equivocation.
    Reject,
}

pub fn checkpoint_decision(
    has_checkpoint: bool,
    old_size: u64,
    new_size: u64,
    same_root: bool,
) -> CheckpointDecision {
    if !has_checkpoint {
        return CheckpointDecision::AcceptSameOrFirst;
    }
    if new_size < old_size {
        CheckpointDecision::Reject
    } else if new_size == old_size {
        if same_root {
            CheckpointDecision::AcceptSameOrFirst
        } else {
            CheckpointDecision::Reject
        }
    } else {
        CheckpointDecision::AcceptGrowthWithProof
    }
}

/// Native-Only Lock decision: web is denied iff the signed lock is set.
pub fn native_lock_allows(native_only_lock: bool, is_web_client: bool) -> bool {
    !(native_only_lock && is_web_client)
}

pub fn flags_ok(flags: u8) -> bool {
    flags & !KNOWN_FLAGS == 0
}

pub fn alg_pair_ok(pair: [u8; 2]) -> bool {
    pair == SIG_ALG_PAIR
}

/// Bounded, index-loop validators (CBMC-friendly; no iterators/memchr).
pub fn valid_subject(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > MAX_SUBJECT_LEN {
        return false;
    }
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        let ok = b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' || b == b'@';
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

pub fn valid_bcc(s: &[u8]) -> bool {
    if s.is_empty() {
        return true; // explicitly no BCC
    }
    if s.len() > MAX_BCC_LEN {
        return false;
    }
    let mut at_count = 0usize;
    let mut at_pos = 0usize;
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        // Header-injection-shaped values can never be canonical.
        if !b.is_ascii_graphic() || b == b'<' || b == b'>' || b == b'"' || b == b',' || b == b';' {
            return false;
        }
        if b == b'@' {
            at_count += 1;
            at_pos = i;
        }
        i += 1;
    }
    if at_count != 1 || at_pos == 0 || at_pos + 1 >= s.len() {
        return false;
    }
    // Domain must contain a dot, not leading/trailing.
    let domain = &s[at_pos + 1..];
    if domain[0] == b'.' || domain[domain.len() - 1] == b'.' {
        return false;
    }
    let mut has_dot = false;
    let mut j = 0;
    while j < domain.len() {
        if domain[j] == b'.' {
            has_dot = true;
        }
        j += 1;
    }
    has_dot
}

fn check_validity(issued_at: u64, expires_at: u64) -> Result<(), PolicyError> {
    if expires_at <= issued_at || expires_at - issued_at > MAX_VALIDITY_SECS {
        return Err(PolicyError::ValidityWindowInvalid);
    }
    Ok(())
}

fn is_zero32(a: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    let mut i = 0;
    while i < 32 {
        acc |= a[i];
        i += 1;
    }
    acc == 0
}

// ---------------------------------------------------------------------------
// Owned policy (encoding side) + borrowed parsed view (zero-copy).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub native_only_lock: bool,
    pub policy_epoch: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub subject: String,
    pub mail_bcc: String,
    pub pgp_fingerprint: Option<[u8; 32]>,
    pub prev_anchor_hash: [u8; 32],
    pub log_tree_size: u64,
    pub checkpoint_root: [u8; 32],
    /// (SHA-256 of COSE_Key bytes, COSE alg) for the bound passkey.
    pub webauthn_cose: Option<([u8; 32], i32)>,
    pub signer_key_id: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPolicy<'a> {
    pub native_only_lock: bool,
    pub policy_epoch: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub subject: &'a [u8],
    pub mail_bcc: &'a [u8],
    pub pgp_fingerprint: Option<[u8; 32]>,
    pub prev_anchor_hash: [u8; 32],
    pub log_tree_size: u64,
    pub checkpoint_root: [u8; 32],
    pub webauthn_cose: Option<([u8; 32], i32)>,
    pub signer_key_id: [u8; 16],
    pub canonical: &'a [u8],
}

impl Policy {
    /// Deterministic canonical encoding into a caller buffer (zero-alloc).
    /// Returns bytes written. Validates exactly what the parser validates.
    pub fn encode_canonical_into(&self, out: &mut [u8]) -> Result<usize, PolicyError> {
        if !valid_subject(self.subject.as_bytes()) {
            return Err(PolicyError::SubjectInvalid);
        }
        if !valid_bcc(self.mail_bcc.as_bytes()) {
            return Err(PolicyError::BccInvalid);
        }
        check_validity(self.issued_at, self.expires_at)?;
        if let Some(fp) = &self.pgp_fingerprint {
            if is_zero32(fp) {
                return Err(PolicyError::PgpFlagMismatch);
            }
        }
        if let Some((hash, alg)) = &self.webauthn_cose {
            if is_zero32(hash) {
                return Err(PolicyError::CoseFlagMismatch);
            }
            if !cose_alg_allowed(*alg) {
                return Err(PolicyError::CoseAlgNotAllowed(*alg));
            }
        }
        let mut flags = 0u8;
        if self.native_only_lock {
            flags |= FLAG_NATIVE_ONLY_LOCK;
        }
        if self.pgp_fingerprint.is_some() {
            flags |= FLAG_PGP_PRESENT;
        }
        if self.webauthn_cose.is_some() {
            flags |= FLAG_COSE_PRESENT;
        }
        let need = 8
            + 1
            + 1
            + 2
            + 24
            + 2
            + self.subject.len()
            + 2
            + self.mail_bcc.len()
            + 32
            + 32
            + 8
            + 32
            + 32
            + 4
            + 16;
        if out.len() < need || need > MAX_CANONICAL_BYTES {
            return Err(PolicyError::TooLarge);
        }
        let mut p = 0usize;
        let put = |out: &mut [u8], p: &mut usize, bytes: &[u8]| {
            out[*p..*p + bytes.len()].copy_from_slice(bytes);
            *p += bytes.len();
        };
        put(out, &mut p, MAGIC);
        put(out, &mut p, &[VERSION, flags]);
        put(out, &mut p, &SIG_ALG_PAIR);
        put(out, &mut p, &self.policy_epoch.to_be_bytes());
        put(out, &mut p, &self.issued_at.to_be_bytes());
        put(out, &mut p, &self.expires_at.to_be_bytes());
        put(out, &mut p, &(self.subject.len() as u16).to_be_bytes());
        put(out, &mut p, self.subject.as_bytes());
        put(out, &mut p, &(self.mail_bcc.len() as u16).to_be_bytes());
        put(out, &mut p, self.mail_bcc.as_bytes());
        put(out, &mut p, &self.pgp_fingerprint.unwrap_or([0u8; 32]));
        put(out, &mut p, &self.prev_anchor_hash);
        put(out, &mut p, &self.log_tree_size.to_be_bytes());
        put(out, &mut p, &self.checkpoint_root);
        let (cose_hash, cose_alg) = self.webauthn_cose.unwrap_or(([0u8; 32], 0));
        put(out, &mut p, &cose_hash);
        put(out, &mut p, &cose_alg.to_be_bytes());
        put(out, &mut p, &self.signer_key_id);
        debug_assert_eq!(p, need);
        Ok(p)
    }

    pub fn encode_canonical(&self) -> Result<Vec<u8>, PolicyError> {
        let mut buf = vec![0u8; MAX_CANONICAL_BYTES];
        let n = self.encode_canonical_into(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PolicyError> {
        let end = self.pos.checked_add(n).ok_or(PolicyError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(PolicyError::Truncated)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, PolicyError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, PolicyError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u64(&mut self) -> Result<u64, PolicyError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }
    fn i32(&mut self) -> Result<i32, PolicyError> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], PolicyError> {
        let b = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(b);
        Ok(a)
    }
}

/// Zero-allocation canonical parser. Rejects oversize, truncation, reserved
/// flags, any algorithm pair other than Ed25519 AND ML-DSA-65, invalid
/// fields and any trailing byte.
pub fn parse_canonical(buf: &[u8]) -> Result<ParsedPolicy<'_>, PolicyError> {
    if buf.len() > MAX_CANONICAL_BYTES {
        return Err(PolicyError::TooLarge);
    }
    let mut c = Cursor { buf, pos: 0 };
    if c.take(8)? != MAGIC.as_slice() {
        return Err(PolicyError::BadMagic);
    }
    let version = c.u8()?;
    if version != VERSION {
        return Err(PolicyError::BadVersion(version));
    }
    let flags = c.u8()?;
    if !flags_ok(flags) {
        return Err(PolicyError::ReservedFlags(flags));
    }
    let pair = c.array::<2>()?;
    if !alg_pair_ok(pair) {
        return Err(PolicyError::AlgDowngrade(pair));
    }
    let policy_epoch = c.u64()?;
    let issued_at = c.u64()?;
    let expires_at = c.u64()?;
    check_validity(issued_at, expires_at)?;
    let subject_len = c.u16()? as usize;
    if subject_len > MAX_SUBJECT_LEN {
        return Err(PolicyError::SubjectInvalid);
    }
    let subject = c.take(subject_len)?;
    if !valid_subject(subject) {
        return Err(PolicyError::SubjectInvalid);
    }
    let bcc_len = c.u16()? as usize;
    if bcc_len > MAX_BCC_LEN {
        return Err(PolicyError::BccInvalid);
    }
    let mail_bcc = c.take(bcc_len)?;
    if !valid_bcc(mail_bcc) {
        return Err(PolicyError::BccInvalid);
    }
    let fp = c.array::<32>()?;
    let pgp_fingerprint = if flags & FLAG_PGP_PRESENT != 0 {
        if is_zero32(&fp) {
            return Err(PolicyError::PgpFlagMismatch);
        }
        Some(fp)
    } else {
        if !is_zero32(&fp) {
            return Err(PolicyError::PgpFlagMismatch);
        }
        None
    };
    let prev_anchor_hash = c.array::<32>()?;
    let log_tree_size = c.u64()?;
    let checkpoint_root = c.array::<32>()?;
    let cose_hash = c.array::<32>()?;
    let cose_alg = c.i32()?;
    let webauthn_cose = if flags & FLAG_COSE_PRESENT != 0 {
        if is_zero32(&cose_hash) {
            return Err(PolicyError::CoseFlagMismatch);
        }
        if !cose_alg_allowed(cose_alg) {
            return Err(PolicyError::CoseAlgNotAllowed(cose_alg));
        }
        Some((cose_hash, cose_alg))
    } else {
        if !is_zero32(&cose_hash) || cose_alg != 0 {
            return Err(PolicyError::CoseFlagMismatch);
        }
        None
    };
    let signer_key_id = c.array::<16>()?;
    if c.pos != buf.len() {
        return Err(PolicyError::TrailingBytes);
    }
    Ok(ParsedPolicy {
        native_only_lock: flags & FLAG_NATIVE_ONLY_LOCK != 0,
        policy_epoch,
        issued_at,
        expires_at,
        subject,
        mail_bcc,
        pgp_fingerprint,
        prev_anchor_hash,
        log_tree_size,
        checkpoint_root,
        webauthn_cose,
        signer_key_id,
        canonical: buf,
    })
}

/// Anchor hash binding canonical bytes to *both* signatures.
pub fn anchor_hash(
    prev: &[u8; 32],
    canonical: &[u8],
    ed_sig: &[u8; ED25519_SIG_LEN],
    ml_sig: &[u8; ML_DSA65_SIG_LEN],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ANCHOR_DOMAIN);
    h.update(prev);
    h.update(canonical);
    h.update(ed_sig);
    h.update(ml_sig);
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// Hybrid verification seam. Production impl below; Kani substitutes an
// oracle for exactly this call (the verify primitives are KAT-tested).
// ---------------------------------------------------------------------------

pub trait HybridVerifier {
    /// Must return Ok only if BOTH signatures verify over `canonical`.
    fn verify_both(
        &self,
        canonical: &[u8],
        ed_sig: &[u8; ED25519_SIG_LEN],
        ml_sig: &[u8; ML_DSA65_SIG_LEN],
    ) -> Result<(), PolicyError>;
}

pub struct HybridKeys {
    pub ed25519: EdVerifyingKey,
    pub ml_dsa65: MlDsaVerifyingKey<MlDsa65>,
}

impl HybridKeys {
    pub fn from_bytes(
        ed25519: &[u8; 32],
        ml_dsa65_encoded: &[u8; ML_DSA65_VK_LEN],
    ) -> Result<Self, PolicyError> {
        let ed =
            EdVerifyingKey::from_bytes(ed25519).map_err(|_| PolicyError::BadHybridSignature)?;
        let enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(ml_dsa65_encoded.as_slice())
            .map_err(|_| PolicyError::BadHybridSignature)?;
        Ok(Self {
            ed25519: ed,
            ml_dsa65: MlDsaVerifyingKey::<MlDsa65>::decode(&enc),
        })
    }
}

impl HybridVerifier for HybridKeys {
    fn verify_both(
        &self,
        canonical: &[u8],
        ed_sig: &[u8; ED25519_SIG_LEN],
        ml_sig: &[u8; ML_DSA65_SIG_LEN],
    ) -> Result<(), PolicyError> {
        // Ed25519 over domain-separated message, assembled on the stack.
        let mut msg = [0u8; ED_DOMAIN.len() + MAX_CANONICAL_BYTES];
        if canonical.len() > MAX_CANONICAL_BYTES {
            return Err(PolicyError::TooLarge);
        }
        msg[..ED_DOMAIN.len()].copy_from_slice(ED_DOMAIN);
        msg[ED_DOMAIN.len()..ED_DOMAIN.len() + canonical.len()].copy_from_slice(canonical);
        let ed_ok = self
            .ed25519
            .verify_strict(
                &msg[..ED_DOMAIN.len() + canonical.len()],
                &EdSignature::from_bytes(ed_sig),
            )
            .is_ok();
        // ML-DSA-65 with FIPS 204 context binding. Both are always
        // evaluated; acceptance is AND, never OR.
        let ml_ok = match MlDsaSignature::<MlDsa65>::try_from(ml_sig.as_slice()) {
            Ok(sig) => self
                .ml_dsa65
                .verify_with_context(canonical, MLDSA_CTX, &sig),
            Err(_) => false,
        };
        if ed_ok && ml_ok {
            Ok(())
        } else {
            Err(PolicyError::BadHybridSignature)
        }
    }
}

// ---------------------------------------------------------------------------
// Monotone store with checkpoint binding. Fixed-size state, no allocation.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedPolicy {
    pub policy_epoch: u64,
    pub native_only_lock: bool,
    pub subject: [u8; MAX_SUBJECT_LEN],
    pub subject_len: usize,
    pub mail_bcc: [u8; MAX_BCC_LEN],
    pub mail_bcc_len: usize,
    pub pgp_fingerprint: Option<[u8; 32]>,
    pub webauthn_cose: Option<([u8; 32], i32)>,
    pub anchor_hash: [u8; 32],
    pub log_tree_size: u64,
    pub checkpoint_root: [u8; 32],
}

impl AcceptedPolicy {
    pub fn subject(&self) -> &[u8] {
        &self.subject[..self.subject_len]
    }
    pub fn mail_bcc(&self) -> &[u8] {
        &self.mail_bcc[..self.mail_bcc_len]
    }
}

#[derive(Debug, Clone, Default)]
pub struct MonotoneStore {
    accepted_epoch: Option<u64>,
    head: [u8; 32],
    checkpoint_size: Option<u64>,
    checkpoint_root: [u8; 32],
}

impl MonotoneStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_persisted(
        accepted_epoch: u64,
        head: [u8; 32],
        checkpoint_size: u64,
        checkpoint_root: [u8; 32],
    ) -> Self {
        Self {
            accepted_epoch: Some(accepted_epoch),
            head,
            checkpoint_size: Some(checkpoint_size),
            checkpoint_root,
        }
    }
    pub fn accepted_epoch(&self) -> Option<u64> {
        self.accepted_epoch
    }
    pub fn head(&self) -> [u8; 32] {
        self.head
    }
    pub fn checkpoint(&self) -> Option<(u64, [u8; 32])> {
        self.checkpoint_size.map(|s| (s, self.checkpoint_root))
    }

    /// Accept `canonical || ed_sig(64) || ml_dsa65_sig(3309)`.
    /// `consistency_proof` is required iff the bound checkpoint tree grew
    /// since the last accepted policy (RFC 6962 §2.1.4.2); it is verified
    /// against the previously accepted root and the newly bound root, so a
    /// compromised log/web/DB tier cannot silently fork or roll back the
    /// checkpoint. State changes only on full success.
    pub fn accept_signed<V: HybridVerifier>(
        &mut self,
        signed: &[u8],
        verifier: &V,
        now: u64,
        consistency_proof: &[[u8; 32]],
    ) -> Result<AcceptedPolicy, PolicyError> {
        if signed.len() > MAX_SIGNED_BYTES {
            return Err(PolicyError::TooLarge);
        }
        if signed.len() <= HYBRID_SIG_LEN {
            return Err(PolicyError::Truncated);
        }
        let (canonical, sigs) = signed.split_at(signed.len() - HYBRID_SIG_LEN);
        let mut ed_sig = [0u8; ED25519_SIG_LEN];
        ed_sig.copy_from_slice(&sigs[..ED25519_SIG_LEN]);
        let mut ml_sig = [0u8; ML_DSA65_SIG_LEN];
        ml_sig.copy_from_slice(&sigs[ED25519_SIG_LEN..]);
        let parsed = parse_canonical(canonical)?;
        verifier.verify_both(canonical, &ed_sig, &ml_sig)?;
        if now > parsed.expires_at {
            return Err(PolicyError::Expired);
        }
        if parsed.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(PolicyError::NotYetValid);
        }
        // Fail-fast ordering: every decision that does not need the anchor
        // hash is made before hashing attacker-supplied bytes. Strictly
        // lower epoch is rollback regardless of anchor; a new epoch must
        // extend the current head. Only equal-epoch (idempotent vs
        // conflict) needs the anchor, computed below.
        if let Some(accepted) = self.accepted_epoch {
            if parsed.policy_epoch < accepted {
                return Err(PolicyError::Rollback {
                    accepted,
                    offered: parsed.policy_epoch,
                });
            }
            if parsed.policy_epoch > accepted && parsed.prev_anchor_hash != self.head {
                return Err(PolicyError::ChainMismatch);
            }
        } else if parsed.prev_anchor_hash != self.head {
            return Err(PolicyError::ChainMismatch);
        }
        // Checkpoint anti-rollback / anti-equivocation binding.
        match checkpoint_decision(
            self.checkpoint_size.is_some(),
            self.checkpoint_size.unwrap_or(0),
            parsed.log_tree_size,
            self.checkpoint_root == parsed.checkpoint_root,
        ) {
            CheckpointDecision::Reject => return Err(PolicyError::CheckpointRollback),
            CheckpointDecision::AcceptSameOrFirst => {}
            CheckpointDecision::AcceptGrowthWithProof => {
                let old_size = self.checkpoint_size.unwrap_or(0);
                if !checkpoint::verify_consistency(
                    old_size,
                    parsed.log_tree_size,
                    consistency_proof,
                    &self.checkpoint_root,
                    &parsed.checkpoint_root,
                ) {
                    return Err(PolicyError::CheckpointProofInvalid);
                }
            }
        }
        let anchor = anchor_hash(&parsed.prev_anchor_hash, canonical, &ed_sig, &ml_sig);
        if self.accepted_epoch == Some(parsed.policy_epoch) {
            // Equal epoch: exact re-delivery is idempotent, anything else
            // is a rollback/conflict attempt.
            return match epoch_decision(
                true,
                parsed.policy_epoch,
                parsed.policy_epoch,
                self.head == anchor,
            ) {
                EpochDecision::IdempotentRedelivery => Ok(Self::accepted(&parsed, anchor)),
                _ => Err(PolicyError::Rollback {
                    accepted: parsed.policy_epoch,
                    offered: parsed.policy_epoch,
                }),
            };
        }
        let out = Self::accepted(&parsed, anchor);
        self.accepted_epoch = Some(parsed.policy_epoch);
        self.head = anchor;
        self.checkpoint_size = Some(parsed.log_tree_size);
        self.checkpoint_root = parsed.checkpoint_root;
        Ok(out)
    }

    fn accepted(p: &ParsedPolicy<'_>, anchor: [u8; 32]) -> AcceptedPolicy {
        let mut subject = [0u8; MAX_SUBJECT_LEN];
        subject[..p.subject.len()].copy_from_slice(p.subject);
        let mut mail_bcc = [0u8; MAX_BCC_LEN];
        mail_bcc[..p.mail_bcc.len()].copy_from_slice(p.mail_bcc);
        AcceptedPolicy {
            policy_epoch: p.policy_epoch,
            native_only_lock: p.native_only_lock,
            subject,
            subject_len: p.subject.len(),
            mail_bcc,
            mail_bcc_len: p.mail_bcc.len(),
            pgp_fingerprint: p.pgp_fingerprint,
            webauthn_cose: p.webauthn_cose,
            anchor_hash: anchor,
            log_tree_size: p.log_tree_size,
            checkpoint_root: p.checkpoint_root,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    Native,
    Web,
}

pub fn authorize_client(policy: &AcceptedPolicy, client: ClientKind) -> Result<(), PolicyError> {
    if native_lock_allows(policy.native_only_lock, client == ClientKind::Web) {
        Ok(())
    } else {
        Err(PolicyError::NativeOnlyLock)
    }
}

/// Destination comes from the accepted signed policy only; a DB/web-proposed
/// value is accepted as an argument so call sites cannot fall back to it,
/// and is deliberately ignored (no silent BCC).
pub fn effective_bcc<'a>(
    policy: &'a AcceptedPolicy,
    _db_proposed: Option<&str>,
) -> Option<&'a [u8]> {
    if policy.mail_bcc_len == 0 {
        None
    } else {
        Some(policy.mail_bcc())
    }
}

pub fn effective_pgp_fingerprint(
    policy: &AcceptedPolicy,
    _db_proposed: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    policy.pgp_fingerprint
}

/// Verify a presented WebAuthn COSE_Key envelope against the binding inside
/// the accepted signed policy: exact SHA-256 of the envelope bytes and the
/// exact COSE algorithm must match; the envelope itself must parse as a
/// canonical allowlisted COSE_Key. A swapped passkey (different bytes or
/// downgraded alg) is rejected even if the DB proposes it.
pub fn verify_webauthn_envelope<'a>(
    policy: &AcceptedPolicy,
    cose_key_bytes: &'a [u8],
) -> Result<CoseKey<'a>, PolicyError> {
    let (bound_hash, bound_alg) = policy
        .webauthn_cose
        .ok_or(PolicyError::CoseEnvelopeMismatch)?;
    let key = parse_cose_key(cose_key_bytes)?;
    if key.alg != bound_alg {
        return Err(PolicyError::CoseEnvelopeMismatch);
    }
    let digest: [u8; 32] = Sha256::digest(cose_key_bytes).into();
    if digest != bound_hash {
        return Err(PolicyError::CoseEnvelopeMismatch);
    }
    Ok(key)
}
