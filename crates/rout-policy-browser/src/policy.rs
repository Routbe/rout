//! ROUT-POLICY-V1 canonical binary policy object.
//!
//! Wire format (fixed field order, big-endian, no optional fields, no
//! trailing bytes — exactly one encoding per policy):
//!
//! ```text
//! magic            8   "ROUTPOL1"
//! version          1   = 1
//! flags            1   bit0 Native-Only Lock, bit1 PGP present; rest MUST be 0
//! policy_epoch     8   u64, monotone (anti-rollback)
//! issued_at        8   u64 unix seconds
//! expires_at       8   u64 unix seconds, > issued_at, span <= 366 days
//! subject          2+  u16 length (1..=64) + ASCII handle bytes
//! mail_bcc         2+  u16 length (0..=254) + ASCII address; 0 = no BCC
//! pgp_fingerprint 32   all-zero iff flags.bit1 = 0, non-zero iff bit1 = 1
//! prev_anchor_hash 32   transparency-chain head this policy builds on
//! signer_key_id   16   identifies the pinned signing key (not the key itself)
//! signature       64   Ed25519 over all preceding bytes (signed object only)
//! ```
//!
//! The parser is bounded (total <= 1024 bytes) and zero-copy for the two
//! variable-length fields: it borrows slices from the input buffer.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub const MAGIC: &[u8; 8] = b"ROUTPOL1";
pub const VERSION: u8 = 1;
pub const FLAG_NATIVE_ONLY_LOCK: u8 = 0b0000_0001;
pub const FLAG_PGP_PRESENT: u8 = 0b0000_0010;
const KNOWN_FLAGS: u8 = FLAG_NATIVE_ONLY_LOCK | FLAG_PGP_PRESENT;
pub const MAX_POLICY_BYTES: usize = 1024;
pub const MAX_SUBJECT_LEN: usize = 64;
pub const MAX_BCC_LEN: usize = 254;
pub const SIGNATURE_LEN: usize = 64;
pub const MAX_VALIDITY_SECS: u64 = 366 * 24 * 3600;
/// How far `issued_at` may lie in the future relative to the verifier clock.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
const ANCHOR_DOMAIN: &[u8] = b"ROUT-POLICY-ANCHOR-V1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    TooLarge,
    Truncated,
    BadMagic,
    BadVersion(u8),
    ReservedFlags(u8),
    TrailingBytes,
    SubjectInvalid,
    BccInvalid,
    PgpFlagMismatch,
    ValidityWindowInvalid,
    Expired,
    NotYetValid,
    BadSignature,
    /// Epoch lower than (or equal-but-different from) the accepted epoch.
    Rollback {
        accepted: u64,
        offered: u64,
    },
    /// prev_anchor_hash does not match the current transparency head.
    ChainMismatch,
    NativeOnlyLock,
}

impl core::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PolicyError {}

/// Owned policy, used for encoding. Field order here is the wire order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub native_only_lock: bool,
    pub policy_epoch: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub subject: String,
    /// Empty = no BCC. This is the *only* source of a BCC target.
    pub mail_bcc: String,
    /// `None` = no PGP key pinned. This is the *only* source of the key.
    pub pgp_fingerprint: Option<[u8; 32]>,
    pub prev_anchor_hash: [u8; 32],
    pub signer_key_id: [u8; 16],
}

/// Borrowed view produced by the parser (zero-copy variable fields).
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
    pub signer_key_id: [u8; 16],
    /// The exact canonical bytes this view was parsed from.
    pub canonical: &'a [u8],
}

fn valid_subject(s: &[u8]) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SUBJECT_LEN
        && s.iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

fn valid_bcc(s: &[u8]) -> bool {
    if s.is_empty() {
        return true; // explicitly no BCC
    }
    if s.len() > MAX_BCC_LEN || !s.is_ascii() {
        return false;
    }
    // One '@', non-empty local/domain, no whitespace/control/angle brackets
    // (header-injection shaped values can never be canonical).
    let mut parts = s.split(|b| *b == b'@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty()
        && domain.contains(&b'.')
        && !domain.starts_with(b".")
        && !domain.ends_with(b".")
        && s.iter()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'"' | b',' | b';'))
}

fn check_validity(issued_at: u64, expires_at: u64) -> Result<(), PolicyError> {
    if expires_at <= issued_at || expires_at - issued_at > MAX_VALIDITY_SECS {
        return Err(PolicyError::ValidityWindowInvalid);
    }
    Ok(())
}

impl Policy {
    /// Deterministic canonical encoding. Validates exactly what the parser
    /// validates, so encode∘parse and parse∘encode are identities.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, PolicyError> {
        if !valid_subject(self.subject.as_bytes()) {
            return Err(PolicyError::SubjectInvalid);
        }
        if !valid_bcc(self.mail_bcc.as_bytes()) {
            return Err(PolicyError::BccInvalid);
        }
        check_validity(self.issued_at, self.expires_at)?;
        if let Some(fp) = &self.pgp_fingerprint {
            if fp.iter().all(|b| *b == 0) {
                return Err(PolicyError::PgpFlagMismatch);
            }
        }
        let mut flags = 0u8;
        if self.native_only_lock {
            flags |= FLAG_NATIVE_ONLY_LOCK;
        }
        if self.pgp_fingerprint.is_some() {
            flags |= FLAG_PGP_PRESENT;
        }
        let mut out = Vec::with_capacity(118 + self.subject.len() + self.mail_bcc.len());
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(flags);
        out.extend_from_slice(&self.policy_epoch.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&(self.subject.len() as u16).to_be_bytes());
        out.extend_from_slice(self.subject.as_bytes());
        out.extend_from_slice(&(self.mail_bcc.len() as u16).to_be_bytes());
        out.extend_from_slice(self.mail_bcc.as_bytes());
        out.extend_from_slice(&self.pgp_fingerprint.unwrap_or([0u8; 32]));
        out.extend_from_slice(&self.prev_anchor_hash);
        out.extend_from_slice(&self.signer_key_id);
        debug_assert!(out.len() <= MAX_POLICY_BYTES);
        Ok(out)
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
    fn array<const N: usize>(&mut self) -> Result<[u8; N], PolicyError> {
        let b = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(b);
        Ok(a)
    }
}

/// Parse canonical bytes. Rejects oversize, truncation, reserved flags,
/// invalid fields and *any* trailing byte.
pub fn parse_canonical(buf: &[u8]) -> Result<ParsedPolicy<'_>, PolicyError> {
    if buf.len() > MAX_POLICY_BYTES {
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
    if flags & !KNOWN_FLAGS != 0 {
        return Err(PolicyError::ReservedFlags(flags));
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
        if fp.iter().all(|b| *b == 0) {
            return Err(PolicyError::PgpFlagMismatch);
        }
        Some(fp)
    } else {
        if fp.iter().any(|b| *b != 0) {
            return Err(PolicyError::PgpFlagMismatch);
        }
        None
    };
    let prev_anchor_hash = c.array::<32>()?;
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
        signer_key_id,
        canonical: buf,
    })
}

/// Transparency-log anchoring record hash: domain-separated SHA-256 over the
/// previous head, the canonical policy and its signature. The next policy
/// must name this hash as its `prev_anchor_hash`, forming the chain.
pub fn anchor_hash(prev: &[u8; 32], canonical: &[u8], signature: &[u8; 64]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ANCHOR_DOMAIN);
    h.update(prev);
    h.update(canonical);
    h.update(signature);
    h.finalize().into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorRecord {
    pub policy_epoch: u64,
    pub prev_anchor_hash: [u8; 32],
    pub anchor_hash: [u8; 32],
}

/// Verify a sequence of anchor records is a single unbroken chain with
/// strictly increasing epochs, starting from the genesis head `[0; 32]`.
pub fn verify_anchor_chain(records: &[AnchorRecord]) -> Result<[u8; 32], PolicyError> {
    let mut head = [0u8; 32];
    let mut last_epoch: Option<u64> = None;
    for r in records {
        if r.prev_anchor_hash != head {
            return Err(PolicyError::ChainMismatch);
        }
        if let Some(e) = last_epoch {
            if r.policy_epoch <= e {
                return Err(PolicyError::Rollback {
                    accepted: e,
                    offered: r.policy_epoch,
                });
            }
        }
        head = r.anchor_hash;
        last_epoch = Some(r.policy_epoch);
    }
    Ok(head)
}

/// Seam for signature verification. The production implementation is
/// Ed25519 (`verify_strict`, rejecting malleable/small-order signatures)
/// via the vetted `ed25519-dalek` crate; no home-grown crypto anywhere.
pub trait PolicyVerifier {
    fn verify(&self, canonical: &[u8], signature: &[u8; 64]) -> Result<(), PolicyError>;
}

pub struct Ed25519Verifier(pub VerifyingKey);
impl PolicyVerifier for Ed25519Verifier {
    fn verify(&self, canonical: &[u8], signature: &[u8; 64]) -> Result<(), PolicyError> {
        let sig = Signature::from_bytes(signature);
        self.0
            .verify_strict(canonical, &sig)
            .map_err(|_| PolicyError::BadSignature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedPolicy {
    pub policy_epoch: u64,
    pub native_only_lock: bool,
    pub subject: Vec<u8>,
    pub mail_bcc: Vec<u8>,
    pub pgp_fingerprint: Option<[u8; 32]>,
    pub anchor: AnchorRecord,
}

/// Monotone anti-rollback store. State is just (highest epoch, chain head,
/// last anchor hash); it must be persisted by the caller in storage the
/// web/DB tier cannot rewrite (that persistence is out of scope here).
#[derive(Debug, Clone, Default)]
pub struct MonotoneEpochStore {
    accepted_epoch: Option<u64>,
    head: [u8; 32],
    last_anchor: Option<[u8; 32]>,
}

impl MonotoneEpochStore {
    pub fn new() -> Self {
        Self::default()
    }
    /// Restore from persisted state.
    pub fn from_persisted(accepted_epoch: u64, head: [u8; 32]) -> Self {
        Self {
            accepted_epoch: Some(accepted_epoch),
            head,
            last_anchor: Some(head),
        }
    }
    pub fn accepted_epoch(&self) -> Option<u64> {
        self.accepted_epoch
    }
    pub fn head(&self) -> [u8; 32] {
        self.head
    }

    /// Accept a signed object (`canonical || signature`) at time `now`.
    /// Order: size → parse → signature → time window → chain → epoch.
    /// State changes only on full success (fail-closed, no partial accept).
    pub fn accept_signed<V: PolicyVerifier>(
        &mut self,
        signed: &[u8],
        verifier: &V,
        now: u64,
    ) -> Result<AcceptedPolicy, PolicyError> {
        if signed.len() > MAX_POLICY_BYTES + SIGNATURE_LEN {
            return Err(PolicyError::TooLarge);
        }
        if signed.len() <= SIGNATURE_LEN {
            return Err(PolicyError::Truncated);
        }
        let (canonical, sig_bytes) = signed.split_at(signed.len() - SIGNATURE_LEN);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(sig_bytes);
        let parsed = parse_canonical(canonical)?;
        verifier.verify(canonical, &signature)?;
        if now > parsed.expires_at {
            return Err(PolicyError::Expired);
        }
        if parsed.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(PolicyError::NotYetValid);
        }
        let anchor = anchor_hash(&parsed.prev_anchor_hash, canonical, &signature);
        // Idempotent re-delivery of the exact accepted object is fine;
        // the same epoch with different content is a rollback attempt.
        if self.accepted_epoch == Some(parsed.policy_epoch) && self.last_anchor == Some(anchor) {
            return Ok(Self::accepted(&parsed, anchor));
        }
        if parsed.prev_anchor_hash != self.head {
            return Err(PolicyError::ChainMismatch);
        }
        if let Some(accepted) = self.accepted_epoch {
            if parsed.policy_epoch <= accepted {
                return Err(PolicyError::Rollback {
                    accepted,
                    offered: parsed.policy_epoch,
                });
            }
        }
        let out = Self::accepted(&parsed, anchor);
        self.accepted_epoch = Some(parsed.policy_epoch);
        self.head = anchor;
        self.last_anchor = Some(anchor);
        Ok(out)
    }

    fn accepted(p: &ParsedPolicy<'_>, anchor: [u8; 32]) -> AcceptedPolicy {
        AcceptedPolicy {
            policy_epoch: p.policy_epoch,
            native_only_lock: p.native_only_lock,
            subject: p.subject.to_vec(),
            mail_bcc: p.mail_bcc.to_vec(),
            pgp_fingerprint: p.pgp_fingerprint,
            anchor: AnchorRecord {
                policy_epoch: p.policy_epoch,
                prev_anchor_hash: p.prev_anchor_hash,
                anchor_hash: anchor,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    Native,
    Web,
}

/// Native-Only Lock: when set in the *signed* policy, web clients are denied
/// regardless of what DB/web state claims.
pub fn authorize_client(policy: &AcceptedPolicy, client: ClientKind) -> Result<(), PolicyError> {
    if policy.native_only_lock && client == ClientKind::Web {
        return Err(PolicyError::NativeOnlyLock);
    }
    Ok(())
}

/// The BCC target comes from the accepted signed policy only. A value
/// proposed by the (possibly compromised) DB/web tier is never consulted:
/// it is accepted as an argument solely so call sites cannot "helpfully"
/// fall back to it, and it is deliberately ignored.
pub fn effective_bcc<'a>(
    policy: &'a AcceptedPolicy,
    _db_proposed: Option<&str>,
) -> Option<&'a [u8]> {
    if policy.mail_bcc.is_empty() {
        None
    } else {
        Some(&policy.mail_bcc)
    }
}

/// Same for the PGP key: only the fingerprint pinned in the signed policy.
pub fn effective_pgp_fingerprint(
    policy: &AcceptedPolicy,
    _db_proposed: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    policy.pgp_fingerprint
}
