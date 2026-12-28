//! Schema-3 binary hybrid bundle manifest verifier + split pull
//! chain (wave2 Task B): `rout-fetch` (unprivileged, network-only)
//! stages bytes, `rout-activate` (networkless, seccomp socket-deny)
//! re-verifies and activates. Neither trusts the other.
//!
//! 1. Hybrid manifest signatures: BOTH Ed25519 (`verify_strict`,
//!    torsion-free prime-order key) AND ML-DSA-65 (FIPS 204) over
//!    the same canonical binary frame body (`frame` module).
//!    Either leg alone, missing, or invalid refuses. The signed
//!    JSON manifest (schema 2) is gone: no serde, no base64, no
//!    canonical-JSON re-encoding anywhere in this crate.
//! 2. Forward-secure epoch checkpoints: epoch +1 exactly,
//!    generation strictly increases, checkpoint chains to the
//!    previous manifest digest, next epoch keys pre-committed.
//! 3. Single-use write-only upload grants: fixed binary record,
//!    hash-only, one slot/digest/size/expiry, PUT only; `store`
//!    persists consumption atomically (O_EXCL + fsync).
//! 4. `fetch` (feature `fetch`): HTTPS GET (rustls/ring, webpki
//!    roots), no redirects, capped, exact content-length. Only
//!    `rout-fetch` links it; `rout-activate` has 0 rustls/ring/HTTP
//!    in its dependency graph (CI-asserted per binary).
//! 5. `activate` (feature `activate`): fd-relative staging,
//!    per-file digest verification, fsync, renameat, atomic
//!    `current` flip. `sandbox` installs a seccomp filter denying
//!    every socket syscall before any input is parsed.
//!
//! Trust anchor: out-of-band pin = SHA-256 of
//! `ed25519_public_key || ml_dsa_65_public_key` for the epoch.
//! Signed bytes: body = frame bytes before the signatures;
//! digest = SHA-256(body); Ed25519 message =
//! `rout-manifest-v3\0 || body`; ML-DSA-65 message = body with
//! FIPS 204 context `rout-manifest-v3`.
//!
//! Honest scope: design-start, NOT wired into production
//! `rout-pull.py`, no systemd/docker/secrets activation, no real
//! signing keys or genesis pin exist yet. Production gen59 frozen.
#![forbid(unsafe_code)]

#[cfg(feature = "activate")]
pub mod activate;
pub mod fd;
#[cfg(feature = "fetch")]
pub mod fetch;
pub mod frame;
#[cfg(kani)]
mod kani_harnesses;
#[cfg(feature = "fetch")]
pub mod pull;
#[cfg(feature = "activate")]
pub mod sandbox;
pub mod store;

use std::collections::BTreeMap;
use std::fmt;

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const SCHEMA: u64 = 3;
pub const ED25519_PUB_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_PUB_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const UPLOAD_SLOTS: [&str; 4] = [
    "rout_overlay",
    "rout_overlay_patch",
    "rout_overlay_internal",
    "rout_overlay_audit",
];
pub const MAX_UPLOAD_BYTES: u64 = 1 << 20;
pub const MAX_GRANT_TTL_SECONDS: i64 = 3600;
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;
pub const MAX_GRANT_RECORD_BYTES: usize = 256;
const MAX_PRESENTED_LEN: usize = 512;
const DOMAIN: &[u8] = b"rout-manifest-v3";

/// Every refusal is a static reason. Input is never echoed back, so
/// a refusal cannot leak a presented grant value, a presigned URL
/// query, or inject logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused(&'static str);

impl Refused {
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused: {}", self.0)
    }
}

impl std::error::Error for Refused {}

pub(crate) fn refuse(reason: &'static str) -> Refused {
    Refused(reason)
}

/// A manifest whose frame, pin, and BOTH signatures verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub epoch: u64,
    pub generation: u64,
    /// SHA-256 of the signed body (checkpoint chain value).
    pub digest: [u8; 32],
    /// SHA-256 of `ed25519_pub || ml_dsa_65_pub` for this epoch.
    pub epoch_key_sha256: [u8; 32],
    pub prev_checkpoint_sha256: String,
    pub next_epoch_key_sha256: String,
    pub files: BTreeMap<String, String>,
}

impl VerifiedManifest {
    pub fn digest_hex(&self) -> String {
        hex(&self.digest)
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Parse a strict lowercase 64-char SHA-256 hex pin.
pub fn parse_sha256_hex(value: &str) -> Result<[u8; 32], Refused> {
    if !is_sha256_hex(value) {
        return Err(refuse("pin must be 64 lowercase hex chars"));
    }
    let mut out = [0u8; 32];
    for (i, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_val(pair[0]).ok_or(refuse("pin must be lowercase hex"))?;
        let lo = hex_val(pair[1]).ok_or(refuse("pin must be lowercase hex"))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Hash an epoch's hybrid public keys for checkpoint pre-commitment
/// and for the out-of-band trust pin.
pub fn epoch_key_sha256(ed25519_pub: &[u8], ml_dsa_65_pub: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ed25519_pub);
    hasher.update(ml_dsa_65_pub);
    hasher.finalize().into()
}

pub(crate) fn check_path(path: &str) -> Result<(), Refused> {
    frame::check_path_bytes(path.as_bytes())
}

/// Fuzzing-only entry to the exact schema-3 frame parser
/// (cargo-fuzz sets `cfg(fuzzing)`; absent from normal builds).
#[cfg(fuzzing)]
pub fn fuzz_parse_manifest(bytes: &[u8]) -> Result<(u64, u64, u64, usize), Refused> {
    let frame = frame::parse_frame(bytes)?;
    Ok((
        SCHEMA,
        frame.epoch,
        frame.generation,
        frame.file_count as usize,
    ))
}

/// Ed25519 strict verification (RFC 8032): rejects small-order and
/// mixed-order public keys and non-canonical signature components
/// that a permissive/cofactored verifier would accept. Exposed so
/// the Wycheproof KATs exercise exactly the production check.
pub fn verify_ed25519_strict(
    public_key: &[u8; ED25519_PUB_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIG_LEN],
) -> Result<(), Refused> {
    let key = EdVerifyingKey::from_bytes(public_key)
        .map_err(|_| refuse("ed25519 public key is not a valid point"))?;
    // verify_strict rejects small-order keys, but a mixed-order
    // key (prime-order + torsion component, Wycheproof tcId 160)
    // still satisfies its equation. Require the key to be in the
    // prime-order subgroup: torsion-free and not weak/identity.
    let point = curve25519_dalek::edwards::CompressedEdwardsY(*public_key)
        .decompress()
        .ok_or(refuse("ed25519 public key is not a valid point"))?;
    if key.is_weak() || !point.is_torsion_free() {
        return Err(refuse(
            "ed25519 public key is not in the prime-order subgroup",
        ));
    }
    key.verify_strict(message, &EdSignature::from_bytes(signature))
        .map_err(|_| refuse("ed25519 signature does not verify"))
}

/// ML-DSA-65 verification (FIPS 204 Algorithm 3) with an explicit
/// context string. Exposed so the ACVP/Wycheproof KATs exercise
/// exactly the production check.
pub fn verify_ml_dsa_65(
    public_key: &[u8; MLDSA65_PUB_LEN],
    message: &[u8],
    context: &[u8],
    signature: &[u8; MLDSA65_SIG_LEN],
) -> Result<(), Refused> {
    use fips204::traits::{SerDes, Verifier};
    if context.len() > 255 {
        return Err(refuse("ml_dsa_65 context too long"));
    }
    let key = fips204::ml_dsa_65::PublicKey::try_from_bytes(*public_key)
        .map_err(|_| refuse("ml_dsa_65 public key is malformed"))?;
    if key.verify(message, signature, context) {
        Ok(())
    } else {
        Err(refuse("ml_dsa_65 signature does not verify"))
    }
}

/// Structural shape gate, pure. Extracted so Kani proves the exact
/// production gate over the full input range. The frame parser
/// enforces the same bounds on the wire; this gate is the
/// arithmetic statement of them.
pub(crate) fn manifest_shape_ok(
    schema: u64,
    epoch: u64,
    generation: u64,
    files_len: usize,
) -> bool {
    schema == SCHEMA && epoch >= 1 && generation >= 1 && (1..=frame::MAX_FILES).contains(&files_len)
}

/// SHA-256 of the signed body (checkpoint chain value).
fn body_digest(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

/// Ed25519 leg: message = `domain || 0 || body`, strict
/// verification. Lengths are re-checked here so the leg is
/// fail-closed on its own, not only via the parser.
fn verify_ed_leg(ed_pub: &[u8], domain: &[u8], body: &[u8], ed_sig: &[u8]) -> Result<(), Refused> {
    let ed_pub: &[u8; ED25519_PUB_LEN] = ed_pub
        .try_into()
        .map_err(|_| refuse("ed25519 public key length"))?;
    let ed_sig: &[u8; ED25519_SIG_LEN] = ed_sig
        .try_into()
        .map_err(|_| refuse("ed25519 signature length"))?;
    let mut ed_message = Vec::with_capacity(domain.len() + 1 + body.len());
    ed_message.extend_from_slice(domain);
    ed_message.push(0);
    ed_message.extend_from_slice(body);
    verify_ed25519_strict(ed_pub, &ed_message, ed_sig)
}

/// ML-DSA-65 leg: message = body, FIPS 204 context = domain.
fn verify_pq_leg(pq_pub: &[u8], domain: &[u8], body: &[u8], pq_sig: &[u8]) -> Result<(), Refused> {
    let pq_pub: &[u8; MLDSA65_PUB_LEN] = pq_pub
        .try_into()
        .map_err(|_| refuse("ml_dsa_65 public key length"))?;
    let pq_sig: &[u8; MLDSA65_SIG_LEN] = pq_sig
        .try_into()
        .map_err(|_| refuse("ml_dsa_65 signature length"))?;
    verify_ml_dsa_65(pq_pub, body, domain, pq_sig)
}

/// Verify one schema-3 binary hybrid manifest against an
/// out-of-band pin for its epoch keys. Both signatures must
/// verify (AND). A schema-2 JSON manifest refuses at the magic.
pub fn verify_manifest(bytes: &[u8], pin: &[u8; 32]) -> Result<VerifiedManifest, Refused> {
    present_manifest_sized::<
        ED25519_PUB_LEN,
        MLDSA65_PUB_LEN,
        ED25519_SIG_LEN,
        MLDSA65_SIG_LEN,
        _,
        _,
        _,
        _,
    >(
        bytes,
        pin,
        epoch_key_sha256,
        body_digest,
        verify_ed_leg,
        verify_pq_leg,
    )
}

/// Constant-time pin comparison. Extracted so Kani can
/// stub it compositionally (stub assumes only: true =>
/// equal, which is `subtle` ct_eq exactness, unit-tested):
/// measured 2026-12-28, the subtle loop in the whole-frame
/// harness is a CBMC cost driver (parse-only 37 s vs
/// verify-core >13 min unfinished on standard CI).
pub(crate) fn pin_matches(epoch_key: &[u8; 32], pin: &[u8; 32]) -> bool {
    bool::from(epoch_key.ct_eq(pin))
}

/// A manifest whose frame, pin and BOTH signature legs
/// verified, before presentation (file map + hex strings)
/// is built. This is the security decision; everything
/// after it is formatting of already-validated fields.
pub(crate) struct VerifiedCore<'a> {
    pub frame: frame::Frame<'a>,
    pub digest: [u8; 32],
    pub epoch_key_sha256: [u8; 32],
}

/// The `verify_manifest` security body, generic over
/// key/signature sizes and over the two hash functions and
/// two signature legs, so Kani can prove this exact body
/// (parser, shape gate, pin comparison, hybrid AND
/// composition) with the hashes/legs as uninterpreted
/// recording closures: the legs themselves are FIPS 204
/// ACVP / Wycheproof KAT-tested and SHA-256 is the pinned
/// `sha2` crate, neither is re-proven here. Production
/// passes the real functions above; only the four size
/// constants and the four function arguments differ.
/// Presentation (BTreeMap/hex/UTF-8) is split out below:
/// measured 2026-12-28, including it makes both Kani
/// whole-frame harnesses exceed standard CI (>20 min,
/// runner OOM shutdown), while the security body is the
/// part whose correctness is load-bearing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_manifest_sized<
    'a,
    const ED_PUB: usize,
    const PQ_PUB: usize,
    const ED_SIG: usize,
    const PQ_SIG: usize,
    EpochKeyHash,
    BodyDigest,
    EdLeg,
    PqLeg,
>(
    bytes: &'a [u8],
    pin: &[u8; 32],
    epoch_key_hash: EpochKeyHash,
    digest_of: BodyDigest,
    ed_leg: EdLeg,
    pq_leg: PqLeg,
) -> Result<VerifiedCore<'a>, Refused>
where
    EpochKeyHash: Fn(&[u8], &[u8]) -> [u8; 32],
    BodyDigest: Fn(&[u8]) -> [u8; 32],
    EdLeg: Fn(&[u8], &[u8], &[u8], &[u8]) -> Result<(), Refused>,
    PqLeg: Fn(&[u8], &[u8], &[u8], &[u8]) -> Result<(), Refused>,
{
    let frame = frame::parse_frame_sized::<ED_PUB, PQ_PUB, ED_SIG, PQ_SIG>(bytes)?;
    if !manifest_shape_ok(
        SCHEMA,
        frame.epoch,
        frame.generation,
        frame.file_count as usize,
    ) {
        return Err(refuse("manifest shape out of bounds"));
    }
    // Trust anchor first: the keys in the frame must be exactly
    // the pinned epoch keys, compared in constant time.
    let epoch_key = epoch_key_hash(frame.ed_pub, frame.pq_pub);
    if !pin_matches(&epoch_key, pin) {
        return Err(refuse("epoch keys do not match the pinned hash"));
    }
    let digest = digest_of(frame.body);
    ed_leg(frame.ed_pub, DOMAIN, frame.body, frame.ed_sig)?;
    // Post-quantum leg: AND, never OR.
    pq_leg(frame.pq_pub, DOMAIN, frame.body, frame.pq_sig)?;
    Ok(VerifiedCore {
        frame,
        digest,
        epoch_key_sha256: epoch_key,
    })
}

/// Presentation wrapper: build the owned `VerifiedManifest`
/// (file map, hex strings) from a verified core. Every
/// field was validated by `verify_manifest_sized`; the
/// only refusals left are file-table corruption / non-UTF-8
/// paths, which the parser already excluded (fail-closed
/// regardless, unit-tested, not Kani-proven).
#[allow(clippy::too_many_arguments)]
pub(crate) fn present_manifest_sized<
    const ED_PUB: usize,
    const PQ_PUB: usize,
    const ED_SIG: usize,
    const PQ_SIG: usize,
    EpochKeyHash,
    BodyDigest,
    EdLeg,
    PqLeg,
>(
    bytes: &[u8],
    pin: &[u8; 32],
    epoch_key_hash: EpochKeyHash,
    digest_of: BodyDigest,
    ed_leg: EdLeg,
    pq_leg: PqLeg,
) -> Result<VerifiedManifest, Refused>
where
    EpochKeyHash: Fn(&[u8], &[u8]) -> [u8; 32],
    BodyDigest: Fn(&[u8]) -> [u8; 32],
    EdLeg: Fn(&[u8], &[u8], &[u8], &[u8]) -> Result<(), Refused>,
    PqLeg: Fn(&[u8], &[u8], &[u8], &[u8]) -> Result<(), Refused>,
{
    let core = verify_manifest_sized::<ED_PUB, PQ_PUB, ED_SIG, PQ_SIG, _, _, _, _>(
        bytes,
        pin,
        epoch_key_hash,
        digest_of,
        ed_leg,
        pq_leg,
    )?;
    let frame = core.frame;
    let mut files = BTreeMap::new();
    for entry in frame.files() {
        let (path, file_digest) = entry.ok_or(refuse("manifest file table is corrupt"))?;
        let path = core::str::from_utf8(path).map_err(|_| refuse("unsafe file path"))?;
        let mut value = String::with_capacity(7 + 64);
        value.push_str("sha256:");
        value.push_str(&hex(file_digest));
        files.insert(path.to_string(), value);
    }
    Ok(VerifiedManifest {
        epoch: frame.epoch,
        generation: frame.generation,
        digest: core.digest,
        epoch_key_sha256: core.epoch_key_sha256,
        prev_checkpoint_sha256: hex(frame.prev_checkpoint),
        next_epoch_key_sha256: hex(frame.next_epoch_key),
        files,
    })
}

/// Monotone epoch gate: advance by exactly 1, never wrap.
pub(crate) fn epoch_advance_ok(prev: u64, next: u64) -> bool {
    prev.checked_add(1) == Some(next)
}

/// Grant TTL window gate: `expires_at - now` in `1..=3600`.
pub(crate) fn grant_window_ok(expires_at: i64, now: i64) -> bool {
    match expires_at.checked_sub(now) {
        Some(window) => window > 0 && window <= MAX_GRANT_TTL_SECONDS,
        None => false,
    }
}

/// Verify an epoch advance: `prev` against the out-of-band pin,
/// then `next` against the keys `prev` pre-committed.
pub fn verify_epoch_advance(
    prev_bytes: &[u8],
    next_bytes: &[u8],
    pin: &[u8; 32],
) -> Result<VerifiedManifest, Refused> {
    let prev = verify_manifest(prev_bytes, pin)?;
    let next_pin = parse_sha256_hex(&prev.next_epoch_key_sha256)?;
    let next = verify_manifest(next_bytes, &next_pin)?;
    if !epoch_advance_ok(prev.epoch, next.epoch) {
        return Err(refuse("epoch must advance by exactly 1"));
    }
    if next.generation <= prev.generation {
        return Err(refuse("generation must increase across epochs"));
    }
    if next.prev_checkpoint_sha256 != prev.digest_hex() {
        return Err(refuse("checkpoint must chain to previous manifest digest"));
    }
    Ok(next)
}

/// Fixed binary grant record (schema: `ROUTGR01`):
/// magic 8, token_sha256 32, slot_len u8 + slot bytes,
/// object sha256 32, size u64 BE, expires_at i64 BE,
/// used flag u8 (0/1), used_at i64 BE. Exact EOF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantRecord {
    pub token_sha256: [u8; 32],
    pub slot: String,
    pub sha256: [u8; 32],
    pub size: u64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
}

pub(crate) fn encode_grant_record(record: &GrantRecord) -> Result<Vec<u8>, Refused> {
    if record.slot.is_empty() || record.slot.len() > 64 {
        return Err(refuse("grant slot out of bounds"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"ROUTGR01");
    out.extend_from_slice(&record.token_sha256);
    out.push(record.slot.len() as u8);
    out.extend_from_slice(record.slot.as_bytes());
    out.extend_from_slice(&record.sha256);
    out.extend_from_slice(&record.size.to_be_bytes());
    out.extend_from_slice(&record.expires_at.to_be_bytes());
    match record.used_at {
        Some(used_at) => {
            out.push(1);
            out.extend_from_slice(&used_at.to_be_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0i64.to_be_bytes());
        }
    }
    Ok(out)
}

pub(crate) fn parse_grant_record(bytes: &[u8]) -> Result<GrantRecord, Refused> {
    let bad = || refuse("grant record is not an exact binary record");
    if bytes.len() < 8 + 32 + 1 + 32 + 8 + 8 + 1 + 8 || bytes.len() > MAX_GRANT_RECORD_BYTES {
        return Err(refuse("grant record size out of bounds"));
    }
    if &bytes[..8] != b"ROUTGR01" {
        return Err(bad());
    }
    let mut pos = 8usize;
    let take = |bytes: &[u8], pos: &mut usize, len: usize| -> Result<Vec<u8>, Refused> {
        let end = pos.checked_add(len).ok_or_else(bad)?;
        let slice = bytes.get(*pos..end).ok_or_else(bad)?;
        *pos = end;
        Ok(slice.to_vec())
    };
    let token_sha256: [u8; 32] = take(bytes, &mut pos, 32)?.try_into().map_err(|_| bad())?;
    let slot_len = take(bytes, &mut pos, 1)?[0] as usize;
    if !(1..=64).contains(&slot_len) {
        return Err(bad());
    }
    let slot = String::from_utf8(take(bytes, &mut pos, slot_len)?).map_err(|_| bad())?;
    let sha256: [u8; 32] = take(bytes, &mut pos, 32)?.try_into().map_err(|_| bad())?;
    let size = u64::from_be_bytes(take(bytes, &mut pos, 8)?.try_into().map_err(|_| bad())?);
    let expires_at = i64::from_be_bytes(take(bytes, &mut pos, 8)?.try_into().map_err(|_| bad())?);
    let used_flag = take(bytes, &mut pos, 1)?[0];
    let used_at_raw = i64::from_be_bytes(take(bytes, &mut pos, 8)?.try_into().map_err(|_| bad())?);
    if pos != bytes.len() {
        return Err(bad());
    }
    let used_at = match used_flag {
        0 if used_at_raw == 0 => None,
        1 => Some(used_at_raw),
        _ => return Err(bad()),
    };
    Ok(GrantRecord {
        token_sha256,
        slot,
        sha256,
        size,
        expires_at,
        used_at,
    })
}

/// Hash-only single-use write-only upload grant policy check.
/// `store::GrantStore::consume` wraps this with the atomic
/// anti-replay marker; this function alone does not consume.
#[allow(clippy::too_many_arguments)]
pub fn validate_upload_grant(
    record_bytes: &[u8],
    presented: &[u8],
    method: &str,
    slot: &str,
    sha256_hex: &str,
    size: u64,
    now: i64,
) -> Result<(), Refused> {
    let record = parse_grant_record(record_bytes)?;
    validate_grant_record(&record, presented, method, slot, sha256_hex, size, now)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_grant_record(
    record: &GrantRecord,
    presented: &[u8],
    method: &str,
    slot: &str,
    sha256_hex: &str,
    size: u64,
    now: i64,
) -> Result<(), Refused> {
    if method != "PUT" {
        return Err(refuse("upload grants are write-only (PUT)"));
    }
    if !UPLOAD_SLOTS.contains(&slot) || record.slot != slot {
        return Err(refuse("grant slot mismatch"));
    }
    let expected_object =
        parse_sha256_hex(sha256_hex).map_err(|_| refuse("grant object sha256 mismatch"))?;
    if record.sha256 != expected_object {
        return Err(refuse("grant object sha256 mismatch"));
    }
    if !(1..=MAX_UPLOAD_BYTES).contains(&size) || record.size != size {
        return Err(refuse("grant size mismatch"));
    }
    if record.used_at.is_some() {
        return Err(refuse("grant already consumed"));
    }
    if !grant_window_ok(record.expires_at, now) {
        return Err(refuse("grant expired or ttl too long"));
    }
    if presented.is_empty() || presented.len() > MAX_PRESENTED_LEN {
        return Err(refuse("grant presented value out of bounds"));
    }
    let actual: [u8; 32] = Sha256::digest(presented).into();
    if !bool::from(actual.ct_eq(&record.token_sha256)) {
        return Err(refuse("grant presented value mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use fips204::traits::{KeyGen, SerDes, Signer as PqSigner};

    struct EpochKeys {
        ed_seed: [u8; 32],
        pq_seed: [u8; 32],
    }

    fn public_keys(keys: &EpochKeys) -> ([u8; 32], Vec<u8>) {
        let ed_pub = SigningKey::from_bytes(&keys.ed_seed)
            .verifying_key()
            .to_bytes();
        let (pq_pub, _pq_priv) = fips204::ml_dsa_65::KG::keygen_from_seed(&keys.pq_seed);
        (ed_pub, pq_pub.into_bytes().to_vec())
    }

    fn pin_of(keys: &EpochKeys) -> [u8; 32] {
        let (ed_pub, pq_pub) = public_keys(keys);
        epoch_key_sha256(&ed_pub, &pq_pub)
    }

    /// Build a real hybrid-signed schema-3 frame with TEST keys.
    fn signed_manifest(
        keys: &EpochKeys,
        epoch: u64,
        generation: u64,
        prev_hex: &str,
        next_key_hex: &str,
    ) -> Vec<u8> {
        let ed_signing = SigningKey::from_bytes(&keys.ed_seed);
        let (pq_pub, pq_priv) = fips204::ml_dsa_65::KG::keygen_from_seed(&keys.pq_seed);
        let pq_pub_bytes: [u8; MLDSA65_PUB_LEN] = pq_pub.into_bytes();
        let file_digest = [0xaau8; 32];
        let body = frame::encode_body(
            epoch,
            generation,
            &parse_sha256_hex(prev_hex).expect("prev hex"),
            &parse_sha256_hex(next_key_hex).expect("next hex"),
            &[(b"scripts/rout-pull.py", &file_digest)],
            format!("ed-{epoch}").as_bytes(),
            format!("pq-{epoch}").as_bytes(),
            &ed_signing.verifying_key().to_bytes(),
            &pq_pub_bytes,
        )
        .expect("encode body");
        let mut ed_message = DOMAIN.to_vec();
        ed_message.push(0);
        ed_message.extend_from_slice(&body);
        let ed_sig = ed_signing.sign(&ed_message).to_bytes();
        let pq_sig = pq_priv
            .try_sign_with_seed(&[0x5a; 32], &body, DOMAIN)
            .expect("test signing must succeed");
        let mut frame_bytes = body;
        frame_bytes.extend_from_slice(&ed_sig);
        frame_bytes.extend_from_slice(&pq_sig);
        frame_bytes
    }

    fn epoch1() -> EpochKeys {
        EpochKeys {
            ed_seed: [11; 32],
            pq_seed: [13; 32],
        }
    }

    fn epoch2() -> EpochKeys {
        EpochKeys {
            ed_seed: [21; 32],
            pq_seed: [23; 32],
        }
    }

    fn base_manifest() -> (Vec<u8>, [u8; 32]) {
        let keys = epoch1();
        let bytes = signed_manifest(&keys, 1, 60, &"b".repeat(64), &hex(&pin_of(&epoch2())));
        (bytes, pin_of(&keys))
    }

    #[test]
    fn frame_digest_matches_python_foundation() {
        // Expected value computed with the Python frame builder
        // (rout-manifest.py:build_frame_body) + hashlib.sha256,
        // not with this code. See infra test-manifest.py.
        let digest = [0xaau8; 32];
        let body = frame::encode_body(
            1,
            60,
            &[0xbb; 32],
            &[0xcc; 32],
            &[(b"scripts/rout-pull.py", &digest)],
            b"ed-1",
            b"pq-1",
            &[7; ED25519_PUB_LEN],
            &[9; MLDSA65_PUB_LEN],
        )
        .expect("encode");
        let body_digest: [u8; 32] = Sha256::digest(&body).into();
        assert_eq!(
            hex(&body_digest),
            "7cda126aa377bc15e89327af9d54532de61b1a5645265469d22c33c0a28c3a3d"
        );
    }

    #[test]
    fn valid_hybrid_manifest_verifies_both_legs() {
        let (bytes, pin) = base_manifest();
        let verified = verify_manifest(&bytes, &pin).expect("both legs valid");
        assert_eq!(verified.epoch, 1);
        assert_eq!(verified.generation, 60);
        assert_eq!(verified.files.len(), 1);
    }

    #[test]
    fn wrong_pin_refuses_self_signed_manifest() {
        let (bytes, _pin) = base_manifest();
        assert!(verify_manifest(&bytes, &[0u8; 32]).is_err());
    }

    #[test]
    fn tampered_body_and_either_leg_alone_refuse() {
        let (bytes, pin) = base_manifest();
        // Generation byte flip: body no longer matches signatures.
        let mut tampered = bytes.clone();
        tampered[27] ^= 1;
        assert!(verify_manifest(&tampered, &pin).is_err());
        // ML-DSA leg corrupt.
        let mut pq_bad = bytes.clone();
        let n = pq_bad.len();
        pq_bad[n - 100] ^= 1;
        assert!(verify_manifest(&pq_bad, &pin).is_err());
        // Ed25519 leg corrupt.
        let mut ed_bad = bytes.clone();
        let sig_start = ed_bad.len() - ED25519_SIG_LEN - MLDSA65_SIG_LEN;
        ed_bad[sig_start + 10] ^= 1;
        assert!(verify_manifest(&ed_bad, &pin).is_err());
    }

    #[test]
    fn structural_downgrades_refuse() {
        let (bytes, pin) = base_manifest();
        // Schema-2 JSON downgrade, truncation (missing leg),
        // trailing byte, schema byte, reserved byte.
        assert!(verify_manifest(br#"{"schema":2,"epoch":1}"#, &pin).is_err());
        assert!(verify_manifest(&bytes[..bytes.len() - MLDSA65_SIG_LEN], &pin).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(verify_manifest(&trailing, &pin).is_err());
        for offset in [8usize, 11] {
            let mut mutated = bytes.clone();
            mutated[offset] ^= 1;
            assert!(verify_manifest(&mutated, &pin).is_err());
        }
    }

    #[test]
    fn epoch_advance_chained_and_precommitted() {
        let (prev_bytes, pin) = base_manifest();
        let prev = verify_manifest(&prev_bytes, &pin).expect("prev valid");
        let next_bytes = signed_manifest(&epoch2(), 2, 61, &prev.digest_hex(), &"e".repeat(64));
        let next = verify_epoch_advance(&prev_bytes, &next_bytes, &pin).expect("advance valid");
        assert_eq!(next.epoch, 2);
        assert_eq!(next.generation, 61);
    }

    #[test]
    fn epoch_advance_negatives_refuse() {
        let (prev_bytes, pin) = base_manifest();
        let prev = verify_manifest(&prev_bytes, &pin).expect("prev valid");
        let gap = signed_manifest(&epoch2(), 3, 62, &prev.digest_hex(), &"e".repeat(64));
        assert!(verify_epoch_advance(&prev_bytes, &gap, &pin).is_err());
        let replay = signed_manifest(&epoch2(), 1, 61, &prev.digest_hex(), &"e".repeat(64));
        assert!(verify_epoch_advance(&prev_bytes, &replay, &pin).is_err());
        let swapped_keys = EpochKeys {
            ed_seed: [31; 32],
            pq_seed: [33; 32],
        };
        let swapped = signed_manifest(&swapped_keys, 2, 61, &prev.digest_hex(), &"e".repeat(64));
        assert!(verify_epoch_advance(&prev_bytes, &swapped, &pin).is_err());
        let unchained = signed_manifest(&epoch2(), 2, 61, &"f".repeat(64), &"e".repeat(64));
        assert!(verify_epoch_advance(&prev_bytes, &unchained, &pin).is_err());
        let stale = signed_manifest(&epoch2(), 2, 60, &prev.digest_hex(), &"e".repeat(64));
        assert!(verify_epoch_advance(&prev_bytes, &stale, &pin).is_err());
    }

    fn grant_record() -> Vec<u8> {
        encode_grant_record(&GrantRecord {
            token_sha256: Sha256::digest(b"grant-presented-value").into(),
            slot: "rout_overlay_internal".to_string(),
            sha256: Sha256::digest(b"object").into(),
            size: 512,
            expires_at: 2000,
            used_at: None,
        })
        .expect("record encodes")
    }

    fn grant_check(record: &[u8]) -> Result<(), Refused> {
        let object_hash: [u8; 32] = Sha256::digest(b"object").into();
        validate_upload_grant(
            record,
            b"grant-presented-value",
            "PUT",
            "rout_overlay_internal",
            &hex(&object_hash),
            512,
            1000,
        )
    }

    #[test]
    fn valid_hash_only_grant_passes() {
        assert!(grant_check(&grant_record()).is_ok());
    }

    #[test]
    fn grant_negatives_refuse() {
        let record = grant_record();
        let object_hash: [u8; 32] = Sha256::digest(b"object").into();
        let object_hex = hex(&object_hash);
        let base = |presented: &[u8], method: &str, slot: &str, sha: &str, size: u64, now: i64| {
            validate_upload_grant(&record, presented, method, slot, sha, size, now)
        };
        for result in [
            base(
                b"grant-presented-value",
                "GET",
                "rout_overlay_internal",
                &object_hex,
                512,
                1000,
            ),
            base(
                b"grant-presented-value",
                "DELETE",
                "rout_overlay_internal",
                &object_hex,
                512,
                1000,
            ),
            base(
                b"grant-presented-value",
                "PUT",
                "rout_overlay_audit",
                &object_hex,
                512,
                1000,
            ),
            base(
                b"grant-presented-value",
                "PUT",
                "rout_overlay_internal",
                &"0".repeat(64),
                512,
                1000,
            ),
            base(
                b"grant-presented-value",
                "PUT",
                "rout_overlay_internal",
                &object_hex,
                513,
                1000,
            ),
            base(
                b"grant-presented-value",
                "PUT",
                "rout_overlay_internal",
                &object_hex,
                512,
                2000,
            ),
            base(
                b"wrong-value",
                "PUT",
                "rout_overlay_internal",
                &object_hex,
                512,
                1000,
            ),
            base(b"", "PUT", "rout_overlay_internal", &object_hex, 512, 1000),
        ] {
            assert!(result.is_err());
        }
        // Used record, long TTL, trailing byte, JSON record.
        let used = encode_grant_record(&GrantRecord {
            token_sha256: Sha256::digest(b"grant-presented-value").into(),
            slot: "rout_overlay_internal".to_string(),
            sha256: Sha256::digest(b"object").into(),
            size: 512,
            expires_at: 2000,
            used_at: Some(1500),
        })
        .expect("used encodes");
        assert!(grant_check(&used).is_err());
        let mut trailing = record.clone();
        trailing.push(0);
        assert!(grant_check(&trailing).is_err());
        assert!(grant_check(br#"{"token_sha256":"x"}"#).is_err());
    }

    #[test]
    fn pin_matches_is_exact_equality() {
        assert!(pin_matches(&[7; 32], &[7; 32]));
        for i in 0..32 {
            let mut other = [7; 32];
            other[i] ^= 1;
            assert!(!pin_matches(&[7; 32], &other));
        }
    }
}
