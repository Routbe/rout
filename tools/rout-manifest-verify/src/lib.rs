//! Schema-2 hybrid bundle manifest verifier + pull-chain
//! design-start (fetch, anti-replay store, atomic activation).
//!
//! Cryptographic counterpart of
//! `infra/single-sovereign/scripts/rout-manifest.py` (structure
//! only; Python stdlib has no Ed25519 or ML-DSA verifier):
//!
//! 1. Hybrid manifest signatures: BOTH an Ed25519 signature
//!    (RFC 8032, `verify_strict`) AND an ML-DSA-65 signature
//!    (FIPS 204) over the same canonical manifest body. Either leg
//!    alone, missing, or invalid refuses. No downgrade path.
//! 2. Forward-secure epoch checkpoints: epoch advances by exactly
//!    1, generation strictly increases, the next checkpoint chains
//!    to the previous manifest digest, and the next epoch's hybrid
//!    keys must match the previous checkpoint's pre-commitment.
//! 3. Single-use write-only upload grants: the stored record holds
//!    only the SHA-256 of the presented value, never the value
//!    itself, and binds exactly one slot, object digest, byte size
//!    and expiry, PUT only. `store` persists consumption
//!    atomically (O_EXCL marker + fsync) so single-use holds
//!    across processes and crashes, not just in this policy check.
//! 4. `fetch`: HTTPS GET (rustls/ring, webpki roots, ALPN
//!    http/1.1), no redirects, capped, exact content-length.
//! 5. `activate`: fd-relative (`openat` + `O_NOFOLLOW`) staging,
//!    per-file digest verification, fsync of files and directories,
//!    `renameat` into `generations/<n>`, atomic `current` symlink
//!    flip via `symlinkat` + `renameat` + directory fsync.
//! 6. `pull`: fetch manifest -> verify AND -> anti-replay
//!    monotonic state -> fetch files by digest -> activate ->
//!    record state. Replay of the applied generation is a no-op
//!    only when the activated digest matches exactly.
//!
//! Trust anchor: a manifest carries its own public keys, so a
//! self-signed manifest proves nothing on its own. Every entry
//! point therefore requires an out-of-band pin: the SHA-256 of
//! `ed25519_public_key || ml_dsa_65_public_key` for the epoch being
//! trusted (`epoch_key_sha256`). The epoch chain then extends that
//! trust to exactly the pre-committed next epoch, and no further.
//!
//! Signed bytes (the contract a signer must implement):
//! - canonical body = JSON of the manifest without `signatures`,
//!   keys sorted, `,`/`:` separators, ASCII-escaped exactly like
//!   Python `json.dumps(..., sort_keys=True, separators=(",", ":"),
//!   ensure_ascii=True)` in `rout-manifest.py:canonical_digest`;
//! - manifest digest = SHA-256 of the canonical body (checkpoint
//!   chaining uses this digest, hex encoded);
//! - Ed25519 message = `rout-manifest-v2\0` || canonical body;
//! - ML-DSA-65 message = canonical body, FIPS 204 context string
//!   `rout-manifest-v2`.
//!
//! Honest scope: design-start, NOT wired into production
//! `rout-pull.py`, no systemd/docker/secrets activation, no real
//! signing keys or genesis pin exist yet. Nothing here touches
//! production desired-state. Wiring is a separate decision.
#![forbid(unsafe_code)]

pub mod activate;
pub mod fd;
pub mod fetch;
#[cfg(kani)]
mod kani_harnesses;
pub mod pull;
pub mod store;

use std::collections::BTreeMap;
use std::fmt;

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const SCHEMA: u64 = 2;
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
pub const MAX_GRANT_RECORD_BYTES: usize = 64 << 10;
const MAX_FILES: usize = 4096;
const MAX_PATH_LEN: usize = 512;
const MAX_KID_LEN: usize = 128;
const MAX_PRESENTED_LEN: usize = 512;
const DOMAIN: &[u8] = b"rout-manifest-v2";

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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u64,
    epoch: u64,
    generation: u64,
    #[serde(deserialize_with = "de_files")]
    files: BTreeMap<String, String>,
    checkpoint: Checkpoint,
    signatures: Signatures,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    epoch: u64,
    prev_checkpoint_sha256: String,
    next_epoch_key_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signatures {
    ed25519: SignatureLeg,
    ml_dsa_65: SignatureLeg,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureLeg {
    kid: String,
    public_key: String,
    signature: String,
}

/// `files` with duplicate keys refused. A plain map deserialize is
/// last-wins, which would let two different digests for one path
/// collapse into whichever the parser kept.
fn de_files<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object mapping file paths to sha256 digests")
        }
        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut files = BTreeMap::new();
            while let Some((path, digest)) = access.next_entry::<String, String>()? {
                if files.insert(path, digest).is_some() {
                    return Err(serde::de::Error::custom("duplicate file path"));
                }
            }
            Ok(files)
        }
    }
    deserializer.deserialize_map(Visitor)
}

/// A manifest whose structure, pin, and BOTH signatures verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub epoch: u64,
    pub generation: u64,
    /// SHA-256 of the canonical body (checkpoint chain value).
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
/// and for the out-of-band trust pin. Same construction as
/// `rout-manifest.py:epoch_key_hash`.
pub fn epoch_key_sha256(ed25519_pub: &[u8], ml_dsa_65_pub: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ed25519_pub);
    hasher.update(ml_dsa_65_pub);
    hasher.finalize().into()
}

fn decode_b64_exact(value: &str, len: usize, reason: &'static str) -> Result<Vec<u8>, Refused> {
    let decoded = Base64::decode_vec(value).map_err(|_| refuse(reason))?;
    if decoded.len() != len {
        return Err(refuse(reason));
    }
    // Canonical encoding only: re-encoding must reproduce the input
    // byte for byte (rejects non-canonical trailing bits, missing
    // or excess padding that a lenient decoder might accept).
    if Base64::encode_string(&decoded) != value {
        return Err(refuse(reason));
    }
    Ok(decoded)
}

pub(crate) fn check_path(path: &str) -> Result<(), Refused> {
    if path.is_empty() || path.len() > MAX_PATH_LEN {
        return Err(refuse("unsafe file path"));
    }
    // Stricter than the Python foundation on purpose (fail-closed):
    // no absolute paths, no empty/dot/dotdot components, no
    // backslash or control characters that another consumer might
    // interpret as a separator or terminator.
    if path.starts_with('/') || path.contains('\\') || path.chars().any(|c| c.is_control()) {
        return Err(refuse("unsafe file path"));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(refuse("unsafe file path"));
        }
    }
    Ok(())
}

/// Python `json.dumps(..., ensure_ascii=True)` string escaping:
/// quote, backslash, the short escapes, and `\uXXXX` (with
/// surrogate pairs) for controls, DEL, and every non-ASCII char.
fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (' '..='~').contains(&c) => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// Canonical manifest body: the manifest without `signatures`,
/// byte-identical to the Python foundation's canonical form.
fn canonical_body(manifest: &Manifest) -> Vec<u8> {
    let mut out = String::new();
    out.push_str("{\"checkpoint\":{\"epoch\":");
    out.push_str(&manifest.checkpoint.epoch.to_string());
    out.push_str(",\"next_epoch_key_sha256\":");
    push_json_string(&mut out, &manifest.checkpoint.next_epoch_key_sha256);
    out.push_str(",\"prev_checkpoint_sha256\":");
    push_json_string(&mut out, &manifest.checkpoint.prev_checkpoint_sha256);
    out.push_str("},\"epoch\":");
    out.push_str(&manifest.epoch.to_string());
    out.push_str(",\"files\":{");
    for (i, (path, digest)) in manifest.files.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_string(&mut out, path);
        out.push(':');
        push_json_string(&mut out, digest);
    }
    out.push_str("},\"generation\":");
    out.push_str(&manifest.generation.to_string());
    out.push_str(",\"schema\":");
    out.push_str(&manifest.schema.to_string());
    out.push('}');
    out.into_bytes()
}

/// Fuzzing-only entry to the exact schema-2 parser (cargo-fuzz
/// sets `cfg(fuzzing)`; this is absent from every normal build).
/// Returns only structural facts, never key material.
#[cfg(fuzzing)]
pub fn fuzz_parse_manifest(json: &[u8]) -> Result<(u64, u64, u64, usize), Refused> {
    let manifest = parse_manifest(json)?;
    Ok((
        manifest.schema,
        manifest.epoch,
        manifest.generation,
        manifest.files.len(),
    ))
}

fn parse_manifest(json: &[u8]) -> Result<Manifest, Refused> {
    if json.is_empty() || json.len() > MAX_MANIFEST_BYTES {
        return Err(refuse("manifest size out of bounds"));
    }
    // serde_json rejects trailing data, duplicate struct fields,
    // booleans/floats for integer fields, and (via deny_unknown_
    // fields) any key outside the exact schema-2 shape. A missing
    // signature leg is a missing field and refuses the same way:
    // there is no single-leg downgrade path.
    serde_json::from_slice(json).map_err(|_| refuse("manifest is not exact schema-2 JSON"))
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

/// Structural shape gate, pure: exact schema, positive
/// epoch/generation, non-empty bounded file set. Extracted
/// so Kani proves the exact production gate over the full
/// input range.
pub(crate) fn manifest_shape_ok(
    schema: u64,
    epoch: u64,
    generation: u64,
    files_len: usize,
) -> bool {
    schema == SCHEMA && epoch >= 1 && generation >= 1 && (1..=MAX_FILES).contains(&files_len)
}

/// Verify one schema-2 hybrid manifest against an out-of-band pin
/// for its epoch keys. Both signatures must verify (AND).
pub fn verify_manifest(json: &[u8], pin: &[u8; 32]) -> Result<VerifiedManifest, Refused> {
    let manifest = parse_manifest(json)?;
    if !manifest_shape_ok(
        manifest.schema,
        manifest.epoch,
        manifest.generation,
        manifest.files.len(),
    ) {
        return Err(refuse(
            "schema must be 2, epoch/generation positive, files non-empty bounded",
        ));
    }
    for (path, digest) in &manifest.files {
        check_path(path)?;
        let hex_part = digest
            .strip_prefix("sha256:")
            .ok_or(refuse("bad file digest"))?;
        if !is_sha256_hex(hex_part) {
            return Err(refuse("bad file digest"));
        }
    }
    if manifest.checkpoint.epoch != manifest.epoch {
        return Err(refuse("checkpoint epoch must equal manifest epoch"));
    }
    if !is_sha256_hex(&manifest.checkpoint.prev_checkpoint_sha256)
        || !is_sha256_hex(&manifest.checkpoint.next_epoch_key_sha256)
    {
        return Err(refuse("checkpoint hashes must be sha256 hex"));
    }
    let ed = &manifest.signatures.ed25519;
    let pq = &manifest.signatures.ml_dsa_65;
    for leg in [ed, pq] {
        if leg.kid.is_empty() || leg.kid.len() > MAX_KID_LEN {
            return Err(refuse("kid must be non-empty and bounded"));
        }
    }
    if ed.kid == pq.kid {
        return Err(refuse("hybrid legs must have distinct kids"));
    }
    let ed_pub = decode_b64_exact(
        &ed.public_key,
        ED25519_PUB_LEN,
        "ed25519 public key must be canonical base64 of 32 bytes",
    )?;
    let ed_sig = decode_b64_exact(
        &ed.signature,
        ED25519_SIG_LEN,
        "ed25519 signature must be canonical base64 of 64 bytes",
    )?;
    let pq_pub = decode_b64_exact(
        &pq.public_key,
        MLDSA65_PUB_LEN,
        "ml_dsa_65 public key must be canonical base64 of 1952 bytes",
    )?;
    let pq_sig = decode_b64_exact(
        &pq.signature,
        MLDSA65_SIG_LEN,
        "ml_dsa_65 signature must be canonical base64 of 3309 bytes",
    )?;

    // Trust anchor first: the keys in the manifest must be exactly
    // the pinned epoch keys, compared in constant time.
    let epoch_key = epoch_key_sha256(&ed_pub, &pq_pub);
    if !bool::from(epoch_key.ct_eq(pin)) {
        return Err(refuse("epoch keys do not match the pinned hash"));
    }

    let body = canonical_body(&manifest);
    let digest: [u8; 32] = Sha256::digest(&body).into();

    let ed_pub_arr: [u8; ED25519_PUB_LEN] = ed_pub
        .as_slice()
        .try_into()
        .map_err(|_| refuse("ed25519 public key length"))?;
    let ed_sig_arr: [u8; ED25519_SIG_LEN] = ed_sig
        .as_slice()
        .try_into()
        .map_err(|_| refuse("ed25519 signature length"))?;
    let mut ed_message = Vec::with_capacity(DOMAIN.len() + 1 + body.len());
    ed_message.extend_from_slice(DOMAIN);
    ed_message.push(0);
    ed_message.extend_from_slice(&body);
    verify_ed25519_strict(&ed_pub_arr, &ed_message, &ed_sig_arr)?;

    // Post-quantum leg: ML-DSA-65 (FIPS 204), domain-separated by
    // the FIPS 204 context string. AND, never OR: reaching here
    // with a bad ML-DSA leg still refuses.
    let pq_pub_arr: [u8; MLDSA65_PUB_LEN] = pq_pub
        .as_slice()
        .try_into()
        .map_err(|_| refuse("ml_dsa_65 public key length"))?;
    let pq_sig_arr: [u8; MLDSA65_SIG_LEN] = pq_sig
        .as_slice()
        .try_into()
        .map_err(|_| refuse("ml_dsa_65 signature length"))?;
    verify_ml_dsa_65(&pq_pub_arr, &body, DOMAIN, &pq_sig_arr)?;

    Ok(VerifiedManifest {
        epoch: manifest.epoch,
        generation: manifest.generation,
        digest,
        epoch_key_sha256: epoch_key,
        prev_checkpoint_sha256: manifest.checkpoint.prev_checkpoint_sha256.clone(),
        next_epoch_key_sha256: manifest.checkpoint.next_epoch_key_sha256.clone(),
        files: manifest.files.clone(),
    })
}

/// Monotone epoch gate: advance by exactly 1, never wrap, never
/// roll back. `checked_add` makes `prev == u64::MAX` refuse
/// instead of overflowing.
pub(crate) fn epoch_advance_ok(prev: u64, next: u64) -> bool {
    prev.checked_add(1) == Some(next)
}

/// Grant TTL window gate: `expires_at - now` in `1..=3600`,
/// computed with `checked_sub` so extreme timestamps refuse
/// instead of overflowing.
pub(crate) fn grant_window_ok(expires_at: i64, now: i64) -> bool {
    match expires_at.checked_sub(now) {
        Some(window) => window > 0 && window <= MAX_GRANT_TTL_SECONDS,
        None => false,
    }
}

/// Verify an epoch advance: `prev` against the out-of-band pin,
/// then `next` against the keys `prev` pre-committed. Both
/// manifests need both signature legs; gaps, replays, rollbacks,
/// unchained checkpoints and swapped next keys all refuse.
pub fn verify_epoch_advance(
    prev_json: &[u8],
    next_json: &[u8],
    pin: &[u8; 32],
) -> Result<VerifiedManifest, Refused> {
    let prev = verify_manifest(prev_json, pin)?;
    let next_pin = parse_sha256_hex(&prev.next_epoch_key_sha256)?;
    let next = verify_manifest(next_json, &next_pin)?;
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantRecord {
    pub token_sha256: String,
    pub slot: String,
    pub sha256: String,
    pub size: u64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
}

pub(crate) fn parse_grant_record(record_json: &[u8]) -> Result<GrantRecord, Refused> {
    if record_json.is_empty() || record_json.len() > MAX_GRANT_RECORD_BYTES {
        return Err(refuse("grant record size out of bounds"));
    }
    serde_json::from_slice(record_json)
        .map_err(|_| refuse("grant record is not exact hash-only JSON"))
}

/// Hash-only single-use write-only upload grant policy check.
///
/// `record_json` is the stored grant: exactly `{token_sha256, slot,
/// sha256, size, expires_at, used_at}`. A record carrying the
/// presented value itself (or any extra field) refuses by shape.
/// `store::GrantStore::consume` wraps this with the atomic
/// anti-replay marker; this function alone does not consume.
#[allow(clippy::too_many_arguments)]
pub fn validate_upload_grant(
    record_json: &[u8],
    presented: &[u8],
    method: &str,
    slot: &str,
    sha256_hex: &str,
    size: u64,
    now: i64,
) -> Result<(), Refused> {
    let record = parse_grant_record(record_json)?;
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
    if !is_sha256_hex(sha256_hex) || record.sha256 != sha256_hex {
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
    let expected = parse_sha256_hex(&record.token_sha256)
        .map_err(|_| refuse("grant token hash must be sha256 hex"))?;
    let actual: [u8; 32] = Sha256::digest(presented).into();
    if !bool::from(actual.ct_eq(&expected)) {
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

    /// Build a real hybrid-signed schema-2 manifest with TEST keys.
    fn signed_manifest(
        keys: &EpochKeys,
        epoch: u64,
        generation: u64,
        prev_hex: &str,
        next_key_hex: &str,
    ) -> Vec<u8> {
        let manifest = Manifest {
            schema: SCHEMA,
            epoch,
            generation,
            files: BTreeMap::from([(
                "scripts/rout-pull.py".to_string(),
                format!("sha256:{}", "a".repeat(64)),
            )]),
            checkpoint: Checkpoint {
                epoch,
                prev_checkpoint_sha256: prev_hex.to_string(),
                next_epoch_key_sha256: next_key_hex.to_string(),
            },
            signatures: Signatures {
                ed25519: SignatureLeg {
                    kid: format!("ed-{epoch}"),
                    public_key: String::new(),
                    signature: String::new(),
                },
                ml_dsa_65: SignatureLeg {
                    kid: format!("pq-{epoch}"),
                    public_key: String::new(),
                    signature: String::new(),
                },
            },
        };
        let body = canonical_body(&manifest);
        let ed_signing = SigningKey::from_bytes(&keys.ed_seed);
        let mut ed_message = DOMAIN.to_vec();
        ed_message.push(0);
        ed_message.extend_from_slice(&body);
        let ed_sig = ed_signing.sign(&ed_message).to_bytes();
        let (pq_pub, pq_priv) = fips204::ml_dsa_65::KG::keygen_from_seed(&keys.pq_seed);
        let pq_sig = pq_priv
            .try_sign_with_seed(&[0x5a; 32], &body, DOMAIN)
            .expect("test signing must succeed");
        let value = serde_json::json!({
            "schema": SCHEMA,
            "epoch": epoch,
            "generation": generation,
            "files": {"scripts/rout-pull.py": format!("sha256:{}", "a".repeat(64))},
            "checkpoint": {
                "epoch": epoch,
                "prev_checkpoint_sha256": prev_hex,
                "next_epoch_key_sha256": next_key_hex,
            },
            "signatures": {
                "ed25519": {
                    "kid": format!("ed-{epoch}"),
                    "public_key": Base64::encode_string(&ed_signing.verifying_key().to_bytes()),
                    "signature": Base64::encode_string(&ed_sig),
                },
                "ml_dsa_65": {
                    "kid": format!("pq-{epoch}"),
                    "public_key": Base64::encode_string(&pq_pub.into_bytes()),
                    "signature": Base64::encode_string(&pq_sig),
                },
            },
        });
        serde_json::to_vec(&value).expect("fixture serializes")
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
        let json = signed_manifest(&keys, 1, 60, &"b".repeat(64), &hex(&pin_of(&epoch2())));
        (json, pin_of(&keys))
    }

    fn mutate(json: &[u8], f: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut value: serde_json::Value = serde_json::from_slice(json).expect("fixture parses");
        f(&mut value);
        serde_json::to_vec(&value).expect("mutated fixture serializes")
    }

    #[test]
    fn canonical_digest_matches_python_foundation() {
        // Expected value computed with Python json.dumps(sort_keys,
        // separators, ensure_ascii) + hashlib.sha256 over this body,
        // i.e. rout-manifest.py:canonical_digest, not with this code.
        let manifest = Manifest {
            schema: 2,
            epoch: 1,
            generation: 60,
            files: BTreeMap::from([(
                "scripts/rout-pull.py".to_string(),
                format!("sha256:{}", "a".repeat(64)),
            )]),
            checkpoint: Checkpoint {
                epoch: 1,
                prev_checkpoint_sha256: "b".repeat(64),
                next_epoch_key_sha256: "c".repeat(64),
            },
            signatures: Signatures {
                ed25519: SignatureLeg {
                    kid: "ed-1".into(),
                    public_key: String::new(),
                    signature: String::new(),
                },
                ml_dsa_65: SignatureLeg {
                    kid: "pq-1".into(),
                    public_key: String::new(),
                    signature: String::new(),
                },
            },
        };
        let digest: [u8; 32] = Sha256::digest(canonical_body(&manifest)).into();
        assert_eq!(
            hex(&digest),
            "858d29ce2f71a6517267dba3f62425ff932fec0e9de42280c6a4d45df9db3fb1"
        );
    }

    #[test]
    fn valid_hybrid_manifest_verifies_both_legs() {
        let (json, pin) = base_manifest();
        let verified = verify_manifest(&json, &pin).expect("both legs valid");
        assert_eq!(verified.epoch, 1);
        assert_eq!(verified.generation, 60);
        assert_eq!(verified.files.len(), 1);
    }

    #[test]
    fn wrong_pin_refuses_self_signed_manifest() {
        let (json, _pin) = base_manifest();
        assert!(verify_manifest(&json, &[0u8; 32]).is_err());
    }

    #[test]
    fn tampered_body_refuses() {
        let (json, pin) = base_manifest();
        let tampered = mutate(&json, |v| {
            v["generation"] = serde_json::json!(61);
        });
        assert!(verify_manifest(&tampered, &pin).is_err());
    }

    #[test]
    fn either_leg_alone_is_not_enough() {
        let (json, pin) = base_manifest();
        let pq_bad = mutate(&json, |v| {
            let sig = v["signatures"]["ml_dsa_65"]["signature"]
                .as_str()
                .expect("sig")
                .to_string();
            let mut bytes = Base64::decode_vec(&sig).expect("b64");
            bytes[100] ^= 1;
            v["signatures"]["ml_dsa_65"]["signature"] =
                serde_json::json!(Base64::encode_string(&bytes));
        });
        assert!(verify_manifest(&pq_bad, &pin).is_err());
        let ed_bad = mutate(&json, |v| {
            let sig = v["signatures"]["ed25519"]["signature"]
                .as_str()
                .expect("sig")
                .to_string();
            let mut bytes = Base64::decode_vec(&sig).expect("b64");
            bytes[10] ^= 1;
            v["signatures"]["ed25519"]["signature"] =
                serde_json::json!(Base64::encode_string(&bytes));
        });
        assert!(verify_manifest(&ed_bad, &pin).is_err());
    }

    #[test]
    fn structural_downgrades_refuse() {
        let (json, pin) = base_manifest();
        for mutated in [
            mutate(&json, |v| {
                v["signatures"]
                    .as_object_mut()
                    .expect("obj")
                    .remove("ml_dsa_65");
            }),
            mutate(&json, |v| {
                v["signatures"]
                    .as_object_mut()
                    .expect("obj")
                    .remove("ed25519");
            }),
            mutate(&json, |v| v["schema"] = serde_json::json!(1)),
            mutate(&json, |v| v["extra"] = serde_json::json!(true)),
            mutate(&json, |v| {
                v["signatures"]["ml_dsa_65"]["kid"] = serde_json::json!("ed-1");
            }),
            mutate(&json, |v| {
                v["files"] =
                    serde_json::json!({"../etc/passwd": format!("sha256:{}", "a".repeat(64))});
            }),
            mutate(&json, |v| {
                v["checkpoint"]["epoch"] = serde_json::json!(2);
            }),
            mutate(&json, |v| {
                let pk = v["signatures"]["ed25519"]["public_key"]
                    .as_str()
                    .expect("pk")
                    .trim_end_matches('=')
                    .to_string();
                v["signatures"]["ed25519"]["public_key"] = serde_json::json!(pk);
            }),
        ] {
            assert!(verify_manifest(&mutated, &pin).is_err());
        }
        let text = String::from_utf8(json.clone()).expect("utf8");
        let dup = text.replacen(
            "\"files\":{",
            &format!(
                "\"files\":{{\"scripts/rout-pull.py\":\"sha256:{}\",",
                "d".repeat(64)
            ),
            1,
        );
        assert!(verify_manifest(dup.as_bytes(), &pin).is_err());
        let mut trailing = json.clone();
        trailing.extend_from_slice(b" {}");
        assert!(verify_manifest(&trailing, &pin).is_err());
    }

    #[test]
    fn epoch_advance_chained_and_precommitted() {
        let (prev_json, pin) = base_manifest();
        let prev = verify_manifest(&prev_json, &pin).expect("prev valid");
        let next_json = signed_manifest(&epoch2(), 2, 61, &prev.digest_hex(), &"e".repeat(64));
        let next = verify_epoch_advance(&prev_json, &next_json, &pin).expect("advance valid");
        assert_eq!(next.epoch, 2);
        assert_eq!(next.generation, 61);
    }

    #[test]
    fn epoch_advance_negatives_refuse() {
        let (prev_json, pin) = base_manifest();
        let prev = verify_manifest(&prev_json, &pin).expect("prev valid");
        let gap = signed_manifest(&epoch2(), 3, 62, &prev.digest_hex(), &"e".repeat(64));
        assert!(verify_epoch_advance(&prev_json, &gap, &pin).is_err());
        let replay = signed_manifest(&epoch2(), 1, 61, &prev.digest_hex(), &"e".repeat(64));
        assert!(verify_epoch_advance(&prev_json, &replay, &pin).is_err());
        let swapped_keys = EpochKeys {
            ed_seed: [31; 32],
            pq_seed: [33; 32],
        };
        let swapped = signed_manifest(&swapped_keys, 2, 61, &prev.digest_hex(), &"e".repeat(64));
        assert!(verify_epoch_advance(&prev_json, &swapped, &pin).is_err());
        let unchained = signed_manifest(&epoch2(), 2, 61, &"f".repeat(64), &"e".repeat(64));
        assert!(verify_epoch_advance(&prev_json, &unchained, &pin).is_err());
        let stale = signed_manifest(&epoch2(), 2, 60, &prev.digest_hex(), &"e".repeat(64));
        assert!(verify_epoch_advance(&prev_json, &stale, &pin).is_err());
    }

    fn grant_record() -> Vec<u8> {
        let presented_hash: [u8; 32] = Sha256::digest(b"grant-presented-value").into();
        let object_hash: [u8; 32] = Sha256::digest(b"object").into();
        serde_json::to_vec(&serde_json::json!({
            "token_sha256": hex(&presented_hash),
            "slot": "rout_overlay_internal",
            "sha256": hex(&object_hash),
            "size": 512,
            "expires_at": 2000,
            "used_at": null,
        }))
        .expect("record serializes")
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
        assert!(base(
            b"grant-presented-value",
            "GET",
            "rout_overlay_internal",
            &object_hex,
            512,
            1000
        )
        .is_err());
        assert!(base(
            b"grant-presented-value",
            "DELETE",
            "rout_overlay_internal",
            &object_hex,
            512,
            1000
        )
        .is_err());
        assert!(base(
            b"grant-presented-value",
            "PUT",
            "rout_overlay_audit",
            &object_hex,
            512,
            1000
        )
        .is_err());
        assert!(base(
            b"grant-presented-value",
            "PUT",
            "rout_overlay_internal",
            &"0".repeat(64),
            512,
            1000
        )
        .is_err());
        assert!(base(
            b"grant-presented-value",
            "PUT",
            "rout_overlay_internal",
            &object_hex,
            513,
            1000
        )
        .is_err());
        assert!(base(
            b"grant-presented-value",
            "PUT",
            "rout_overlay_internal",
            &object_hex,
            512,
            2000
        )
        .is_err());
        assert!(base(
            b"wrong-value",
            "PUT",
            "rout_overlay_internal",
            &object_hex,
            512,
            1000
        )
        .is_err());
        assert!(base(b"", "PUT", "rout_overlay_internal", &object_hex, 512, 1000).is_err());
        let used = mutate(&record, |v| v["used_at"] = serde_json::json!(1500));
        assert!(grant_check(&used).is_err());
        let long_ttl = mutate(&record, |v| {
            v["expires_at"] = serde_json::json!(1000 + 3601)
        });
        assert!(grant_check(&long_ttl).is_err());
        let leaky = mutate(&record, |v| {
            v["presented"] = serde_json::json!("grant-presented-value");
        });
        assert!(grant_check(&leaky).is_err());
    }
}
