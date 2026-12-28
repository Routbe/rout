//! Typed blind-index + legacy pepper-HMAC operations (kr2 zone).
//!
//! These are NOT generic HMAC oracles. The provisioning bundle
//! allowlists each slot's exact binding before any value is seen:
//! a blind slot fixes (purpose, table, column, normalization) and
//! a pepper slot fixes the legacy label (= its purpose). The
//! caller supplies only the value/preimage; there is no field for
//! material, a label, a table or a normalization override, so a
//! compromised caller cannot transplant an index across columns
//! or turn the broker into an HMAC oracle for another domain.
//! Both ops share a dedicated, lower breaker (see main.rs):
//! a deterministic index over low-entropy values (emails) is a
//! dictionary oracle by construction, so its budget is separate
//! from and tighter than seal/open.
//!
//! Blind index (new writes): HKDF-SHA256 domain-separated
//! derivation, then HMAC-SHA256 over the broker-normalized value.
//! Normalization happens INSIDE the broker from a closed enum,
//! never caller-asserted: two spellings the enum maps together
//! index together, and a caller cannot smuggle a pre-normalized
//! variant past the binding.
//!
//! Pepper candidates (legacy dual-lookup): byte-identical to the
//! TypeScript `pepperedHashCandidates` construction
//! `HMAC-SHA256(key = "{label}-{kid}:{material}", preimage)` so
//! existing stored hashes keep matching when env material is
//! removed. Current kid first, previous second, one RPC and one
//! breaker charge for the pair. New code should store blind
//! indexes, not pepper hashes; this op exists to close the
//! env-material custody gap, not to bless the legacy shape.
#![forbid(unsafe_code)]

use crate::hmac_sha256;
use crate::kr2::Kid;
use zeroize::Zeroizing;

/// Closed normalization enum. Byte values are provisioning/IPC
/// wire values; adding a variant is a reviewed format change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Norm {
    /// Trim ASCII whitespace, ASCII-lowercase, strict shape.
    /// Non-ASCII refuses: IDNA/punycode and SMTPUTF8 policy are
    /// caller-layer decisions that must land before this op is
    /// wired for internationalized addresses, never a silent
    /// Unicode fold inside the broker.
    EmailV1 = 1,
    /// Exact UTF-8 bytes, no fold. For opaque identifiers whose
    /// canonical form the issuing system already owns.
    ExactV1 = 2,
}

impl Norm {
    pub fn from_byte(b: u8) -> Result<Self, &'static str> {
        match b {
            1 => Ok(Norm::EmailV1),
            2 => Ok(Norm::ExactV1),
            _ => Err("unknown normalization byte"),
        }
    }
}

fn valid_field(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.contains('\0')
}

fn lp(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

/// Broker-side normalization. The value is caller-supplied (not
/// secret from the caller), so shape branches here leak nothing
/// the caller did not send; the secret-dependent work is the
/// HMAC under material that never leaves the key page.
pub fn normalize(norm: Norm, value: &str) -> Result<Vec<u8>, &'static str> {
    match norm {
        Norm::ExactV1 => {
            if value.is_empty() || value.len() > 1024 || value.chars().any(|c| c.is_control()) {
                return Err("exact value shape invalid");
            }
            Ok(value.as_bytes().to_vec())
        }
        Norm::EmailV1 => {
            let v = value.trim_matches(|c: char| c.is_ascii_whitespace());
            if v.len() < 3 || v.len() > 320 || !v.is_ascii() {
                return Err("email shape invalid");
            }
            let (local, domain) = v.split_once('@').ok_or("email shape invalid")?;
            let shape_ok = !local.is_empty()
                && local.len() <= 64
                && !domain.is_empty()
                && !domain.contains('@')
                && v.bytes().all(|b| b > 0x20 && b != 0x7f)
                && !local.starts_with('.')
                && !local.ends_with('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !domain.starts_with('-')
                && !v.contains("..");
            if !shape_ok {
                return Err("email shape invalid");
            }
            Ok(v.to_ascii_lowercase().into_bytes())
        }
    }
}

/// Deterministic blind index for one allowlisted binding.
/// `material` is lent from the key page, never copied out; the
/// derived key is zeroized on drop.
pub fn blind_index(
    material: &[u8],
    kid: Kid,
    purpose: &str,
    table: &str,
    column: &str,
    norm: Norm,
    value: &str,
) -> Result<[u8; 32], &'static str> {
    if material.len() < 32 || ![purpose, table, column].iter().all(|f| valid_field(f)) {
        return Err("blind material/binding invalid");
    }
    let normalized = Zeroizing::new(normalize(norm, value)?);
    // HKDF-SHA256(ikm=material, salt=domain, info=binding, L=32),
    // same one-block shape as kr2 derive_key, distinct domain.
    let prk = hmac_sha256(b"rout-blind-index-v1", &[material]);
    let mut info = b"rout-blind-index-v1-key".to_vec();
    for field in [purpose, table, column, kid.as_str()] {
        lp(&mut info, field.as_bytes());
    }
    lp(&mut info, &[norm as u8]);
    let key = hmac_sha256(&*prk, &[&info, &[1]]);
    let mut msg = b"rout-blind-index-v1-value".to_vec();
    lp(&mut msg, &normalized);
    Ok(*hmac_sha256(&*key, &[&msg]))
}

/// Legacy pepper hash for one kid, byte-identical to the former
/// TS env-HMAC construction `HMAC("{label}-{kid}:{material}",
/// preimage)` (removed from TS in wave4 block3; this broker op
/// is now its only implementation). Material must
/// be UTF-8 because the legacy key is a string concatenation;
/// non-UTF-8 material refuses instead of inventing an encoding
/// that would silently orphan stored hashes.
pub fn pepper_hash(
    material: &[u8],
    kid: Kid,
    label: &str,
    preimage: &str,
) -> Result<[u8; 32], &'static str> {
    if material.len() < 32 || !valid_field(label) {
        return Err("pepper material/label invalid");
    }
    if preimage.is_empty() || preimage.len() > 1024 || preimage.contains('\0') {
        return Err("pepper preimage shape invalid");
    }
    let material = std::str::from_utf8(material).map_err(|_| "pepper material not utf-8")?;
    let key = Zeroizing::new(format!("{label}-{}:{material}", kid.as_str()));
    Ok(*hmac_sha256(key.as_bytes(), &[preimage.as_bytes()]))
}

/// Dual-lookup candidates, current kid first. `previous` is the
/// v1 material when current is v2; provisioning enforces that
/// pairing, this function enforces it again (defence in depth:
/// a v1 current with a previous, or v2 without, is a shape bug
/// and refuses rather than returning a half-pair a caller could
/// store as the only candidate).
pub fn pepper_candidates(
    current: &[u8],
    current_kid: Kid,
    previous: Option<&[u8]>,
    label: &str,
    preimage: &str,
) -> Result<Vec<(Kid, [u8; 32])>, &'static str> {
    match (current_kid, previous) {
        (Kid::V1, None) => Ok(vec![(
            Kid::V1,
            pepper_hash(current, Kid::V1, label, preimage)?,
        )]),
        (Kid::V2, Some(prev)) => Ok(vec![
            (Kid::V2, pepper_hash(current, Kid::V2, label, preimage)?),
            (Kid::V1, pepper_hash(prev, Kid::V1, label, preimage)?),
        ]),
        _ => Err("pepper kid/material pairing invalid"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    const V2: &[u8] = b"222222222222222222222222222222222222222222222222";
    const V1: &[u8] = b"111111111111111111111111111111111111111111111111";

    #[test]
    fn pepper_byte_identical_to_typescript_legacy() {
        // Independent Python hmac.new(b"rout-subscriber-hash-v2:" +
        // b"2"*48, b"ann@example.org", sha256) — the exact TS
        // construction. Drift here orphans stored hashes.
        let cands = pepper_candidates(
            V2,
            Kid::V2,
            Some(V1),
            "rout-subscriber-hash",
            "ann@example.org",
        )
        .unwrap();
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].0, Kid::V2);
        assert_eq!(
            hex(&cands[0].1),
            "3f08345d30fa716ce998789387fdc2f1c07603d3724ba0c11a6e754f0d554355"
        );
        assert_eq!(cands[1].0, Kid::V1);
        assert_eq!(
            hex(&cands[1].1),
            "bb9eba3b0015808fd9f62a052e2915d10944649b68acb3b975d013a62e99dd08"
        );
        // Single-kid population and pairing negatives.
        assert_eq!(
            pepper_candidates(V1, Kid::V1, None, "l", "x")
                .unwrap()
                .len(),
            1
        );
        assert!(pepper_candidates(V2, Kid::V2, None, "l", "x").is_err());
        assert!(pepper_candidates(V1, Kid::V1, Some(V2), "l", "x").is_err());
        assert!(pepper_hash(b"\xff".repeat(48).as_slice(), Kid::V2, "l", "x").is_err());
        assert!(pepper_hash(V2, Kid::V2, "l", "").is_err());
        assert!(pepper_hash(b"short", Kid::V2, "l", "x").is_err());
    }

    #[test]
    fn blind_index_deterministic_bound_and_normalized() {
        let idx = |table, column, norm, value| {
            blind_index(
                V2,
                Kid::V2,
                "rout-subscriber-hash",
                table,
                column,
                norm,
                value,
            )
            .unwrap()
        };
        let base = idx(
            "subscribers",
            "email_hash",
            Norm::EmailV1,
            "ann@example.org",
        );
        // Normalization inside the broker: case/whitespace fold.
        assert_eq!(
            base,
            idx(
                "subscribers",
                "email_hash",
                Norm::EmailV1,
                "  Ann@Example.ORG "
            )
        );
        // Every binding field separates the oracle.
        assert_ne!(
            base,
            idx("members", "email_hash", Norm::EmailV1, "ann@example.org")
        );
        assert_ne!(
            base,
            idx(
                "subscribers",
                "other_hash",
                Norm::EmailV1,
                "ann@example.org"
            )
        );
        assert_ne!(
            base,
            idx(
                "subscribers",
                "email_hash",
                Norm::ExactV1,
                "ann@example.org"
            )
        );
        assert_ne!(
            base,
            blind_index(
                V2,
                Kid::V1,
                "rout-subscriber-hash",
                "subscribers",
                "email_hash",
                Norm::EmailV1,
                "ann@example.org"
            )
            .unwrap()
        );
        assert_ne!(
            base,
            blind_index(
                V1,
                Kid::V2,
                "rout-subscriber-hash",
                "subscribers",
                "email_hash",
                Norm::EmailV1,
                "ann@example.org"
            )
            .unwrap()
        );
        assert_ne!(
            base,
            idx(
                "subscribers",
                "email_hash",
                Norm::EmailV1,
                "bob@example.org"
            )
        );
        // Blind index is not the pepper hash of the same value:
        // distinct domains, no cross-protocol transplant.
        assert_ne!(
            base,
            pepper_hash(V2, Kid::V2, "rout-subscriber-hash", "ann@example.org").unwrap()
        );
    }

    #[test]
    fn normalization_negatives_fail_closed() {
        for bad in [
            "",
            "no-at-sign",
            "a@@b.example",
            "@example.org",
            "ann@",
            ".ann@example.org",
            "ann.@example.org",
            "ann@example..org",
            "ann@.example.org",
            "ann smith@example.org",
            "ann@exa mple.org",
            "ann@exämple.org",
        ] {
            assert!(normalize(Norm::EmailV1, bad).is_err(), "email {bad:?}");
        }
        assert!(normalize(Norm::ExactV1, "").is_err());
        assert!(normalize(Norm::ExactV1, "a\0b").is_err());
        assert!(normalize(Norm::ExactV1, &"x".repeat(1025)).is_err());
        assert_eq!(
            normalize(Norm::ExactV1, "Case-Sensitive").unwrap(),
            b"Case-Sensitive"
        );
        assert!(Norm::from_byte(0).is_err());
        assert!(Norm::from_byte(3).is_err());
    }
}
