#![forbid(unsafe_code)]
//! Policy layers: OIDC multi-builder quorum, C2SP-style witness
//! 2-of-3 + timelock, TUF root assurance_tier, one-way ratchet.
//! Attestation/checkpoint signatures are Ed25519 over canonical
//! bytes defined here; JWT/JWKS fetching is out of scope for v0
//! (the policy decision is what is proven, transport is not).
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

fn verify_ed(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(pk)
        .map(|vk| vk.verify_strict(msg, &Signature::from_bytes(sig)).is_ok())
        .unwrap_or(false)
}
pub fn sign_ed(seed: &[u8; 32], msg: &[u8]) -> ([u8; 32], [u8; 64]) {
    let sk = SigningKey::from_bytes(seed);
    (sk.verifying_key().to_bytes(), sk.sign(msg).to_bytes())
}

// ---- OIDC multi-builder quorum ---------------------------------
pub struct BuilderAttestation {
    pub issuer: String,
    pub subject: String,
    pub builder: String,
    pub artifact_sha256: [u8; 32],
    pub expires_unix: u64,
    pub sig: [u8; 64],
}
impl BuilderAttestation {
    pub fn canonical(&self) -> Vec<u8> {
        format!(
            "ROUT-OIDC-BUILDER-V0\n{}\n{}\n{}\n{}\n{}",
            self.issuer,
            self.subject,
            self.builder,
            crate::hex_encode(&self.artifact_sha256),
            self.expires_unix
        )
        .into_bytes()
    }
}
/// Trusted: (builder, issuer, pk). Require >=2 distinct builders
/// AND >=2 distinct issuers, same digest, unexpired, all sigs
/// valid (present-but-invalid poisons).
pub fn verify_builder_quorum(
    trusted: &[(&str, &str, [u8; 32])],
    atts: &[BuilderAttestation],
    want_digest: &[u8; 32],
    now: u64,
) -> Result<(), String> {
    let mut builders: Vec<&str> = Vec::new();
    let mut issuers: Vec<&str> = Vec::new();
    for a in atts {
        let t = trusted
            .iter()
            .find(|(b, i, _)| *b == a.builder && *i == a.issuer)
            .ok_or_else(|| format!("untrusted builder/issuer {}/{}", a.builder, a.issuer))?;
        if a.artifact_sha256 != *want_digest {
            return Err("digest mismatch".into());
        }
        if a.expires_unix <= now {
            return Err("attestation expired".into());
        }
        if !verify_ed(&t.2, &a.canonical(), &a.sig) {
            return Err("attestation signature invalid: quorum poisoned".into());
        }
        if builders.contains(&a.builder.as_str()) {
            return Err("duplicate builder".into());
        }
        builders.push(&a.builder);
        if !issuers.contains(&a.issuer.as_str()) {
            issuers.push(&a.issuer);
        }
    }
    if builders.len() < 2 || issuers.len() < 2 {
        return Err(format!(
            "need >=2 builders and >=2 issuers, got {}/{}",
            builders.len(),
            issuers.len()
        ));
    }
    Ok(())
}

// ---- C2SP witness 2-of-3 + timelock -----------------------------
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root: [u8; 32],
    pub timestamp_unix: u64,
    pub unlock_unix: u64,
}
impl Checkpoint {
    pub fn canonical(&self) -> Vec<u8> {
        format!(
            "ROUT-C2SP-CHECKPOINT-V0\n{}\n{}\n{}\n{}\n{}",
            self.origin,
            self.tree_size,
            crate::hex_encode(&self.root),
            self.timestamp_unix,
            self.unlock_unix
        )
        .into_bytes()
    }
}
/// Cosigs: (witness index 0..3, sig). Timelock: `now` must be
/// >= unlock; monotonic: tree_size must exceed `prev_size`
/// (or equal only with identical root, handled by caller passing
/// prev root check via size strictness here).
pub fn verify_witness(
    witness_pks: &[[u8; 32]; 3],
    cp: &Checkpoint,
    cosigs: &[(usize, [u8; 64])],
    prev_size: u64,
    now: u64,
) -> Result<(), String> {
    if now < cp.unlock_unix {
        return Err(format!("timelock: unlock {} > now {}", cp.unlock_unix, now));
    }
    if cp.tree_size <= prev_size {
        return Err("checkpoint not monotonic".into());
    }
    let mut seen = [false; 3];
    let mut valid = 0;
    for (idx, sig) in cosigs {
        if *idx >= 3 || seen[*idx] {
            return Err("duplicate/unknown witness".into());
        }
        seen[*idx] = true;
        if !verify_ed(&witness_pks[*idx], &cp.canonical(), sig) {
            return Err("cosignature invalid: poisoned".into());
        }
        valid += 1;
    }
    if valid < 2 {
        return Err(format!("only {valid} cosignatures, need 2-of-3"));
    }
    Ok(())
}

// ---- TUF root, assurance_tier cross-domain-genesis-v0 -------------
pub const TIER_V0: &str = "cross-domain-genesis-v0";
pub const MAX_V0_DAYS: u64 = 180;
pub struct TufRootV0 {
    pub version: u64,
    pub assurance_tier: String,
    pub hardware_claim: bool,
    pub issued_unix: u64,
    pub expires_unix: u64,
    pub threshold: u8,
    pub custodian_pks: [[u8; 32]; 3],
}
impl TufRootV0 {
    pub fn canonical(&self) -> Vec<u8> {
        format!(
            "ROUT-TUF-ROOT-V0\n{}\n{}\n{}\n{}\n{}\n{}",
            self.version,
            self.assurance_tier,
            self.hardware_claim,
            self.issued_unix,
            self.expires_unix,
            self.threshold
        )
        .into_bytes()
    }
    pub fn verify(&self, sigs: &[(usize, [u8; 64])], now: u64) -> Result<(), String> {
        if self.assurance_tier != TIER_V0 {
            return Err(format!("tier {:?} != {TIER_V0}", self.assurance_tier));
        }
        if self.hardware_claim {
            return Err("hardware claim refused in v0".into());
        }
        if self.threshold != 2 {
            return Err("threshold must be 2".into());
        }
        let span = self
            .expires_unix
            .checked_sub(self.issued_unix)
            .ok_or("expiry before issue")?;
        if span == 0 || span > MAX_V0_DAYS * 86_400 {
            return Err(format!("validity {span}s exceeds max 180d"));
        }
        if now < self.issued_unix || now >= self.expires_unix {
            return Err("root not currently valid".into());
        }
        let mut seen = [false; 3];
        let mut valid = 0;
        for (idx, sig) in sigs {
            if *idx >= 3 || seen[*idx] {
                return Err("duplicate/unknown custodian".into());
            }
            seen[*idx] = true;
            if !verify_ed(&self.custodian_pks[*idx], &self.canonical(), sig) {
                return Err("root signature invalid: poisoned".into());
            }
            valid += 1;
        }
        if valid < 2 {
            return Err(format!("only {valid} root signatures, need 2-of-3"));
        }
        Ok(())
    }
}

// ---- One-way ratchet v0 -> v1 -----------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    V0Software,
    V1Hardware,
}
#[derive(Debug, Clone, Copy)]
pub struct Ratchet {
    pub tier: Tier,
    /// Latched forever once v1 is reached.
    pub downgrade_refused_forever: bool,
}
impl Ratchet {
    pub fn new_v0() -> Self {
        Ratchet {
            tier: Tier::V0Software,
            downgrade_refused_forever: false,
        }
    }
    pub fn transition(&mut self, to: Tier, hardware_2of3_attested: bool) -> Result<(), String> {
        match (self.tier, to) {
            (Tier::V0Software, Tier::V1Hardware) => {
                if !hardware_2of3_attested {
                    return Err("v1 requires hardware-2of3 attestation".into());
                }
                self.tier = Tier::V1Hardware;
                self.downgrade_refused_forever = true;
                Ok(())
            }
            (Tier::V1Hardware, Tier::V0Software) => Err("downgrade v1->v0 refused forever".into()),
            (a, b) if a == b => Ok(()),
            _ => unreachable!(),
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn downgrade_always_refused() {
        let attested: bool = kani::any();
        let mut r = Ratchet {
            tier: Tier::V1Hardware,
            downgrade_refused_forever: true,
        };
        assert!(r.transition(Tier::V0Software, attested).is_err());
        assert!(r.tier == Tier::V1Hardware);
    }
    #[kani::proof]
    fn v1_requires_attestation() {
        let mut r = Ratchet::new_v0();
        assert!(r.transition(Tier::V1Hardware, false).is_err());
        assert!(r.tier == Tier::V0Software);
    }
}
