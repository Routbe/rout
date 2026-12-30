//! Ceremony transcript: canonical encoding + hybrid signatures.
//!
//! The transcript binds, in one digest, everything a custodian must
//! agree on before accepting a share: ceremony id, threshold shape,
//! Feldman commitments, each custodian's hybrid public keys, share
//! x-coordinate and vendor/form-factor tag. Each custodian signs the
//! digest with BOTH Ed25519 and ML-DSA-65 (AND, never OR): breaking
//! one algorithm does not forge a custodian. Verification requires
//! both signatures valid; either alone is a failure, tested as such.

extern crate alloc;
use alloc::vec::Vec;
use ed25519_dalek::{Signature as EdSig, VerifyingKey as EdKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use sha2::{Digest, Sha256};

use crate::feldman::Commitments;

pub const DOMAIN: &[u8] = b"ROUT-CEREMONY-TRANSCRIPT-V1";
pub const MLDSA_CTX: &[u8] = b"ROUT-ROOT-V1";
pub const MLDSA_PK_LEN: usize = ml_dsa_65::PK_LEN; // 1952
pub const MLDSA_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3309

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Custodian {
    /// Short role tag, e.g. "tkey", "nitrokey3", "steel". Not a name.
    pub vendor_tag: Vec<u8>,
    pub share_x: u8,
    pub ed25519_pk: [u8; 32],
    pub mldsa_pk: Vec<u8>, // MLDSA_PK_LEN bytes
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transcript {
    pub ceremony_id: [u8; 16],
    pub k: u8,
    pub n: u8,
    pub commitments: Commitments,
    pub custodians: Vec<Custodian>,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl Transcript {
    /// Canonical bytes. Deterministic: field order fixed, custodians
    /// sorted by share_x, every variable field length-prefixed so no
    /// two distinct transcripts share an encoding.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&self.ceremony_id);
        out.push(self.k);
        out.push(self.n);
        out.push(self.commitments.limbs.len() as u8);
        for row in &self.commitments.limbs {
            out.push(row.len() as u8);
            for c in row {
                out.extend_from_slice(c);
            }
        }
        let mut custodians: Vec<&Custodian> = self.custodians.iter().collect();
        custodians.sort_by_key(|c| c.share_x);
        out.push(custodians.len() as u8);
        for c in custodians {
            out.push(c.share_x);
            push_len_prefixed(&mut out, &c.vendor_tag);
            out.extend_from_slice(&c.ed25519_pk);
            push_len_prefixed(&mut out, &c.mldsa_pk);
        }
        out
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.canonical_bytes());
        h.finalize().into()
    }
}

/// One custodian's hybrid signature over a transcript digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSignature {
    pub share_x: u8,
    pub ed25519_sig: [u8; 64],
    pub mldsa_sig: Vec<u8>, // MLDSA_SIG_LEN bytes
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigError {
    UnknownCustodian,
    BadEd25519Key,
    BadEd25519Sig,
    BadMlDsaKey,
    BadMlDsaSig,
}

/// Verify BOTH signatures (AND). Message is the domain-separated
/// digest: `DOMAIN || digest`, so a signature here can never be
/// replayed as a signature on anything else.
pub fn verify_hybrid(transcript: &Transcript, sig: &HybridSignature) -> Result<(), SigError> {
    let custodian = transcript
        .custodians
        .iter()
        .find(|c| c.share_x == sig.share_x)
        .ok_or(SigError::UnknownCustodian)?;
    let mut msg = Vec::with_capacity(DOMAIN.len() + 32);
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(&transcript.digest());

    let ed_key = EdKey::from_bytes(&custodian.ed25519_pk).map_err(|_| SigError::BadEd25519Key)?;
    let ed_sig = EdSig::from_bytes(&sig.ed25519_sig);
    ed_key
        .verify_strict(&msg, &ed_sig)
        .map_err(|_| SigError::BadEd25519Sig)?;

    if custodian.mldsa_pk.len() != MLDSA_PK_LEN || sig.mldsa_sig.len() != MLDSA_SIG_LEN {
        return Err(SigError::BadMlDsaSig);
    }
    let mut pk_bytes = [0u8; MLDSA_PK_LEN];
    pk_bytes.copy_from_slice(&custodian.mldsa_pk);
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).map_err(|_| SigError::BadMlDsaKey)?;
    let mut sig_bytes = [0u8; MLDSA_SIG_LEN];
    sig_bytes.copy_from_slice(&sig.mldsa_sig);
    if !pk.verify(&msg, &sig_bytes, MLDSA_CTX) {
        return Err(SigError::BadMlDsaSig);
    }
    Ok(())
}

/// Count distinct custodians with a fully valid hybrid signature.
/// Duplicate signatures from one custodian count once; an invalid
/// signature counts zero and does not abort counting others (the
/// caller decides threshold policy and sees the exact count).
pub fn count_valid_signers(transcript: &Transcript, sigs: &[HybridSignature]) -> usize {
    let mut seen: Vec<u8> = Vec::new();
    for sig in sigs {
        if seen.contains(&sig.share_x) {
            continue;
        }
        if verify_hybrid(transcript, sig).is_ok() {
            seen.push(sig.share_x);
        }
    }
    seen.len()
}
