#![forbid(unsafe_code)]
//! Split ML-DSA-65 authority: 2-of-3 quorum of INDEPENDENT
//! ML-DSA-65 keys. This is deliberately not "threshold ML-DSA"
//! (no standard exists; claiming it would be theatre) and no
//! secret is ever reconstructed. Present-but-invalid signatures
//! poison the whole quorum (fail-closed), duplicates reject.
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};

pub const CTX: &[u8] = b"rout-genesis-v0";

pub fn public_key(seed: &[u8; 32]) -> Vec<u8> {
    ml_dsa_65::KG::keygen_from_seed(seed)
        .0
        .into_bytes()
        .to_vec()
}
pub fn sign(seed: &[u8; 32], hedge: &[u8; 32], msg: &[u8]) -> Result<Vec<u8>, String> {
    let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
    sk.try_sign_with_seed(hedge, msg, CTX)
        .map(|s| s.to_vec())
        .map_err(|e| format!("ml-dsa sign: {e}"))
}
/// `pks`: the 3 custodian public keys. `sigs`: (custodian 0..3, sig).
pub fn verify_quorum(
    pks: &[Vec<u8>; 3],
    sigs: &[(usize, Vec<u8>)],
    msg: &[u8],
) -> Result<(), String> {
    let mut seen = [false; 3];
    let mut valid = 0;
    for (idx, sig) in sigs {
        if *idx >= 3 || seen[*idx] {
            return Err("duplicate/unknown custodian".into());
        }
        seen[*idx] = true;
        let pk_bytes: [u8; 1952] = pks[*idx]
            .clone()
            .try_into()
            .map_err(|_| "bad ml-dsa pk len".to_string())?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).map_err(|e| format!("pk: {e}"))?;
        let sig_bytes: [u8; 3309] = sig
            .clone()
            .try_into()
            .map_err(|_| "bad ml-dsa sig len".to_string())?;
        if !pk.verify(msg, &sig_bytes, CTX) {
            return Err(format!(
                "custodian {idx} signature invalid: quorum poisoned"
            ));
        }
        valid += 1;
    }
    if valid < 2 {
        return Err(format!("only {valid} valid, need 2-of-3"));
    }
    Ok(())
}
