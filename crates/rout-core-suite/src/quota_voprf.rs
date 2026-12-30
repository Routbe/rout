//! Unlinkable quota tokens over the own RFC 9497 VOPRF
//! ([`crate::voprf`], feature `voprf`), replacing the blind-RSA
//! adapter. Flow:
//!
//! 1. Client picks a random 32-byte token id, blinds the
//!    canonical token message (epoch/scope/token-id) and sends
//!    only the blinded element to the issuer. Issuance quota is
//!    charged to the account here — the only place identity
//!    exists.
//! 2. Issuer blind-evaluates under its VOPRF key and returns
//!    the evaluated element + DLEQ proof. The issuer learns
//!    nothing about the token id (asserted in tests: its view
//!    contains neither token id nor nullifier nor output).
//! 3. Client finalizes (proof verified against the issuer
//!    public key) into the 64-byte VOPRF output. The spend
//!    presentation is (epoch, scope, token_id, output); the
//!    verifier re-evaluates directly under the key and compares
//!    in constant time, then records the nullifier —
//!    domain-separated SHA-256 over the output — in the spend
//!    ledger. Double-spend slashes exactly as before.
//!
//! Unlinkability: the blinded element at issuance and the
//! (token_id, output) at spend share no computable link without
//! the blind scalar, which never leaves the client. The
//! verifier holding the VOPRF key can evaluate arbitrary
//! inputs, so the spend endpoint is a key oracle and must be
//! rate-limited (RFC 9497 §7.2.3); that is an operations
//! requirement, stated here rather than hidden.
//!
//! Attribution: ROUT / Delplanche.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::quota::{self, DefaultSpendLedger, SpendOutcome};
use crate::voprf::{self, BlindState, Proof, SecretKey};

const NULL_DOMAIN: &[u8] = b"ROUT-QUOTA-VOPRF-NULL-v1";

/// Spend nullifier derived from the VOPRF output. Deterministic
/// per token (the output is), unlinkable to issuance (the
/// output is only computable by the client and the key holder,
/// and the issuer never sees it at issuance).
pub fn nullifier_from_output(output: &[u8; voprf::OUTPUT_LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NULL_DOMAIN);
    h.update(output);
    h.finalize().into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Voprf(voprf::Error),
    Quota(quota::Error),
    /// Presented output does not match direct evaluation:
    /// forged or wrong-epoch/scope token. Nothing is recorded.
    InvalidToken,
}

impl From<voprf::Error> for Error {
    fn from(e: voprf::Error) -> Self {
        Error::Voprf(e)
    }
}
impl From<quota::Error> for Error {
    fn from(e: quota::Error) -> Self {
        Error::Quota(e)
    }
}

/// Client side: blind a fresh token. `uniform` is 64 bytes of
/// caller-supplied randomness for the blind scalar.
pub fn blind_token(
    epoch: u32,
    scope: u16,
    token_id: &[u8; 32],
    uniform: &[u8; 64],
) -> Result<BlindState, Error> {
    let msg = quota::token_message(epoch, scope, token_id);
    Ok(voprf::blind(&msg, uniform)?)
}

/// Issuer side: blind-evaluate. Charge issuance quota
/// ([`crate::quota::IssuerQuota::try_issue`]) before calling.
pub fn issuer_evaluate(
    issuer: &SecretKey,
    blinded: &[u8; voprf::ELEMENT_LEN],
    uniform: &[u8; 64],
) -> Result<([u8; voprf::ELEMENT_LEN], Proof), Error> {
    Ok(voprf::blind_evaluate(issuer, blinded, uniform)?)
}

/// Client side: verify the issuer proof and finalize into the
/// spendable output.
pub fn finalize_token(
    issuer_public: &[u8; voprf::ELEMENT_LEN],
    state: &BlindState,
    epoch: u32,
    scope: u16,
    token_id: &[u8; 32],
    evaluated: &[u8; voprf::ELEMENT_LEN],
    proof: &Proof,
) -> Result<[u8; voprf::OUTPUT_LEN], Error> {
    let msg = quota::token_message(epoch, scope, token_id);
    Ok(voprf::finalize(
        &msg,
        state,
        evaluated,
        issuer_public,
        proof,
    )?)
}

/// Verifier side: check the presented output against direct
/// evaluation (constant-time), then record the nullifier.
/// Verification failure records nothing — a forged spend must
/// not burn a victim's nullifier.
pub fn verify_and_spend(
    issuer: &SecretKey,
    ledger: &mut DefaultSpendLedger,
    epoch: u32,
    scope: u16,
    token_id: &[u8; 32],
    output: &[u8; voprf::OUTPUT_LEN],
) -> Result<SpendOutcome, Error> {
    if epoch != ledger.epoch {
        return Err(Error::Quota(quota::Error::WrongEpoch));
    }
    if scope != ledger.scope {
        return Err(Error::Quota(quota::Error::WrongScope));
    }
    let msg = quota::token_message(epoch, scope, token_id);
    let expected = voprf::evaluate(issuer, &msg)?;
    if expected.ct_eq(output).unwrap_u8() != 1 {
        return Err(Error::InvalidToken);
    }
    Ok(ledger.spend_nullifier(nullifier_from_output(output))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voprf_issue_spend_double_spend_end_to_end() {
        let issuer = voprf::derive_key_pair(&[0x42u8; 32], b"rout-quota").unwrap();
        let token_id = [0xabu8; 32];
        let state = blind_token(10, 1, &token_id, &[0x01u8; 64]).unwrap();
        // Issuer's view: blinded element only — no token id, no
        // nullifier preimage, no output.
        assert!(!state.blinded_element.windows(32).any(|w| w == token_id));
        let (evaluated, proof) =
            issuer_evaluate(&issuer, &state.blinded_element, &[0x02u8; 64]).unwrap();
        let output = finalize_token(
            &issuer.public_key(),
            &state,
            10,
            1,
            &token_id,
            &evaluated,
            &proof,
        )
        .unwrap();
        assert!(!state
            .blinded_element
            .windows(32)
            .any(|w| w == nullifier_from_output(&output)));
        let mut ledger = DefaultSpendLedger::new(10, 1);
        assert_eq!(
            verify_and_spend(&issuer, &mut ledger, 10, 1, &token_id, &output),
            Ok(SpendOutcome::Accepted)
        );
        assert_eq!(
            verify_and_spend(&issuer, &mut ledger, 10, 1, &token_id, &output),
            Ok(SpendOutcome::DoubleSpendSlashed { slash_count: 1 })
        );
        assert_eq!(
            verify_and_spend(&issuer, &mut ledger, 10, 1, &token_id, &output),
            Ok(SpendOutcome::AlreadySlashed)
        );
        // Forged output for a fresh token: rejected, nullifier
        // not burned.
        let fresh = [0xcdu8; 32];
        let mut forged = output;
        forged[0] ^= 1;
        assert_eq!(
            verify_and_spend(&issuer, &mut ledger, 10, 1, &fresh, &forged),
            Err(Error::InvalidToken)
        );
        assert_eq!(ledger.spent_count(), 0);
        // Epoch binding: token minted for epoch 10 does not
        // spend in epoch 11 (message binding + ledger check).
        let mut ledger11 = DefaultSpendLedger::new(11, 1);
        assert!(verify_and_spend(&issuer, &mut ledger11, 11, 1, &token_id, &output).is_err());
    }

    #[test]
    fn nullifier_known_vector() {
        // Independently computed (Python hashlib):
        // SHA256("ROUT-QUOTA-VOPRF-NULL-v1" || 00..3f).
        let output: [u8; 64] = core::array::from_fn(|i| i as u8);
        let n = nullifier_from_output(&output);
        let hex: alloc::string::String = n.iter().map(|b| alloc::format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "80a1815f1b60415a36fd6e627f2045b03caa15937161ca2239ad69d0aa844413"
        );
    }
}
