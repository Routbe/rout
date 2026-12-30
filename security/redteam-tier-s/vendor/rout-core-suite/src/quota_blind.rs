//! RFC 9474 blind-RSA adapter for quota tokens (feature
//! `quota-blind`, std-only because `blind-rsa-signatures` is).
//!
//! Flow: client blinds the canonical token message, issuer
//! blind-signs, client finalizes, spender presents
//! (message, signature, randomizer), verifier checks the signature
//! and only then calls [`crate::quota::SpendLedger::spend`].
//! Profile: RSABSSA-SHA384-PSS-Randomized (the RFC 9474 profile
//! Privacy Pass uses), RSA-2048 minimum enforced by the upstream
//! crate's parameter check.
//!
//! Honest limits: upstream states the crate has not been
//! independently audited (same note as crates/rout-privacy-pass);
//! this adapter is a CI-proven seam, not a production issuer, until
//! that changes or an audited implementation replaces it. Key
//! custody/rotation of the issuer key is out of scope here.

use alloc::vec::Vec;

use blind_rsa_signatures::{
    BlindSignature, BlindingResult, DefaultRng, KeyPair, MessageRandomizer, PublicKey, Randomized,
    SecretKey, Sha384, Signature, PSS,
};

use crate::quota::{self, DefaultSpendLedger, SpendOutcome};

pub type IssuerPublic = PublicKey<Sha384, PSS, Randomized>;
pub type IssuerSecret = SecretKey<Sha384, PSS, Randomized>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Blind,
    Sign,
    Finalize,
    Verify,
    Quota(quota::Error),
}

impl From<quota::Error> for Error {
    fn from(e: quota::Error) -> Self {
        Error::Quota(e)
    }
}

/// Generate an issuer keypair (2048-bit). Production custody must
/// generate this inside the issuer boundary, never in a client.
pub fn generate_issuer() -> Result<(IssuerPublic, IssuerSecret), Error> {
    let kp = KeyPair::<Sha384, PSS, Randomized>::generate(&mut DefaultRng, 2048)
        .map_err(|_| Error::Sign)?;
    Ok((kp.pk, kp.sk))
}

/// Client side: blind a token message for the issuer. The returned
/// `BlindingResult` is client-secret; only `blind_message` goes to
/// the issuer.
pub fn blind_token(
    issuer: &IssuerPublic,
    epoch: u32,
    scope: u16,
    token_id: &[u8; 32],
) -> Result<BlindingResult, Error> {
    let msg = quota::token_message(epoch, scope, token_id);
    issuer.blind(&mut DefaultRng, msg).map_err(|_| Error::Blind)
}

/// Issuer side: sign a blinded message. The issuer learns nothing
/// about the token id, epoch or scope from this value (asserted in
/// tests); epoch/scope binding is enforced at spend time because
/// they are inside the signed message.
pub fn issuer_sign(secret: &IssuerSecret, blind_message: &[u8]) -> Result<Vec<u8>, Error> {
    let sig = secret.blind_sign(blind_message).map_err(|_| Error::Sign)?;
    Ok(sig.0)
}

/// Client side: unblind into a spendable (signature, randomizer).
pub fn finalize_token(
    issuer: &IssuerPublic,
    blind_sig: &[u8],
    blinding: &BlindingResult,
    epoch: u32,
    scope: u16,
    token_id: &[u8; 32],
) -> Result<(Vec<u8>, MessageRandomizer), Error> {
    let msg = quota::token_message(epoch, scope, token_id);
    let sig = issuer
        .finalize(&BlindSignature(blind_sig.to_vec()), blinding, msg)
        .map_err(|_| Error::Finalize)?;
    let randomizer = blinding.msg_randomizer.ok_or(Error::Finalize)?;
    Ok((sig.0, randomizer))
}

/// Verifier side: check the signature, then record the spend.
/// Verification failure records nothing (a forged spend must not
/// burn a victim's nullifier).
pub fn verify_and_spend(
    issuer: &IssuerPublic,
    ledger: &mut DefaultSpendLedger,
    epoch: u32,
    scope: u16,
    token_id: &[u8; 32],
    signature: &[u8],
    randomizer: MessageRandomizer,
) -> Result<SpendOutcome, Error> {
    let msg = quota::token_message(epoch, scope, token_id);
    let sig: Signature = signature.to_vec().into();
    issuer
        .verify(&sig, Some(randomizer), msg)
        .map_err(|_| Error::Verify)?;
    Ok(ledger.spend(epoch, scope, token_id)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blind_issue_spend_double_spend_end_to_end() {
        let (pk, sk) = generate_issuer().unwrap();
        let token_id = [0xabu8; 32];
        let blinding = blind_token(&pk, 10, 1, &token_id).unwrap();

        // Issuer's view: blinded message only. It must contain
        // neither the token id nor the spend nullifier, or the
        // spend would be linkable to this issuance.
        let blind_msg: &[u8] = &blinding.blind_message;
        assert!(!blind_msg.windows(32).any(|w| w == token_id));
        let null = quota::nullifier(10, 1, &token_id);
        assert!(!blind_msg.windows(32).any(|w| w == null));

        let blind_sig = issuer_sign(&sk, blind_msg).unwrap();
        let (sig, randomizer) =
            finalize_token(&pk, &blind_sig, &blinding, 10, 1, &token_id).unwrap();

        let mut ledger = DefaultSpendLedger::new(10, 1);
        assert_eq!(
            verify_and_spend(&pk, &mut ledger, 10, 1, &token_id, &sig, randomizer),
            Ok(SpendOutcome::Accepted)
        );
        // Same token again: signature still valid, state machine
        // slashes the nullifier.
        assert_eq!(
            verify_and_spend(&pk, &mut ledger, 10, 1, &token_id, &sig, randomizer),
            Ok(SpendOutcome::DoubleSpendSlashed { slash_count: 1 })
        );
        // Forged signature for a fresh token: rejected, and the
        // victim nullifier is NOT burned.
        let fresh = [0xcdu8; 32];
        let mut forged = sig.clone();
        forged[0] ^= 1;
        assert_eq!(
            verify_and_spend(&pk, &mut ledger, 10, 1, &fresh, &forged, randomizer),
            Err(Error::Verify)
        );
        assert_eq!(ledger.spent_count(), 0);
        assert_eq!(ledger.slashed_count(), 1);
        // Token minted for epoch 10 cannot spend in epoch 11 even
        // with a valid signature (epoch is inside the message, and
        // the ledger checks it too).
        let mut ledger11 = DefaultSpendLedger::new(11, 1);
        assert!(verify_and_spend(&pk, &mut ledger11, 11, 1, &token_id, &sig, randomizer).is_err());
    }
}
