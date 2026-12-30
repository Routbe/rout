//! Unlinkable anti-abuse quota: VOPRF-token state machine.
//!
//! The cryptography is the own RFC 9497 VOPRF (adapter in
//! [`crate::quota_voprf`], feature `voprf`): the client blinds
//! a token message, the issuer blind-evaluates without seeing
//! the token, the client finalizes (DLEQ proof verified) and
//! later spends by presenting the output. The issuer cannot
//! link a spend to an issuance — that unlinkability is the
//! VOPRF's property, and the adapter test asserts the issuer's
//! view contains neither the token id nor the nullifier.
//!
//! This module is the pure state machine around it:
//! - **Issuance quota** ([`IssuerQuota`]): how many tokens an
//!   account may obtain per epoch. This is the only place identity
//!   exists, and it never meets a spend.
//! - **Spend ledger** ([`SpendLedger`]): nullifiers only. A spend
//!   is accepted exactly once; a second spend of the same token is
//!   a double-spend, which burns (slashes) the nullifier and emits
//!   a slash event. There is no identity field to slash — by
//!   design: slashing applies to the token, and the deterrent is
//!   that a double-spent token is worthless to everyone, including
//!   a buyer. Anyone claiming identity-level slashing on top of
//!   unlinkable tokens is selling linkage back in.
//! - Tokens are bound to (epoch, scope) inside the blinded
//!   message, so a token minted for one epoch/scope cannot be
//!   replayed into another; the ledger additionally rejects
//!   wrong-epoch spends.
//!
//! The legacy nullifier derivation below (domain-separated
//! SHA-256 over token id/epoch/scope) remains for the state
//! machine's own tests; the VOPRF adapter derives spend
//! nullifiers from the VOPRF output instead
//! (`quota_voprf::nullifier_from_output`), so the ledger never
//! needs the token id.

use sha2::{Digest, Sha256};

pub const TOKEN_ID_LEN: usize = 32;
const MSG_DOMAIN: &[u8] = b"ROUT-QUOTA-v1";
const NULL_DOMAIN: &[u8] = b"ROUT-QUOTA-NULL-v1";

/// Canonical token message that gets blind-evaluated:
/// `domain || epoch(4 BE) || scope(2 BE) || token_id(32)`.
pub fn token_message(epoch: u32, scope: u16, token_id: &[u8; TOKEN_ID_LEN]) -> [u8; 51] {
    let mut out = [0u8; 51];
    out[..13].copy_from_slice(MSG_DOMAIN);
    out[13..17].copy_from_slice(&epoch.to_be_bytes());
    out[17..19].copy_from_slice(&scope.to_be_bytes());
    out[19..].copy_from_slice(token_id);
    out
}

/// Parse a token message back into (epoch, scope, token_id).
/// Strict: exact length, exact domain.
pub fn parse_token_message(msg: &[u8]) -> Result<(u32, u16, [u8; TOKEN_ID_LEN]), Error> {
    if msg.len() != 51 || &msg[..13] != MSG_DOMAIN {
        return Err(Error::MalformedToken);
    }
    let epoch = u32::from_be_bytes([msg[13], msg[14], msg[15], msg[16]]);
    let scope = u16::from_be_bytes([msg[17], msg[18]]);
    let mut token_id = [0u8; TOKEN_ID_LEN];
    token_id.copy_from_slice(&msg[19..]);
    Ok((epoch, scope, token_id))
}

/// Spend nullifier for a token. Deterministic per (token, epoch,
/// scope): that determinism is exactly what makes double-spend
/// detectable without storing the token.
pub fn nullifier(epoch: u32, scope: u16, token_id: &[u8; TOKEN_ID_LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NULL_DOMAIN);
    h.update(token_id);
    h.update(epoch.to_be_bytes());
    h.update(scope.to_be_bytes());
    h.finalize().into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    MalformedToken,
    /// Issuance quota for this epoch exhausted.
    QuotaExhausted,
    /// Spend presented for a different epoch than the ledger's.
    WrongEpoch,
    /// Spend presented for a different scope than the ledger's.
    WrongScope,
    /// Bounded ledger capacity reached: fail closed, never evict
    /// a nullifier (eviction would re-enable double-spend).
    LedgerFull,
}

/// Per-account issuance quota for one epoch. Identity lives here
/// and only here; the spend side never sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuerQuota {
    pub epoch: u32,
    pub limit: u32,
    pub issued: u32,
}

impl IssuerQuota {
    pub fn new(epoch: u32, limit: u32) -> Self {
        IssuerQuota {
            epoch,
            limit,
            issued: 0,
        }
    }

    /// Reserve one issuance. Call before blind-evaluating; a failed
    /// evaluation after reservation burns quota (fail-closed: quota
    /// can be re-granted by policy, un-issuing a token cannot).
    pub fn try_issue(&mut self) -> Result<(), Error> {
        if self.issued >= self.limit {
            return Err(Error::QuotaExhausted);
        }
        self.issued += 1;
        Ok(())
    }

    /// Roll to a new epoch, resetting the counter.
    pub fn roll_epoch(&mut self, epoch: u32) {
        if epoch > self.epoch {
            self.epoch = epoch;
            self.issued = 0;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendOutcome {
    /// First spend: accepted, nullifier recorded.
    Accepted,
    /// Second spend of the same token: rejected, nullifier
    /// slashed. `slash_count` is the ledger's total slash events.
    DoubleSpendSlashed { slash_count: u64 },
    /// Spend of an already-slashed nullifier: rejected.
    AlreadySlashed,
}

/// Nullifier-only spend ledger for one (epoch, scope), bounded
/// to `CAP` spent and `CAP` slashed nullifiers. Bounded is a
/// feature: memory is predictable, capacity exhaustion fails
/// closed ([`Error::LedgerFull`]) instead of evicting a nullifier
/// (eviction would silently re-enable double-spend), and the
/// fixed-size storage is what Kani can actually prove over. The
/// deployment layer shards by epoch/scope and enforces uniqueness
/// with a database index at scale; this is the state-machine
/// reference.
#[derive(Debug)]
pub struct SpendLedger<const CAP: usize = 1024> {
    pub epoch: u32,
    pub scope: u16,
    spent: [Option<[u8; 32]>; CAP],
    slashed: [Option<[u8; 32]>; CAP],
    slash_count: u64,
}

/// Default capacity for callers that do not shard smaller.
pub type DefaultSpendLedger = SpendLedger<1024>;

impl<const CAP: usize> SpendLedger<CAP> {
    pub fn new(epoch: u32, scope: u16) -> Self {
        SpendLedger {
            epoch,
            scope,
            spent: [None; CAP],
            slashed: [None; CAP],
            slash_count: 0,
        }
    }

    /// Record a spend whose VOPRF output has already been
    /// verified by the caller (adapter). Output verification is
    /// deliberately outside the state machine so Kani can prove the
    /// transitions without group arithmetic in the loop; the
    /// integration test wires verify-then-spend end to end.
    pub fn spend(
        &mut self,
        epoch: u32,
        scope: u16,
        token_id: &[u8; TOKEN_ID_LEN],
    ) -> Result<SpendOutcome, Error> {
        if epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        if scope != self.scope {
            return Err(Error::WrongScope);
        }
        let n = nullifier(epoch, scope, token_id);
        self.spend_nullifier(n)
    }

    /// The state transition itself, on an already-derived
    /// nullifier. Split out so Kani can prove the transitions
    /// without symbolically executing SHA-256 (which would prove
    /// nothing about the state machine and would not finish).
    pub fn spend_nullifier(&mut self, n: [u8; 32]) -> Result<SpendOutcome, Error> {
        if self.slashed.contains(&Some(n)) {
            return Ok(SpendOutcome::AlreadySlashed);
        }
        if let Some(slot) = self.spent.iter_mut().find(|x| **x == Some(n)) {
            // Move spent -> slashed. If the slashed set is full,
            // keep the nullifier in `spent` (still burned for
            // acceptance purposes) and report the slash anyway:
            // the token must never become spendable again.
            if let Some(free) = self.slashed.iter_mut().find(|x| x.is_none()) {
                *free = Some(n);
                *slot = None;
            }
            self.slash_count += 1;
            return Ok(SpendOutcome::DoubleSpendSlashed {
                slash_count: self.slash_count,
            });
        }
        match self.spent.iter_mut().find(|x| x.is_none()) {
            Some(free) => {
                *free = Some(n);
                Ok(SpendOutcome::Accepted)
            }
            None => Err(Error::LedgerFull),
        }
    }

    pub fn spent_count(&self) -> usize {
        self.spent.iter().filter(|x| x.is_some()).count()
    }

    pub fn slashed_count(&self) -> usize {
        self.slashed.iter().filter(|x| x.is_some()).count()
    }

    pub fn slash_events(&self) -> u64 {
        self.slash_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nullifier_known_vector() {
        // Independently computed (Python hashlib) vector:
        // SHA256("ROUT-QUOTA-NULL-v1" || 00..1f || 20261229 BE ||
        // 7 BE). Pins the domain separation and field order.
        let token_id: [u8; 32] = core::array::from_fn(|i| i as u8);
        let n = nullifier(20_261_229, 7, &token_id);
        let hex: alloc::string::String = n.iter().map(|b| alloc::format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "4bd32b88454da65ac1624f98b582ae0c0172a62c84f6ec152d50e875e6341d15"
        );
    }

    #[test]
    fn message_roundtrip_and_strict_parse() {
        let token_id = [0x5au8; 32];
        let msg = token_message(42, 3, &token_id);
        assert_eq!(parse_token_message(&msg).unwrap(), (42, 3, token_id));
        assert_eq!(parse_token_message(&msg[..50]), Err(Error::MalformedToken));
        let mut bad = msg;
        bad[0] = b'X';
        assert_eq!(parse_token_message(&bad), Err(Error::MalformedToken));
    }

    #[test]
    fn double_spend_slashes_and_stays_burned() {
        let mut ledger = DefaultSpendLedger::new(10, 1);
        let token = [9u8; 32];
        assert_eq!(ledger.spend(10, 1, &token), Ok(SpendOutcome::Accepted));
        assert_eq!(
            ledger.spend(10, 1, &token),
            Ok(SpendOutcome::DoubleSpendSlashed { slash_count: 1 })
        );
        assert_eq!(
            ledger.spend(10, 1, &token),
            Ok(SpendOutcome::AlreadySlashed)
        );
        assert_eq!(ledger.spent_count(), 0);
        assert_eq!(ledger.slashed_count(), 1);
        // A different token is unaffected; wrong epoch/scope reject
        // without recording anything.
        assert_eq!(ledger.spend(10, 1, &[8u8; 32]), Ok(SpendOutcome::Accepted));
        assert_eq!(ledger.spend(11, 1, &[7u8; 32]), Err(Error::WrongEpoch));
        assert_eq!(ledger.spend(10, 2, &[7u8; 32]), Err(Error::WrongScope));
        assert_eq!(ledger.spent_count(), 1);
    }

    #[test]
    fn bounded_ledger_fails_closed_when_full() {
        let mut ledger = SpendLedger::<1>::new(10, 1);
        assert_eq!(
            ledger.spend_nullifier([1u8; 32]),
            Ok(SpendOutcome::Accepted)
        );
        assert_eq!(ledger.spend_nullifier([2u8; 32]), Err(Error::LedgerFull));
        // Double-spend still slashes even at capacity.
        assert!(matches!(
            ledger.spend_nullifier([1u8; 32]),
            Ok(SpendOutcome::DoubleSpendSlashed { .. })
        ));
    }

    #[test]
    fn issuance_quota_and_epoch_roll() {
        let mut q = IssuerQuota::new(10, 2);
        q.try_issue().unwrap();
        q.try_issue().unwrap();
        assert_eq!(q.try_issue(), Err(Error::QuotaExhausted));
        q.roll_epoch(10); // same epoch: no reset
        assert_eq!(q.try_issue(), Err(Error::QuotaExhausted));
        q.roll_epoch(11);
        q.try_issue().unwrap();
    }

    #[test]
    fn nullifier_separates_epoch_and_scope() {
        let token = [1u8; 32];
        assert_ne!(nullifier(10, 1, &token), nullifier(11, 1, &token));
        assert_ne!(nullifier(10, 1, &token), nullifier(10, 2, &token));
        assert_ne!(nullifier(10, 1, &token), nullifier(10, 1, &[2u8; 32]));
    }
}
