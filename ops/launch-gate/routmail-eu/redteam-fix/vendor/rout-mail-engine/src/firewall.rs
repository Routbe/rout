//! Default-deny sender firewall for ROUT MAIL aliases.
//!
//! An alias is a capability, not a mailbox: in `DefaultDeny` mode
//! nothing is delivered unless a rule says so. Rule precedence,
//! highest first, is fixed and total (every input gets a decision):
//!
//! 1. alias expired (TTL)                       -> deny
//! 2. `+tag` marked kill                        -> deny (even in Open)
//! 3. unexpired deny override for the sender    -> deny
//! 4. validation tier not met (see below)       -> deny
//! 5. unexpired allow override                  -> allow
//! 6. sender domain pinned + DMARC-aligned pass -> allow
//! 7. `+tag` marked allow                       -> allow
//! 8. mode Open                                 -> allow
//!    mode DefaultDeny                          -> deny
//!
//! Quota is checked last, only for would-be-allowed mail, so denied
//! senders cannot burn the owner's token bucket.
//!
//! Four validation tiers, chosen per alias:
//! * T1 syntax: envelope sender parses, domain is valid LDH.
//! * T2 authenticated: SPF pass or DKIM pass (either).
//! * T3 DMARC: DMARC pass with alignment to the header-From domain.
//! * T4 pinned: T3 plus the aligned domain is pinned for this alias.
//!
//! Pinned senders always require DMARC alignment regardless of tier:
//! pinning a domain without alignment would pin a forgeable string.
//!
//! Lookups over tags/pins/overrides are constant-time in the table
//! size: every entry is visited and compared via SHA-256 digests and
//! `subtle`, so response timing does not reveal which tag or pinned
//! domain exists. A dudect-style timing test guards this.

use crate::util::{ct_eq, sha256, split_address};
use subtle::{Choice, ConditionallySelectable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Open,
    DefaultDeny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagRule {
    Allow,
    Kill,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagEntry {
    pub tag: String,
    pub rule: TagRule,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinEntry {
    pub domain: String,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideEntry {
    /// Exact sender address or sender domain (matched against both).
    pub sender: String,
    pub action: OverrideAction,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    T1Syntax = 1,
    T2Authenticated = 2,
    T3Dmarc = 3,
    T4Pinned = 4,
}

impl Tier {
    /// Default hourly quota per alias at this tier. Higher tiers are
    /// harder to forge, so they earn a larger bucket.
    #[must_use]
    pub fn quota_per_hour(self) -> u64 {
        match self {
            Tier::T1Syntax => 20,
            Tier::T2Authenticated => 100,
            Tier::T3Dmarc => 500,
            Tier::T4Pinned => 2000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AliasPolicy {
    pub base_local: String,
    pub domain: String,
    pub mode: Mode,
    pub tier: Tier,
    pub tags: Vec<TagEntry>,
    pub pins: Vec<PinEntry>,
    pub overrides: Vec<OverrideEntry>,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    Pass,
    Fail,
    None,
}

#[derive(Debug, Clone)]
pub struct SenderFacts {
    pub mail_from: String,
    pub header_from_domain: String,
    pub spf: AuthResult,
    pub dkim: AuthResult,
    pub dmarc: AuthResult,
    /// Domain DMARC aligned with, when `dmarc == Pass`.
    pub dmarc_aligned_domain: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(DenyReason),
    /// Quota exhausted: SMTP 451, sender retries later.
    TempFailQuota,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    AliasExpired,
    WrongAlias,
    TagKilled,
    OverrideDeny,
    TierNotMet,
    DefaultDeny,
}

/// Token bucket in milli-tokens to avoid floats. Refill is computed
/// from elapsed seconds with saturating arithmetic; a backwards
/// clock grants nothing.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity_milli: u64,
    refill_milli_per_sec: u64,
    tokens_milli: u64,
    last_refill: u64,
}

impl TokenBucket {
    #[must_use]
    pub fn per_hour(limit: u64, now: u64) -> Self {
        Self {
            capacity_milli: limit.saturating_mul(1000),
            // limit/hour -> milli-tokens/sec, at least 1 so a small
            // bucket still refills (documented rounding up).
            refill_milli_per_sec: (limit.saturating_mul(1000) / 3600).max(1),
            tokens_milli: limit.saturating_mul(1000),
            last_refill: now,
        }
    }

    pub fn try_consume(&mut self, now: u64) -> bool {
        if now > self.last_refill {
            let add = (now - self.last_refill).saturating_mul(self.refill_milli_per_sec);
            self.tokens_milli = self
                .tokens_milli
                .saturating_add(add)
                .min(self.capacity_milli);
            self.last_refill = now;
        }
        if self.tokens_milli >= 1000 {
            self.tokens_milli -= 1000;
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn available(&self) -> u64 {
        self.tokens_milli / 1000
    }
}

fn live(expires_at: Option<u64>, now: u64) -> bool {
    expires_at.is_none_or(|e| now < e)
}

/// Constant-time table lookup by string key. Returns the index of
/// the (first) match and the number of entries visited, which is
/// always the full table: the visit count is the deterministic half
/// of the timing proof, the dudect test is the statistical half.
#[must_use]
pub fn ct_lookup(keys: &[String], query: &str) -> (Option<usize>, usize) {
    let digests: Vec<[u8; 32]> = keys.iter().map(|k| sha256(k.as_bytes())).collect();
    ct_lookup_digests(&digests, &sha256(query.as_bytes()))
}

/// Constant-time lookup core over precomputed digests: every entry
/// is visited and compared with `subtle`, first match wins. This is
/// the part Kani proves symbolically; hashing above it is
/// fixed-input-length work.
#[must_use]
pub fn ct_lookup_digests<const N: usize>(
    digests: &[[u8; N]],
    query: &[u8; N],
) -> (Option<usize>, usize) {
    let mut found = u64::MAX;
    let mut visited = 0usize;
    for (i, d) in digests.iter().enumerate() {
        visited += 1;
        let eq = Choice::from(u8::from(ct_eq(d, query)));
        let unset = Choice::from(u8::from(found == u64::MAX));
        found.conditional_assign(&(i as u64), eq & unset);
    }
    (
        if found == u64::MAX {
            None
        } else {
            Some(found as usize)
        },
        visited,
    )
}

impl AliasPolicy {
    /// Decide one message. `rcpt_local` is the full local-part as
    /// received (`base` or `base+tag`). `now` is unix seconds.
    pub fn decide(
        &self,
        rcpt_local: &str,
        facts: &SenderFacts,
        bucket: &mut TokenBucket,
        now: u64,
    ) -> Decision {
        if !live(self.expires_at, now) {
            return Decision::Deny(DenyReason::AliasExpired);
        }
        let (base, tag) = match rcpt_local.split_once('+') {
            Some((b, t)) => (b, Some(t.to_ascii_lowercase())),
            None => (rcpt_local, None),
        };
        if base != self.base_local {
            return Decision::Deny(DenyReason::WrongAlias);
        }
        // Tag rule (constant-time over the tag table).
        let tag_rule = tag.as_ref().and_then(|t| {
            let keys: Vec<String> = self.tags.iter().map(|e| e.tag.clone()).collect();
            let (idx, _) = ct_lookup(&keys, t);
            idx.map(|i| &self.tags[i])
                .filter(|e| live(e.expires_at, now))
                .map(|e| e.rule)
        });
        if tag_rule == Some(TagRule::Kill) {
            return Decision::Deny(DenyReason::TagKilled);
        }
        // Overrides match exact address or sender domain.
        let sender_domain = split_address(&facts.mail_from).map(|(_, d)| d);
        let mut override_action = None;
        {
            let keys: Vec<String> = self
                .overrides
                .iter()
                .map(|e| e.sender.to_ascii_lowercase())
                .collect();
            for query in [
                Some(facts.mail_from.to_ascii_lowercase()),
                sender_domain.clone(),
            ]
            .into_iter()
            .flatten()
            {
                let (idx, _) = ct_lookup(&keys, &query);
                if let Some(e) = idx.map(|i| &self.overrides[i]) {
                    if live(e.expires_at, now) {
                        // Deny wins over allow if both somehow match.
                        if e.action == OverrideAction::Deny || override_action.is_none() {
                            override_action = Some(e.action);
                        }
                    }
                }
            }
        }
        if override_action == Some(OverrideAction::Deny) {
            return Decision::Deny(DenyReason::OverrideDeny);
        }
        if !self.tier_met(facts, now) {
            return Decision::Deny(DenyReason::TierNotMet);
        }
        let pinned = self.is_pinned(facts, now);
        let allowed = override_action == Some(OverrideAction::Allow)
            || pinned
            || tag_rule == Some(TagRule::Allow)
            || self.mode == Mode::Open;
        if !allowed {
            return Decision::Deny(DenyReason::DefaultDeny);
        }
        if bucket.try_consume(now) {
            Decision::Allow
        } else {
            Decision::TempFailQuota
        }
    }

    fn tier_met(&self, facts: &SenderFacts, now: u64) -> bool {
        let syntax_ok = split_address(&facts.mail_from).is_some()
            && crate::util::valid_domain(&facts.header_from_domain);
        if !syntax_ok {
            return false;
        }
        match self.tier {
            Tier::T1Syntax => true,
            Tier::T2Authenticated => {
                facts.spf == AuthResult::Pass || facts.dkim == AuthResult::Pass
            }
            Tier::T3Dmarc => self.dmarc_aligned(facts),
            Tier::T4Pinned => self.dmarc_aligned(facts) && self.pin_matches(facts, now),
        }
    }

    fn dmarc_aligned(&self, facts: &SenderFacts) -> bool {
        facts.dmarc == AuthResult::Pass
            && facts
                .dmarc_aligned_domain
                .as_deref()
                .is_some_and(|d| d == facts.header_from_domain)
    }

    fn pin_matches(&self, facts: &SenderFacts, now: u64) -> bool {
        let Some(aligned) = facts.dmarc_aligned_domain.as_deref() else {
            return false;
        };
        let keys: Vec<String> = self.pins.iter().map(|e| e.domain.clone()).collect();
        let (idx, _) = ct_lookup(&keys, aligned);
        idx.map(|i| &self.pins[i])
            .is_some_and(|e| live(e.expires_at, now))
    }

    fn is_pinned(&self, facts: &SenderFacts, now: u64) -> bool {
        self.dmarc_aligned(facts) && self.pin_matches(facts, now)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn policy(mode: Mode, tier: Tier) -> AliasPolicy {
        AliasPolicy {
            base_local: "alias1".into(),
            domain: "routmail.eu".into(),
            mode,
            tier,
            tags: vec![
                TagEntry {
                    tag: "shop".into(),
                    rule: TagRule::Allow,
                    expires_at: None,
                },
                TagEntry {
                    tag: "leaked".into(),
                    rule: TagRule::Kill,
                    expires_at: None,
                },
            ],
            pins: vec![PinEntry {
                domain: "bank.example".into(),
                expires_at: None,
            }],
            overrides: vec![],
            expires_at: None,
        }
    }

    fn facts(domain: &str, dmarc: AuthResult) -> SenderFacts {
        SenderFacts {
            mail_from: format!("sender@{domain}"),
            header_from_domain: domain.into(),
            spf: AuthResult::Pass,
            dkim: AuthResult::Pass,
            dmarc,
            dmarc_aligned_domain: (dmarc == AuthResult::Pass).then(|| domain.into()),
        }
    }

    fn bucket() -> TokenBucket {
        TokenBucket::per_hour(100, 1000)
    }

    #[test]
    fn default_deny_is_total() {
        let p = policy(Mode::DefaultDeny, Tier::T2Authenticated);
        let mut b = bucket();
        assert_eq!(
            p.decide(
                "alias1",
                &facts("random.example", AuthResult::Pass),
                &mut b,
                1000
            ),
            Decision::Deny(DenyReason::DefaultDeny)
        );
        // Allow-tag opens exactly that tag.
        assert_eq!(
            p.decide(
                "alias1+shop",
                &facts("random.example", AuthResult::Pass),
                &mut b,
                1000
            ),
            Decision::Allow
        );
        // Unknown tag does not.
        assert_eq!(
            p.decide(
                "alias1+other",
                &facts("random.example", AuthResult::Pass),
                &mut b,
                1000
            ),
            Decision::Deny(DenyReason::DefaultDeny)
        );
    }

    #[test]
    fn kill_tag_beats_open_mode_and_pin() {
        let p = policy(Mode::Open, Tier::T1Syntax);
        let mut b = bucket();
        assert_eq!(
            p.decide(
                "alias1+leaked",
                &facts("bank.example", AuthResult::Pass),
                &mut b,
                1000
            ),
            Decision::Deny(DenyReason::TagKilled)
        );
        assert_eq!(
            p.decide(
                "alias1",
                &facts("random.example", AuthResult::None),
                &mut b,
                1000
            ),
            Decision::Allow
        );
    }

    #[test]
    fn pinning_requires_dmarc_alignment() {
        let p = policy(Mode::DefaultDeny, Tier::T2Authenticated);
        let mut b = bucket();
        assert_eq!(
            p.decide(
                "alias1",
                &facts("bank.example", AuthResult::Pass),
                &mut b,
                1000
            ),
            Decision::Allow
        );
        // Same domain string, DMARC fail: pin must not match.
        assert_eq!(
            p.decide(
                "alias1",
                &facts("bank.example", AuthResult::Fail),
                &mut b,
                1000
            ),
            Decision::Deny(DenyReason::DefaultDeny)
        );
        // DMARC pass but aligned to a different domain than From.
        let mut f = facts("bank.example", AuthResult::Pass);
        f.dmarc_aligned_domain = Some("attacker.example".into());
        assert_eq!(
            p.decide("alias1", &f, &mut b, 1000),
            Decision::Deny(DenyReason::DefaultDeny)
        );
    }

    #[test]
    fn tiers_and_ttl_and_overrides() {
        let mut p = policy(Mode::Open, Tier::T3Dmarc);
        let mut b = bucket();
        assert_eq!(
            p.decide(
                "alias1",
                &facts("x.example", AuthResult::Fail),
                &mut b,
                1000
            ),
            Decision::Deny(DenyReason::TierNotMet)
        );
        p.expires_at = Some(2000);
        assert_eq!(
            p.decide(
                "alias1",
                &facts("x.example", AuthResult::Pass),
                &mut b,
                2000
            ),
            Decision::Deny(DenyReason::AliasExpired)
        );
        p.expires_at = None;
        p.overrides.push(OverrideEntry {
            sender: "x.example".into(),
            action: OverrideAction::Deny,
            expires_at: Some(1500),
        });
        assert_eq!(
            p.decide(
                "alias1",
                &facts("x.example", AuthResult::Pass),
                &mut b,
                1000
            ),
            Decision::Deny(DenyReason::OverrideDeny)
        );
        // Override TTL elapsed: back to mode decision.
        assert_eq!(
            p.decide(
                "alias1",
                &facts("x.example", AuthResult::Pass),
                &mut b,
                1500
            ),
            Decision::Allow
        );
        // T4 needs the pin itself.
        let p4 = policy(Mode::Open, Tier::T4Pinned);
        assert_eq!(
            p4.decide(
                "alias1",
                &facts("x.example", AuthResult::Pass),
                &mut b,
                1000
            ),
            Decision::Deny(DenyReason::TierNotMet)
        );
    }

    #[test]
    fn quota_only_burns_on_allow() {
        let p = policy(Mode::DefaultDeny, Tier::T1Syntax);
        let mut b = TokenBucket::per_hour(2, 0);
        for _ in 0..5 {
            assert_eq!(
                p.decide("alias1", &facts("x.example", AuthResult::None), &mut b, 0),
                Decision::Deny(DenyReason::DefaultDeny)
            );
        }
        assert_eq!(b.available(), 2);
        let p = policy(Mode::Open, Tier::T1Syntax);
        assert_eq!(
            p.decide("alias1", &facts("x.example", AuthResult::None), &mut b, 0),
            Decision::Allow
        );
        assert_eq!(
            p.decide("alias1", &facts("x.example", AuthResult::None), &mut b, 0),
            Decision::Allow
        );
        assert_eq!(
            p.decide("alias1", &facts("x.example", AuthResult::None), &mut b, 0),
            Decision::TempFailQuota
        );
        // One hour later the bucket has refilled (2/hour).
        assert_eq!(
            p.decide(
                "alias1",
                &facts("x.example", AuthResult::None),
                &mut b,
                3600
            ),
            Decision::Allow
        );
        // Backwards clock grants nothing.
        let mut b2 = TokenBucket::per_hour(1, 5000);
        assert!(b2.try_consume(5000));
        assert!(!b2.try_consume(4000));
    }

    #[test]
    fn ct_lookup_visits_every_entry() {
        let keys: Vec<String> = (0..64).map(|i| format!("tag{i}")).collect();
        for q in ["tag0", "tag63", "absent"] {
            let (idx, visited) = ct_lookup(&keys, q);
            assert_eq!(visited, 64, "query {q}");
            match q {
                "tag0" => assert_eq!(idx, Some(0)),
                "tag63" => assert_eq!(idx, Some(63)),
                _ => assert_eq!(idx, None),
            }
        }
    }

    /// dudect-style: first-entry match vs last-entry match vs absent
    /// must be timing-indistinguishable. An early-exit lookup over
    /// 1024 entries differs by ~1000x; the bound here is 2.5x on
    /// medians, which constant-time code passes with huge margin and
    /// early-exit code cannot. Run in CI explicitly (`--ignored`).
    #[test]
    #[ignore = "timing test, run explicitly in CI"]
    fn dudect_ct_lookup() {
        let keys: Vec<String> = (0..1024).map(|i| format!("pinned-{i}.example")).collect();
        let bench = |q: &str| -> u128 {
            let mut samples = Vec::new();
            for _ in 0..9 {
                let start = std::time::Instant::now();
                let mut acc = 0usize;
                for _ in 0..200 {
                    let (idx, visited) = ct_lookup(&keys, q);
                    acc += visited + idx.unwrap_or(0);
                }
                std::hint::black_box(acc);
                samples.push(start.elapsed().as_nanos());
            }
            samples.sort_unstable();
            samples[samples.len() / 2]
        };
        let first = bench("pinned-0.example");
        let last = bench("pinned-1023.example");
        let absent = bench("absent.example");
        let (lo, hi) = (first.min(last).min(absent), first.max(last).max(absent));
        assert!(
            hi * 2 < lo * 5,
            "timing leak: first={first} last={last} absent={absent} ns"
        );
    }
}
