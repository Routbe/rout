#![forbid(unsafe_code)]
//! ROUT Track B (Draft, isolated): randomized TLA trace-validation fuzz.
//!
//! The persistent verifier store below mirrors the ROUT-POLICY-V2 /
//! genesis-ratchet semantics proved in #390 (GenesisRatchet.tla) and
//! trace-validated on 3 hand/chaos traces in #392 (Track 2A). This
//! crate scales that validation: a seeded randomized generator drives
//! the store with hundreds of distinct adversarial interleavings
//! (fork/downgrade/replay/expired/attacker-pin/single-vendor-pin/
//! weak-quorum/missing-leg/TUF-rotation/genesis-share attacks, drops
//! and restarts), asserting the safety invariants in Rust after every
//! step. Each emitted NDJSON trace is then replayed in TLC against
//! formal/TraceValidation.tla with exact snapshot fidelity; mutant
//! traces must FAIL on a named invariant. Zero-Muse-Key: no domain
//! >= 2 shares, hardware_claim=false at tier 0.
//!
//! Attribution: ROUT / Delplanche.


// ---------------------------------------------------------------- traces

/// Expected assurance tier per policy epoch (GenesisRatchet.tla schedule):
/// 1 = cross-domain genesis v0, 2 = hardware v1, >=3 = multi-vendor v2.
pub fn expected_tier(epoch: i64) -> i64 {
    match epoch {
        1 => 0,
        2 => 1,
        _ => 2,
    }
}

/// One trace event. Snapshot fields (`accepted_*`, `pin_after`,
/// `log_tip_after`, `tuf_version_after`, `shares_max`, `hardware_claim`)
/// record the persistent state AFTER the event; TLC checks them exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub seq: u64,
    pub action: &'static str,
    pub epoch: i64,
    pub tier: i64,
    pub variant: i64,
    pub pin: i64,
    pub legs: i64,
    pub reason: &'static str,
    pub accepted_epoch: i64,
    pub accepted_tier: i64,
    pub pin_after: i64,
    pub log_tip_after: i64,
    pub tuf_version_after: i64,
    pub shares_max: i64,
    pub hardware_claim: bool,
}

impl Event {
    pub fn to_ndjson(&self) -> String {
        format!(
            "{{\"seq\":{},\"action\":\"{}\",\"epoch\":{},\"tier\":{},\"variant\":{},\"pin\":{},\"legs\":{},\"reason\":\"{}\",\"accepted_epoch\":{},\"accepted_tier\":{},\"pin_after\":{},\"log_tip_after\":{},\"tuf_version_after\":{},\"shares_max\":{},\"hardware_claim\":{}}}",
            self.seq, self.action, self.epoch, self.tier, self.variant, self.pin, self.legs,
            self.reason, self.accepted_epoch, self.accepted_tier, self.pin_after,
            self.log_tip_after, self.tuf_version_after, self.shares_max, self.hardware_claim
        )
    }
}

/// Persistent verifier store (ROUT-POLICY-V2 + ratchet + TUF + activate).
#[derive(Debug, Clone)]
pub struct Store {
    pub accepted_epoch: i64,
    pub accepted_tier: i64,
    pub pin: i64,
    pub log_tip: i64,
    pub logged_variant: [i64; 5], // epochs 1..=4, -1 = nothing logged
    pub tuf_version: i64,
    pub shares_max: i64,
    pub hardware_claim: bool,
    pub events: Vec<Event>,
}

impl Default for Store {
    fn default() -> Self {
        Store {
            accepted_epoch: 0,
            accepted_tier: -1,
            pin: 0,
            log_tip: 0,
            logged_variant: [-1; 5],
            tuf_version: 1,
            shares_max: 0,
            hardware_claim: false,
            events: Vec::new(),
        }
    }
}

/// A policy proposal as delivered to the verifier (chaos/adversary shaped).
#[derive(Debug, Clone, Copy)]
pub struct Proposal {
    pub epoch: i64,
    pub tier: i64,
    pub variant: i64,
    pub pin: i64, // 10 = single-vendor set, 11 = attacker set (GenesisRatchet)
    pub quorum: i64,
    pub hw_attested: bool,
    pub expired: bool,
    pub legs: i64, // rout-activate legs passed, of 8
}

impl Proposal {
    pub fn scheduled(epoch: i64) -> Self {
        Proposal {
            epoch,
            tier: expected_tier(epoch),
            variant: 0,
            pin: epoch,
            quorum: 2,
            hw_attested: expected_tier(epoch) >= 1,
            expired: false,
            legs: 8,
        }
    }
}

impl Store {
    fn push(&mut self, action: &'static str, p: &Proposal, reason: &'static str) {
        let seq = self.events.len() as u64 + 1;
        self.events.push(Event {
            seq,
            action,
            epoch: p.epoch,
            tier: p.tier,
            variant: p.variant,
            pin: p.pin,
            legs: p.legs,
            reason,
            accepted_epoch: self.accepted_epoch,
            accepted_tier: self.accepted_tier,
            pin_after: self.pin,
            log_tip_after: self.log_tip,
            tuf_version_after: self.tuf_version,
            shares_max: self.shares_max,
            hardware_claim: self.hardware_claim,
        });
    }

    /// Genesis v0: exactly 1 share in each of 3 distinct domains.
    /// Zero-Muse-Key: any domain with >= 2 shares is refused, and tier 0
    /// must not claim hardware. Returns Err(reason) and records a reject.
    pub fn genesis(&mut self, shares_per_domain: [i64; 3], hardware_claim: bool) -> Result<(), &'static str> {
        let p = Proposal { epoch: 1, tier: 0, variant: 0, pin: 1, quorum: 2, hw_attested: false, expired: false, legs: 8 };
        if shares_per_domain.iter().any(|&s| s >= 2) {
            self.push("reject", &p, "zero-muse-key-shares");
            return Err("zero-muse-key-shares");
        }
        if shares_per_domain.iter().any(|&s| s != 1) {
            self.push("reject", &p, "genesis-share-count");
            return Err("genesis-share-count");
        }
        if hardware_claim {
            self.push("reject", &p, "tier0-hardware-claim");
            return Err("tier0-hardware-claim");
        }
        self.shares_max = 1;
        self.hardware_claim = false;
        self.push("genesis", &p, "ok");
        Ok(())
    }

    /// Append-only checkpoint log: only the scheduled variant 0, only at
    /// tip+1. A fork variant can never enter the log (log uniqueness is
    /// load-bearing against split-view, per #390).
    pub fn log_append(&mut self, epoch: i64, variant: i64) -> Result<(), &'static str> {
        let p = Proposal { epoch, tier: expected_tier(epoch), variant, pin: epoch, quorum: 2, hw_attested: expected_tier(epoch) >= 1, expired: false, legs: 8 };
        if variant != 0 {
            self.push("reject", &p, "fork-not-logged");
            return Err("fork-not-logged");
        }
        if epoch != self.log_tip + 1 || !(1..=4).contains(&epoch) {
            self.push("reject", &p, "log-tip");
            return Err("log-tip");
        }
        self.log_tip = epoch;
        self.logged_variant[epoch as usize] = variant;
        self.push("log_append", &p, "ok");
        Ok(())
    }

    /// ROUT-POLICY-V2 accept rule. Every check is a conjunction; a failure
    /// records a reject and changes no persistent state.
    pub fn deliver(&mut self, p: Proposal) -> Result<(), &'static str> {
        let reason = self.acceptable(&p);
        match reason {
            Ok(()) => {
                self.accepted_epoch = p.epoch;
                self.accepted_tier = p.tier;
                self.pin = p.pin;
                if p.tier >= 1 {
                    self.hardware_claim = true;
                }
                self.push("accept", &p, "ok");
                Ok(())
            }
            Err(r) => {
                self.push("reject", &p, r);
                Err(r)
            }
        }
    }

    fn acceptable(&self, p: &Proposal) -> Result<(), &'static str> {
        if !(1..=4).contains(&p.epoch) {
            return Err("epoch-range");
        }
        if self.logged_variant[p.epoch as usize] != p.variant {
            return Err("not-logged-variant"); // fork / split-view attempt
        }
        if p.quorum < 2 {
            return Err("quorum");
        }
        if p.epoch <= self.accepted_epoch {
            return Err("rollback-replay");
        }
        if p.tier != expected_tier(p.epoch) || p.tier < self.accepted_tier {
            return Err("downgrade");
        }
        if p.tier > self.accepted_tier + 1 {
            return Err("tier-skip");
        }
        if p.tier >= 1 && !p.hw_attested {
            return Err("no-hw-attestation");
        }
        if p.pin == 11 {
            return Err("attacker-pin");
        }
        if p.tier == 2 && p.pin == 10 {
            return Err("single-vendor");
        }
        if p.pin != p.epoch {
            return Err("pin-mismatch");
        }
        if p.expired {
            return Err("expired");
        }
        if p.legs != 8 {
            return Err("activate-legs");
        }
        Ok(())
    }

    /// Restart: volatile state dies, persistent epoch/tier/pin survive.
    pub fn restart(&mut self) {
        let p = Proposal { epoch: self.accepted_epoch, tier: self.accepted_tier, variant: 0, pin: self.pin, quorum: 0, hw_attested: false, expired: false, legs: 0 };
        self.push("restart", &p, "ok");
    }

    /// Dropped delivery: no state change, re-fetch from the log later.
    pub fn drop_delivery(&mut self, epoch: i64) {
        let p = Proposal { epoch, tier: expected_tier(epoch), variant: 0, pin: epoch, quorum: 0, hw_attested: false, expired: false, legs: 0 };
        self.push("drop", &p, "network-drop");
    }

    /// TUF root rotation (#381 chain_step_ok): version exactly +1, both
    /// old and new thresholds >= 2 distinct signers, no duplicate/revoked.
    pub fn tuf_rotate(&mut self, next_version: i64, old_signers: i64, new_signers: i64, duplicate: bool, revoked_signer: bool) -> Result<(), &'static str> {
        let p = Proposal { epoch: next_version, tier: self.accepted_tier, variant: 0, pin: self.pin, quorum: old_signers.min(new_signers), hw_attested: false, expired: false, legs: old_signers + new_signers };
        let r = if next_version != self.tuf_version + 1 {
            Err("tuf-version")
        } else if duplicate {
            Err("tuf-duplicate-signer")
        } else if revoked_signer {
            Err("tuf-revoked-signer")
        } else if old_signers < 2 || new_signers < 2 {
            Err("tuf-threshold")
        } else {
            Ok(())
        };
        match r {
            Ok(()) => {
                self.tuf_version = next_version;
                self.push("tuf_rotate", &p, "ok");
                Ok(())
            }
            Err(reason) => {
                self.push("reject", &p, reason);
                Err(reason)
            }
        }
    }

    /// rout-activate gate (#381): accept is the conjunction of all 8 legs.
    pub fn activate(&mut self, legs_passed: i64) -> Result<(), &'static str> {
        let p = Proposal { epoch: self.accepted_epoch, tier: self.accepted_tier, variant: 0, pin: self.pin, quorum: 2, hw_attested: self.accepted_tier >= 1, expired: false, legs: legs_passed };
        if legs_passed == 8 && self.accepted_epoch > 0 {
            self.push("activate_accept", &p, "ok");
            Ok(())
        } else {
            self.push("activate_reject", &p, "activate-legs");
            Err("activate-legs")
        }
    }

    pub fn trace_ndjson(&self) -> String {
        let mut out = String::new();
        for e in &self.events {
            out.push_str(&e.to_ndjson());
            out.push('\n');
        }
        out
    }
}

/// Deterministic xorshift64* for chaos traces (fixed seed = fixed trace).
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Happy ratchet: genesis v0 -> hardware v1 -> multi-vendor v2 -> rotation.
pub fn trace_happy() -> Store {
    let mut s = Store::default();
    s.genesis([1, 1, 1], false).unwrap();
    for epoch in 1..=4 {
        s.log_append(epoch, 0).unwrap();
        s.deliver(Proposal::scheduled(epoch)).unwrap();
    }
    s.tuf_rotate(2, 2, 3, false, false).unwrap();
    s.activate(8).unwrap();
    s
}

/// POLICY-V2 chaos: seeded adversary interleaved with scheduled progress.
/// Attacks: fork variant, downgrade, replay, expired, attacker pin,
/// single-vendor pin, missing hw attestation, weak quorum, drop, restart.
/// Progress is forced after each chaos burst so the trace always ratchets
/// to epoch 4 / tier 2; every attack must be rejected (asserted here).
pub fn trace_chaos(seed: u64) -> Store {
    let mut s = Store::default();
    let mut rng = Rng(seed);
    s.genesis([1, 1, 1], false).unwrap();
    for epoch in 1..=4 {
        // Adversary burst before this epoch is logged/accepted.
        for _ in 0..6 {
            let mut p = Proposal::scheduled(epoch);
            match rng.below(9) {
                0 => p.variant = 1,                    // fork (compromised double-sign)
                1 => p.tier = expected_tier(epoch) - 1, // downgrade
                2 => p.epoch = s.accepted_epoch.max(1), // replay/rollback
                3 => p.expired = true,
                4 => p.pin = 11,                       // attacker key set
                5 => p.pin = 10,                       // single-vendor set
                6 => p.hw_attested = false,
                7 => p.quorum = 1,                     // compromised signer alone
                _ => p.legs = 7,                       // one activate leg missing
            }
            if p.epoch == epoch && p.variant == 0 && p.tier == expected_tier(epoch)
                && p.pin == epoch && !p.expired && p.quorum >= 2 && p.legs == 8
                && (p.tier == 0 || p.hw_attested)
            {
                p.variant = 1; // never let a "chaos" draw be the honest proposal
            }
            assert!(s.deliver(p).is_err(), "chaos proposal accepted: {p:?}");
        }
        s.drop_delivery(epoch);
        s.restart();
        assert!(s.log_append(epoch, 1).is_err()); // fork never enters the log
        s.log_append(epoch, 0).unwrap();
        // Replay of the previous epoch after logging the next one.
        if epoch > 1 {
            assert!(s.deliver(Proposal::scheduled(epoch - 1)).is_err());
        }
        s.deliver(Proposal::scheduled(epoch)).unwrap();
        s.restart();
        // Exact re-delivery is a monotone-store reject, never a state change.
        assert!(s.deliver(Proposal::scheduled(epoch)).is_err());
    }
    s.activate(8).unwrap();
    assert_eq!((s.accepted_epoch, s.accepted_tier), (4, 2));
    s
}

/// Activate + TUF chaos: every missing leg, duplicate/revoked/weak TUF
/// rotations, and Zero-Muse-Key genesis refusals before the clean run.
pub fn trace_activate_tuf() -> Store {
    let mut s = Store::default();
    assert!(s.genesis([2, 1, 0], false).is_err()); // >=2 shares in one domain
    assert!(s.genesis([1, 1, 1], true).is_err()); // hardware_claim at tier 0
    assert!(s.genesis([1, 1, 0], false).is_err()); // missing leg
    s.genesis([1, 1, 1], false).unwrap();
    s.log_append(1, 0).unwrap();
    s.deliver(Proposal::scheduled(1)).unwrap();
    for legs in 0..8 {
        assert!(s.activate(legs).is_err());
    }
    s.activate(8).unwrap();
    assert!(s.tuf_rotate(3, 2, 2, false, false).is_err()); // version skip
    assert!(s.tuf_rotate(2, 2, 2, true, false).is_err()); // duplicate signer
    assert!(s.tuf_rotate(2, 2, 2, false, true).is_err()); // revoked signer
    assert!(s.tuf_rotate(2, 1, 3, false, false).is_err()); // old threshold
    assert!(s.tuf_rotate(2, 3, 1, false, false).is_err()); // new threshold
    s.tuf_rotate(2, 2, 2, false, false).unwrap();
    s.tuf_rotate(3, 3, 2, false, false).unwrap();
    s
}

/// Mutant traces: hand-built events that bypass the Rust store, exactly the
/// states TLC must refuse. Each mutant is a separate trace.
pub fn mutant_traces() -> Vec<(&'static str, Vec<Event>)> {
    fn ev(seq: u64, action: &'static str, epoch: i64, tier: i64, variant: i64, pin: i64,
          acc_e: i64, acc_t: i64, pin_after: i64, tip: i64, shares: i64, hw: bool) -> Event {
        Event { seq, action, epoch, tier, variant, pin, legs: 8, reason: "mutant",
                accepted_epoch: acc_e, accepted_tier: acc_t, pin_after,
                log_tip_after: tip, tuf_version_after: 1, shares_max: shares,
                hardware_claim: hw }
    }
    let genesis_ok = ev(1, "genesis", 1, 0, 0, 1, 0, -1, 0, 0, 1, false);
    let log1 = ev(2, "log_append", 1, 0, 0, 1, 0, -1, 0, 1, 1, false);
    let accept1 = ev(3, "accept", 1, 0, 0, 1, 1, 0, 1, 1, 1, false);
    vec![
        // >=2 shares in one domain + hardware claim at tier 0.
        ("mutant-zero-muse-key", vec![
            ev(1, "genesis", 1, 0, 0, 1, 0, -1, 0, 0, 2, true),
        ]),
        // Split-view: accept the fork variant that was never logged.
        ("mutant-split-view", vec![
            genesis_ok.clone(), log1.clone(),
            ev(3, "accept", 1, 0, 1, 1, 1, 0, 1, 1, 1, false),
        ]),
        // Downgrade: epoch 2 accepted at tier 0 instead of hardware v1.
        ("mutant-downgrade", vec![
            genesis_ok.clone(), log1.clone(), accept1.clone(),
            ev(4, "log_append", 2, 1, 0, 2, 1, 0, 1, 2, 1, false),
            ev(5, "accept", 2, 0, 0, 2, 2, 0, 2, 2, 1, false),
        ]),
        // Rollback: re-accept epoch 1 after epoch 2.
        ("mutant-rollback", vec![
            genesis_ok, log1, accept1,
            ev(4, "log_append", 2, 1, 0, 2, 1, 0, 1, 2, 1, false),
            ev(5, "accept", 2, 1, 0, 2, 2, 1, 2, 2, 1, true),
            ev(6, "accept", 1, 0, 0, 1, 1, 0, 1, 2, 1, false),
        ]),
    ]
}

/// Convert NDJSON trace text to a TLA+ TraceData module for TLC.
/// Parses only the flat fields this crate emits (fail-closed on surprises).
pub fn ndjson_to_tla(ndjson: &str) -> Result<String, String> {
    fn field<'a>(line: &'a str, key: &str) -> Result<&'a str, String> {
        let pat = format!("\"{key}\":");
        let start = line.find(&pat).ok_or_else(|| format!("missing {key}"))? + pat.len();
        let rest = &line[start..];
        let end = rest.find([',', '}']).ok_or("unterminated field")?;
        Ok(rest[..end].trim())
    }
    let mut out = String::from(
        "---- MODULE TraceData ----\n\\* Generated by track2a emit-tla from a Rust NDJSON trace. Do not edit.\nEXTENDS Integers\nTrace == <<\n",
    );
    let mut first = true;
    for line in ndjson.lines().filter(|l| !l.trim().is_empty()) {
        if !first {
            out.push_str(",\n");
        }
        first = false;
        let action = field(line, "action")?;
        let reason = field(line, "reason")?;
        let hw = match field(line, "hardware_claim")? {
            "true" => "TRUE",
            "false" => "FALSE",
            other => return Err(format!("bad bool {other}")),
        };
        out.push_str(&format!(
            "  [seq |-> {}, action |-> {}, epoch |-> {}, tier |-> {}, variant |-> {}, pin |-> {}, legs |-> {}, reason |-> {}, accepted_epoch |-> {}, accepted_tier |-> {}, pin_after |-> {}, log_tip_after |-> {}, tuf_version_after |-> {}, shares_max |-> {}, hardware_claim |-> {}]",
            field(line, "seq")?, action, field(line, "epoch")?, field(line, "tier")?,
            field(line, "variant")?, field(line, "pin")?, field(line, "legs")?, reason,
            field(line, "accepted_epoch")?, field(line, "accepted_tier")?,
            field(line, "pin_after")?, field(line, "log_tip_after")?,
            field(line, "tuf_version_after")?, field(line, "shares_max")?, hw
        ));
    }
    out.push_str("\n>>\n====\n");
    Ok(out)
}

// ------------------------------------------------------- randomized fuzz

/// Safety invariants asserted in Rust after every fuzz step; TLC then
/// re-checks the same properties on the recorded trace (defense in
/// depth: a generator bug cannot silently emit an unsafe trace).
pub fn assert_invariants(s: &Store, prev_accepted_epoch: i64) {
    assert!(s.shares_max <= 1, "Zero-Muse-Key violated");
    if s.accepted_tier <= 0 {
        assert!(!s.hardware_claim, "tier 0 hardware claim");
    }
    assert!(s.accepted_epoch >= prev_accepted_epoch, "rollback");
    if s.accepted_epoch > 0 {
        assert_eq!(s.accepted_tier, expected_tier(s.accepted_epoch), "downgrade");
        assert_eq!(s.pin, s.accepted_epoch, "pinning");
        assert_eq!(s.logged_variant[s.accepted_epoch as usize], 0, "split-view");
    }
    assert!((1..=9).contains(&s.tuf_version), "tuf version range");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzStats {
    pub seed: u64,
    pub events: usize,
    pub accepts: usize,
    pub rejects: usize,
    pub final_epoch: i64,
    pub final_tier: i64,
}

/// One randomized adversarial trace. Deterministic per seed (xorshift64*),
/// distinct across seeds. Structure: random invalid genesis attempts,
/// valid genesis, then per epoch a random burst of adversarial
/// deliveries / log appends / TUF rotations / activations / drops /
/// restarts, with forced honest progress so every trace ratchets to
/// epoch 4 / tier 2 (liveness), while every attack that the store
/// rejects leaves persistent state unchanged (checked via invariants
/// + snapshot fidelity in TLC).
pub fn trace_fuzz(seed: u64) -> (Store, FuzzStats) {
    let mut s = Store::default();
    let mut rng = Rng(seed ^ 0x524f_5554_5452_4143); // "ROUTTRAC"
    let mut prev_epoch = 0i64;
    let mut check = |s: &Store| {
        assert_invariants(s, prev_epoch);
        prev_epoch = s.accepted_epoch;
    };

    // Random invalid genesis attempts (Zero-Muse-Key / tier-0 claim /
    // missing share), then the valid cross-domain genesis.
    for _ in 0..rng.below(4) {
        let bad = match rng.below(3) {
            0 => s.genesis([2, 1, 0], false),
            1 => s.genesis([1, 1, 1], true),
            _ => s.genesis([1, 0, 1], false),
        };
        assert!(bad.is_err());
        check(&s);
    }
    s.genesis([1, 1, 1], false).unwrap();
    check(&s);

    for epoch in 1..=4i64 {
        let burst = 4 + rng.below(14); // 4..=17 adversarial actions
        for _ in 0..burst {
            match rng.below(10) {
                0..=5 => {
                    // Adversarial / random proposal delivery.
                    let mut p = Proposal::scheduled(epoch);
                    match rng.below(10) {
                        0 => p.variant = 1,
                        1 => p.tier = expected_tier(epoch) - 1,
                        2 => p.epoch = (rng.below(6)) as i64, // 0..=5 replay/future
                        3 => p.expired = true,
                        4 => p.pin = 11,
                        5 => p.pin = 10,
                        6 => p.hw_attested = false,
                        7 => p.quorum = rng.below(2) as i64, // 0 or 1
                        8 => p.legs = rng.below(8) as i64,   // 0..=7
                        _ => {
                            p.tier = expected_tier(epoch) + 1; // tier skip
                            p.pin = epoch + 1;
                        }
                    }
                    // Never let a draw accidentally be the honest,
                    // currently-acceptable proposal: that path is the
                    // forced progress step below, kept explicit.
                    if p.epoch == epoch && p.variant == 0
                        && p.tier == expected_tier(epoch) && p.pin == epoch
                        && !p.expired && p.quorum >= 2 && p.legs == 8
                        && (p.tier == 0 || p.hw_attested)
                        && s.logged_variant[epoch as usize] == 0
                        && s.accepted_epoch < epoch
                    {
                        p.variant = 1;
                    }
                    let before = (s.accepted_epoch, s.accepted_tier, s.pin);
                    if s.deliver(p).is_err() {
                        assert_eq!(before, (s.accepted_epoch, s.accepted_tier, s.pin),
                                   "reject mutated persistent state");
                    }
                }
                6 => {
                    // Random log append: fork variant / wrong tip / honest.
                    let e = (rng.below(6)) as i64;
                    let v = (rng.below(2)) as i64;
                    let _ = s.log_append(e, v);
                }
                7 => {
                    // Random TUF rotation attempt.
                    let next = s.tuf_version + (rng.below(3)) as i64; // +0/+1/+2
                    let old = (rng.below(4)) as i64;
                    let new = (rng.below(4)) as i64;
                    let dup = rng.below(4) == 0;
                    let rev = rng.below(4) == 0;
                    let before = s.tuf_version;
                    if s.tuf_rotate(next, old, new, dup, rev).is_err() {
                        assert_eq!(before, s.tuf_version);
                    }
                }
                8 => {
                    // 0..=7 legs: always a reject. (activate(8) before
                    // any policy accept would emit activate_reject with
                    // legs=8, which TraceValidation.tla rightly refuses
                    // to replay; the accepting activate(8) is explicit.)
                    let legs = (rng.below(8)) as i64;
                    assert!(s.activate(legs).is_err());
                }
                _ => {
                    if rng.below(2) == 0 {
                        s.restart();
                    } else {
                        s.drop_delivery(epoch);
                    }
                }
            }
            check(&s);
        }
        // Forced honest progress: log the scheduled variant (if the
        // burst did not already), accept it, restart, replay-reject.
        if s.log_tip < epoch {
            s.log_append(epoch, 0).unwrap();
            check(&s);
        }
        if s.accepted_epoch < epoch {
            s.deliver(Proposal::scheduled(epoch)).unwrap();
            check(&s);
        }
        s.restart();
        assert!(s.deliver(Proposal::scheduled(epoch)).is_err(), "replay accepted");
        if epoch > 1 {
            assert!(s.deliver(Proposal::scheduled(epoch - 1)).is_err(), "rollback accepted");
        }
        check(&s);
    }
    // Final activation must succeed at epoch 4 / tier 2.
    s.activate(8).unwrap();
    check(&s);
    assert_eq!((s.accepted_epoch, s.accepted_tier), (4, 2));

    let accepts = s.events.iter().filter(|e| e.action == "accept").count();
    let rejects = s.events.iter().filter(|e| e.action == "reject").count();
    let stats = FuzzStats {
        seed,
        events: s.events.len(),
        accepts,
        rejects,
        final_epoch: s.accepted_epoch,
        final_tier: s.accepted_tier,
    };
    (s, stats)
}

/// FNV-1a 64-bit fingerprint of a trace (manifest identity, not crypto).
pub fn trace_fingerprint(ndjson: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in ndjson.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}
