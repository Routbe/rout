#![forbid(unsafe_code)]
//! ROUT Track 2A (Draft, isolated): trace validation + Sigsum + Zero-Muse-Key.
//!
//! Three real, offline mechanisms, no live mutation:
//! 1. A Rust model of the rout-activate 8-leg conjunction (Draft #381
//!    `activate.rs`), the TUF root ratchet (#381 `tuf_root.rs`, #385
//!    `policy.rs`) and the ROUT-POLICY-V2 monotone/pinning store (#390
//!    GenesisRatchet.tla) emits NDJSON traces from deterministic chaos
//!    tests. `formal/TraceValidation.tla` replays each trace in TLC and
//!    judges the recorded state after every step; mutant traces must FAIL.
//! 2. An offline Sigsum verifier checks a real captured tree head, witness
//!    cosignatures, inclusion proofs and a consistency proof from the
//!    public European test log (sigsum-test1-2025 / barreleye). Submitting
//!    a ROUT leaf is BLOCKED: it needs a submitter key + DNS domain hint,
//!    and holding that key in an agent/CI would break Zero-Muse-Key.
//! 3. Zero-Muse-Key guard: no domain may hold >= 2 shares and a tier-0
//!    (cross-domain-genesis-v0) policy must carry hardware_claim=false.
//!
//! Attribution: ROUT / Delplanche.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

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

// ---------------------------------------------------------------- Sigsum

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("odd hex length: {s}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("bad hex: {s}")))
        .collect()
}

fn unhex32(s: &str) -> Result<[u8; 32], String> {
    unhex(s)?.try_into().map_err(|_| format!("expected 32 bytes: {s}"))
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.len();
        let v = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(T[(v >> 18) as usize & 63] as char);
        out.push(T[(v >> 12) as usize & 63] as char);
        out.push(if n > 1 { T[(v >> 6) as usize & 63] as char } else { '=' });
        out.push(if n > 2 { T[v as usize & 63] as char } else { '=' });
    }
    out
}

fn verify_ed(key: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(key) else { return false };
    let Ok(sig) = Signature::from_slice(sig) else { return false };
    vk.verify(msg, &sig).is_ok()
}

/// RFC 6962 inclusion proof: root from leaf hash + audit path.
pub fn inclusion_root(leaf_hash: [u8; 32], index: u64, size: u64, path: &[[u8; 32]]) -> Result<[u8; 32], String> {
    if index >= size {
        return Err("leaf index outside tree".into());
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = leaf_hash;
    for p in path {
        if sn == 0 {
            return Err("inclusion path too long".into());
        }
        let mut buf = vec![0x01u8];
        if fn_ % 2 == 1 || fn_ == sn {
            buf.extend_from_slice(p);
            buf.extend_from_slice(&r);
            r = sha256(&buf);
            while fn_ % 2 == 0 && fn_ != 0 {
                fn_ /= 2;
                sn /= 2;
            }
        } else {
            buf.extend_from_slice(&r);
            buf.extend_from_slice(p);
            r = sha256(&buf);
        }
        fn_ /= 2;
        sn /= 2;
    }
    if sn != 0 {
        return Err("inclusion path too short".into());
    }
    Ok(r)
}

/// RFC 6962 consistency proof: (old_root, new_root) from the proof nodes.
pub fn consistency_roots(old_size: u64, new_size: u64, path: &[[u8; 32]]) -> Result<([u8; 32], [u8; 32]), String> {
    if old_size == 0 || old_size >= new_size {
        return Err("need 0 < old_size < new_size".into());
    }
    let (mut fn_, mut sn) = (old_size - 1, new_size - 1);
    while fn_ % 2 == 1 {
        fn_ /= 2;
        sn /= 2;
    }
    let mut iter = path.iter();
    let first = *iter.next().ok_or("empty consistency path")?;
    let (mut fr, mut sr) = (first, first);
    for p in iter {
        if sn == 0 {
            return Err("consistency path too long".into());
        }
        let mut buf = vec![0x01u8];
        if fn_ % 2 == 1 || fn_ == sn {
            buf.extend_from_slice(p);
            buf.extend_from_slice(&fr);
            fr = sha256(&buf);
            let mut buf2 = vec![0x01u8];
            buf2.extend_from_slice(p);
            buf2.extend_from_slice(&sr);
            sr = sha256(&buf2);
            while fn_ % 2 == 0 && fn_ != 0 {
                fn_ /= 2;
                sn /= 2;
            }
        } else {
            buf.extend_from_slice(&sr);
            buf.extend_from_slice(p);
            sr = sha256(&buf);
        }
        fn_ /= 2;
        sn /= 2;
    }
    if sn != 0 {
        return Err("consistency path too short".into());
    }
    Ok((fr, sr))
}

#[derive(Debug, Default)]
pub struct SigsumFixture {
    pub log_key: [u8; 32],
    pub witnesses: Vec<(String, [u8; 32])>,
    pub quorum: usize,
    pub size: u64,
    pub root_hash: [u8; 32],
    pub signature: Vec<u8>,
    pub cosignatures: Vec<([u8; 32], u64, Vec<u8>)>, // key hash, timestamp, sig
    pub leaf_index: u64,
    pub leaf_checksum: [u8; 32],
    pub leaf_signature: Vec<u8>,
    pub leaf_key_hash: [u8; 32],
    pub leaf_hash: [u8; 32],
    pub old_size: u64,
    pub old_root_hash: [u8; 32],
    pub inclusion_new: Vec<[u8; 32]>,
    pub inclusion_old: Vec<[u8; 32]>,
    pub consistency: Vec<[u8; 32]>,
}

pub fn parse_fixture(text: &str) -> Result<SigsumFixture, String> {
    let mut f = SigsumFixture::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or_else(|| format!("bad line: {line}"))?;
        match k {
            "policy" | "log_url" => {}
            "log_key" => f.log_key = unhex32(v)?,
            "witness" => {
                let (name, key) = v.rsplit_once(' ').ok_or("bad witness")?;
                f.witnesses.push((name.to_string(), unhex32(key)?));
            }
            "quorum" => f.quorum = v.parse().map_err(|_| "bad quorum")?,
            "size" => f.size = v.parse().map_err(|_| "bad size")?,
            "root_hash" => f.root_hash = unhex32(v)?,
            "signature" => f.signature = unhex(v)?,
            "cosignature" => {
                let parts: Vec<&str> = v.split_whitespace().collect();
                if parts.len() != 3 {
                    return Err("bad cosignature".into());
                }
                f.cosignatures.push((unhex32(parts[0])?, parts[1].parse().map_err(|_| "bad ts")?, unhex(parts[2])?));
            }
            "leaf_index" => f.leaf_index = v.parse().map_err(|_| "bad leaf_index")?,
            "leaf_checksum" => f.leaf_checksum = unhex32(v)?,
            "leaf_signature" => f.leaf_signature = unhex(v)?,
            "leaf_key_hash" => f.leaf_key_hash = unhex32(v)?,
            "leaf_hash" => f.leaf_hash = unhex32(v)?,
            "old_size" => f.old_size = v.parse().map_err(|_| "bad old_size")?,
            "old_root_hash" => f.old_root_hash = unhex32(v)?,
            "inclusion_new_node" => f.inclusion_new.push(unhex32(v)?),
            "inclusion_old_node" => f.inclusion_old.push(unhex32(v)?),
            "consistency_node" => f.consistency.push(unhex32(v)?),
            other => return Err(format!("unknown fixture key: {other}")),
        }
    }
    Ok(f)
}

#[derive(Debug, PartialEq, Eq)]
pub struct SigsumReport {
    pub origin: String,
    pub size: u64,
    pub witnesses_verified: Vec<String>,
    pub cosignatures_present: usize,
}

/// Offline verification of a captured Sigsum tree head + proofs.
/// Fail-closed: any mismatch is an Err naming the broken check.
pub fn verify_sigsum(f: &SigsumFixture) -> Result<SigsumReport, String> {
    // Checkpoint origin binds the log key: sigsum.org/v1/tree/<sha256(key)>.
    let origin = format!("sigsum.org/v1/tree/{}", hex(&sha256(&f.log_key)));
    let checkpoint = format!("{origin}\n{}\n{}\n", f.size, b64(&f.root_hash));
    if !verify_ed(&f.log_key, checkpoint.as_bytes(), &f.signature) {
        return Err("log tree-head signature invalid".into());
    }
    // Witness cosignatures (C2SP cosignature/v1) over the same checkpoint.
    let mut verified: Vec<String> = Vec::new();
    for (name, key) in &f.witnesses {
        let key_hash = sha256(key);
        for (kh, ts, sig) in &f.cosignatures {
            if *kh == key_hash {
                let msg = format!("cosignature/v1\ntime {ts}\n{checkpoint}");
                if !verify_ed(key, msg.as_bytes(), sig) {
                    return Err(format!("witness cosignature invalid: {name}"));
                }
                verified.push(name.clone());
            }
        }
    }
    if verified.len() < f.quorum {
        return Err(format!("witness quorum not met: {} < {}", verified.len(), f.quorum));
    }
    // Leaf hash = SHA256(0x00 || checksum || signature || key_hash).
    let mut leaf = vec![0x00u8];
    leaf.extend_from_slice(&f.leaf_checksum);
    leaf.extend_from_slice(&f.leaf_signature);
    leaf.extend_from_slice(&f.leaf_key_hash);
    if sha256(&leaf) != f.leaf_hash {
        return Err("leaf hash mismatch".into());
    }
    // Inclusion of the leaf in the cosigned tree head.
    if inclusion_root(f.leaf_hash, f.leaf_index, f.size, &f.inclusion_new)? != f.root_hash {
        return Err("inclusion proof does not reach cosigned root".into());
    }
    // Inclusion in the older tree, then consistency old -> new (append-only).
    if inclusion_root(f.leaf_hash, f.leaf_index, f.old_size, &f.inclusion_old)? != f.old_root_hash {
        return Err("old inclusion proof does not reach old root".into());
    }
    let (old_root, new_root) = consistency_roots(f.old_size, f.size, &f.consistency)?;
    if old_root != f.old_root_hash || new_root != f.root_hash {
        return Err("consistency proof roots mismatch".into());
    }
    Ok(SigsumReport {
        origin,
        size: f.size,
        witnesses_verified: verified,
        cosignatures_present: f.cosignatures.len(),
    })
}
