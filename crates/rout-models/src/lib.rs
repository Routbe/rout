//! Exhaustive state-space models for ROUT cutover, Envoy rollback,
//! OpenBao lease fencing and Shamir recovery (Apex golf 6).
//!
//! Zero dependencies, dev/CI only: this crate is never linked into a
//! production binary. Each model is explored breadth-first over *all*
//! reachable states (crash, partition and clock-skew are explicit
//! actions, not assumptions), every invariant is checked in every
//! state, and each model ships mutants that MUST produce a
//! counterexample — a model whose mutant stays green proves nothing.
//!
//! Honest scope: this is a Stateright-*style* actor/state model with
//! an in-crate exhaustive explorer, not the `stateright` crate itself
//! (no new supply-chain dependency was taken for a dev-only checker).
//! Safety is unconditional; liveness is only claimed where a test
//! exhibits a concrete reaching path. Models prove the *protocol
//! design*, not that production code implements it — wiring each
//! transition to the real cutover/Envoy/OpenBao code is staging work.

use std::collections::{HashSet, VecDeque};
use std::hash::Hash;

/// Result of an exhaustive exploration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Distinct reachable states visited.
    pub states: usize,
    /// Transitions examined (including to already-visited states).
    pub transitions: usize,
    /// Deepest BFS level reached.
    pub max_depth: usize,
    /// First invariant violated, if any, with its BFS depth.
    pub violation: Option<(&'static str, usize)>,
}

/// A finite model: initial state, successor function, invariant.
pub trait Model {
    /// State type (must be hashable for the visited set).
    type State: Clone + Eq + Hash;
    /// Initial state.
    fn init(&self) -> Self::State;
    /// All enabled successors of `state`.
    fn successors(&self, state: &Self::State, out: &mut Vec<Self::State>);
    /// `Some(name)` iff `state` violates the named invariant.
    fn violation(&self, state: &Self::State) -> Option<&'static str>;
}

/// Explore every reachable state breadth-first, checking invariants.
pub fn explore<M: Model>(model: &M) -> Report {
    let init = model.init();
    let mut seen: HashSet<M::State> = HashSet::new();
    let mut queue: VecDeque<(M::State, usize)> = VecDeque::new();
    seen.insert(init.clone());
    queue.push_back((init, 0));
    let (mut transitions, mut max_depth, mut violation) = (0usize, 0usize, None);
    let mut buf: Vec<M::State> = Vec::new();
    while let Some((state, depth)) = queue.pop_front() {
        max_depth = max_depth.max(depth);
        if violation.is_none() {
            if let Some(name) = model.violation(&state) {
                violation = Some((name, depth));
            }
        }
        buf.clear();
        model.successors(&state, &mut buf);
        transitions += buf.len();
        for next in buf.drain(..) {
            if seen.insert(next.clone()) {
                queue.push_back((next, depth + 1));
            }
        }
    }
    Report {
        states: seen.len(),
        transitions,
        max_depth,
        violation,
    }
}

// ---------------------------------------------------------------------
// 1. Cutover / abort / rollback (PG + OpenBao + DNS actors abstracted)
// ---------------------------------------------------------------------

/// Deliberate protocol breakages; each must be caught.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutoverMutant {
    /// Correct protocol.
    None,
    /// Promote new primary while old still writes (split brain).
    DualWriter,
    /// Allow abort/rollback after the point of no return.
    AbortAfterPonr,
    /// Promote despite verify drift.
    IgnoreDrift,
}

/// Cutover phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// Old primary only.
    Old,
    /// Dual-write, old still authoritative.
    Dual,
    /// Verifying (Merkle/drift check).
    Verify,
    /// New primary authoritative.
    New,
    /// Old decommissioned.
    Decommissioned,
    /// Aborted back to old.
    Aborted,
}

/// Cutover state. `ponr` = a write exists that old cannot replay.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CutoverState {
    phase: Phase,
    old_writer: bool,
    new_writer: bool,
    verified: bool,
    drift: bool,
    ponr: bool,
    crashed: bool,
    partitioned: bool,
    /// Clock skew of the coordinator, -1/0/+1 ticks. Safety must not
    /// depend on it: no transition guard reads this field except the
    /// skew action itself.
    skew: i8,
    writes: u8, // capped at 2
    abort_after_ponr: bool,
}

/// Cutover model.
pub struct Cutover(pub CutoverMutant);

impl Model for Cutover {
    type State = CutoverState;
    fn init(&self) -> CutoverState {
        CutoverState {
            phase: Phase::Old,
            old_writer: true,
            new_writer: false,
            verified: false,
            drift: false,
            ponr: false,
            crashed: false,
            partitioned: false,
            skew: 0,
            writes: 0,
            abort_after_ponr: false,
        }
    }
    fn successors(&self, s: &CutoverState, out: &mut Vec<CutoverState>) {
        let m = self.0;
        // Environment actions: crash/restart, partition/heal, skew.
        let mut t = s.clone();
        t.crashed = !t.crashed;
        out.push(t);
        let mut t = s.clone();
        t.partitioned = !t.partitioned;
        out.push(t);
        for d in [-1i8, 1] {
            let mut t = s.clone();
            t.skew = (t.skew + d).clamp(-1, 1);
            if t.skew != s.skew {
                out.push(t);
            }
        }
        if s.crashed || s.partitioned {
            return; // coordinator cannot act; safety must still hold
        }
        // A write on the authoritative side; a new-side write after
        // promotion crosses the point of no return.
        if (s.old_writer || s.new_writer) && s.writes < 2 {
            let mut t = s.clone();
            t.writes += 1;
            if s.new_writer && s.phase == Phase::New {
                t.ponr = true;
            }
            out.push(t);
        }
        match s.phase {
            Phase::Old => {
                let mut t = s.clone();
                t.phase = Phase::Dual;
                out.push(t);
            }
            Phase::Dual => {
                let mut t = s.clone();
                t.phase = Phase::Verify;
                out.push(t);
                // Drift may appear during dual-write.
                if !s.drift {
                    let mut t = s.clone();
                    t.drift = true;
                    out.push(t);
                }
            }
            Phase::Verify => {
                if !s.drift {
                    let mut t = s.clone();
                    t.verified = true;
                    out.push(t);
                }
                if s.verified || m == CutoverMutant::IgnoreDrift {
                    let mut t = s.clone();
                    t.phase = Phase::New;
                    t.new_writer = true;
                    t.old_writer = m == CutoverMutant::DualWriter;
                    out.push(t);
                }
            }
            Phase::New => {
                let mut t = s.clone();
                t.phase = Phase::Decommissioned;
                out.push(t);
            }
            Phase::Decommissioned | Phase::Aborted => {}
        }
        // Abort/rollback: only before PONR (mutant removes the guard).
        if matches!(s.phase, Phase::Dual | Phase::Verify | Phase::New)
            && (!s.ponr || m == CutoverMutant::AbortAfterPonr)
        {
            let mut t = s.clone();
            t.abort_after_ponr = s.ponr;
            t.phase = Phase::Aborted;
            t.old_writer = true;
            t.new_writer = false;
            out.push(t);
        }
    }
    fn violation(&self, s: &CutoverState) -> Option<&'static str> {
        if s.old_writer && s.new_writer {
            return Some("two writers with different epochs");
        }
        if s.abort_after_ponr {
            return Some("rollback after point of no return");
        }
        if matches!(s.phase, Phase::New | Phase::Decommissioned) && s.drift && !s.verified {
            return Some("promoted despite verify drift");
        }
        if s.phase == Phase::Decommissioned && !s.new_writer {
            return Some("decommissioned without new writer");
        }
        if s.phase == Phase::Aborted && (s.new_writer || !s.old_writer) {
            return Some("aborted but new side still writes");
        }
        None
    }
}

// ---------------------------------------------------------------------
// 2. Envoy blue/green rollback
// ---------------------------------------------------------------------

/// Envoy rollback mutants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvoyMutant {
    /// Correct protocol.
    None,
    /// Activate a candidate before its health check passes.
    ActivateUnhealthy,
    /// Roll back to a version that was never proven good.
    RollbackToUnproven,
    /// Serve traffic from a partially-applied config.
    ServePartial,
}

/// Envoy state: versions 0 (initial good), 1, 2 (candidates).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EnvoyState {
    active: u8,
    last_good: u8,
    /// Health of the staged candidate: 0 unknown, 1 good, 2 bad.
    candidate_health: u8,
    staged: u8, // 0 = none, else version
    partial: bool,
    crashed: bool,
    partitioned: bool,
    skew: i8,
    served_bad: bool,
    served_partial: bool,
}

/// Envoy rollback model.
pub struct Envoy(pub EnvoyMutant);

impl Model for Envoy {
    type State = EnvoyState;
    fn init(&self) -> EnvoyState {
        EnvoyState {
            active: 0,
            last_good: 0,
            candidate_health: 0,
            staged: 0,
            partial: false,
            crashed: false,
            partitioned: false,
            skew: 0,
            served_bad: false,
            served_partial: false,
        }
    }
    fn successors(&self, s: &EnvoyState, out: &mut Vec<EnvoyState>) {
        let m = self.0;
        let mut t = s.clone();
        t.crashed = !t.crashed;
        out.push(t);
        let mut t = s.clone();
        t.partitioned = !t.partitioned;
        out.push(t);
        for d in [-1i8, 1] {
            let mut t = s.clone();
            t.skew = (t.skew + d).clamp(-1, 1);
            if t.skew != s.skew {
                out.push(t);
            }
        }
        if s.crashed || s.partitioned {
            return;
        }
        // Stage a candidate (partial until fully applied).
        if s.staged == 0 {
            for v in [1u8, 2] {
                if v != s.active {
                    let mut t = s.clone();
                    t.staged = v;
                    t.partial = true;
                    t.candidate_health = 0;
                    out.push(t);
                }
            }
        }
        // Finish applying / health-check outcome.
        if s.staged != 0 && s.partial {
            let mut t = s.clone();
            t.partial = false;
            out.push(t);
        }
        if s.staged != 0 && !s.partial && s.candidate_health == 0 {
            for h in [1u8, 2] {
                let mut t = s.clone();
                t.candidate_health = h;
                out.push(t);
            }
        }
        // Activate: only a fully-applied, health-good candidate.
        if s.staged != 0
            && ((s.candidate_health == 1 && !s.partial)
                || (m == EnvoyMutant::ActivateUnhealthy && s.candidate_health == 2 && !s.partial)
                || (m == EnvoyMutant::ServePartial && s.partial))
        {
            let mut t = s.clone();
            t.served_bad = s.candidate_health == 2;
            t.served_partial = s.partial;
            t.active = s.staged;
            if s.candidate_health == 1 && !s.partial {
                t.last_good = s.staged;
            }
            t.staged = 0;
            t.partial = false;
            t.candidate_health = 0;
            out.push(t);
        }
        // Discard a bad candidate; roll back to last proven good.
        if s.staged != 0 && s.candidate_health == 2 {
            let mut t = s.clone();
            t.staged = 0;
            t.partial = false;
            t.candidate_health = 0;
            out.push(t);
        }
        if s.active != s.last_good {
            let mut t = s.clone();
            t.active = s.last_good;
            out.push(t);
        }
        if m == EnvoyMutant::RollbackToUnproven && s.active != 2 {
            let mut t = s.clone();
            t.served_bad = s.last_good != 2;
            t.active = 2;
            out.push(t);
        }
    }
    fn violation(&self, s: &EnvoyState) -> Option<&'static str> {
        if s.served_bad {
            return Some("served a health-bad/unproven version");
        }
        if s.served_partial {
            return Some("served a partially-applied config");
        }
        None
    }
}

// ---------------------------------------------------------------------
// 3. OpenBao lease + fencing under partition and clock skew
// ---------------------------------------------------------------------

/// Lease mutants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseMutant {
    /// Correct protocol (fencing at the resource).
    None,
    /// Trust lease expiry only; no epoch check at the resource.
    NoFencing,
}

/// Lease state: two contenders, monotonic epoch, resource-side epoch.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LeaseState {
    /// Epoch each contender believes it holds (0 = none).
    believes: [u8; 2],
    /// Highest epoch ever issued.
    issued: u8,
    /// Highest epoch the resource has accepted a write from.
    resource_epoch: u8,
    partitioned: bool,
    /// Per-node clock skew -1/0/+1; expiry beliefs may be wrong.
    skew: [i8; 2],
    stale_write_accepted: bool,
    writes: u8,
}

/// OpenBao lease/fencing model.
pub struct Lease(pub LeaseMutant);

impl Model for Lease {
    type State = LeaseState;
    fn init(&self) -> LeaseState {
        LeaseState {
            believes: [0, 0],
            issued: 0,
            resource_epoch: 0,
            partitioned: false,
            skew: [0, 0],
            stale_write_accepted: false,
            writes: 0,
        }
    }
    fn successors(&self, s: &LeaseState, out: &mut Vec<LeaseState>) {
        let m = self.0;
        let mut t = s.clone();
        t.partitioned = !t.partitioned;
        out.push(t);
        for i in 0..2 {
            for d in [-1i8, 1] {
                let mut t = s.clone();
                t.skew[i] = (t.skew[i] + d).clamp(-1, 1);
                if t.skew != s.skew {
                    out.push(t);
                }
            }
        }
        // Grant/renew: only reachable when not partitioned from the
        // lease authority; epoch strictly increases (cap 3).
        if !s.partitioned && s.issued < 3 {
            for i in 0..2 {
                let mut t = s.clone();
                t.issued += 1;
                t.believes[i] = t.issued;
                out.push(t);
            }
        }
        // A contender whose (skewed) clock says "expired" drops its
        // belief; skew can also make it keep believing too long —
        // that case is simply never dropping, already in the graph.
        for i in 0..2 {
            if s.believes[i] != 0 && s.skew[i] > 0 {
                let mut t = s.clone();
                t.believes[i] = 0;
                out.push(t);
            }
        }
        // Write attempt by a believer. Fencing: resource accepts only
        // epoch >= highest epoch it has seen; a stale epoch is
        // refused even if the writer still believes it holds the
        // lease (partition + skew). Mutant accepts anything.
        if s.writes < 3 {
            for i in 0..2 {
                let e = s.believes[i];
                if e == 0 {
                    continue;
                }
                let mut t = s.clone();
                t.writes += 1;
                if e >= s.resource_epoch {
                    t.resource_epoch = e;
                } else if m == LeaseMutant::NoFencing {
                    t.stale_write_accepted = true;
                }
                out.push(t);
            }
        }
    }
    fn violation(&self, s: &LeaseState) -> Option<&'static str> {
        if s.stale_write_accepted {
            return Some("stale-epoch write accepted by resource");
        }
        if s.resource_epoch > s.issued {
            return Some("resource accepted an epoch never issued");
        }
        None
    }
}

// ---------------------------------------------------------------------
// 4. Shamir 2-of-3 recovery: crash / partition / corrupt share
// ---------------------------------------------------------------------

/// Shamir recovery mutants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShamirMutant {
    /// Correct protocol.
    None,
    /// Reconstruct from a single share.
    OneShare,
    /// Use a corrupt share without commitment check.
    UseCorrupt,
    /// Crash mid-reconstruction leaves plaintext residue.
    ResidueOnCrash,
}

/// Shamir state: 3 shares (bitmask present / corrupt / reachable).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShamirState {
    present: u8,
    corrupt: u8,
    reachable: u8, // partition: which custodians are reachable
    reconstructed: bool,
    wrong_secret: bool,
    /// Plaintext residue in a reachable state after crash/seal.
    residue: bool,
    crashed: bool,
    /// Valid shares counted at reconstruction time (0 = never).
    shares_used: u8,
}

/// Shamir 2-of-3 recovery model.
pub struct Shamir(pub ShamirMutant);

impl Model for Shamir {
    type State = ShamirState;
    fn init(&self) -> ShamirState {
        ShamirState {
            present: 0,
            corrupt: 0,
            reachable: 0b111,
            reconstructed: false,
            wrong_secret: false,
            residue: false,
            crashed: false,
            shares_used: 0,
        }
    }
    fn successors(&self, s: &ShamirState, out: &mut Vec<ShamirState>) {
        let m = self.0;
        // Partition: any custodian subset may become (un)reachable.
        for mask in 0u8..8 {
            if mask != s.reachable {
                let mut t = s.clone();
                t.reachable = mask;
                out.push(t);
            }
        }
        // Crash/restart: residue must be gone after restart (tmpfs +
        // zeroize); mutant leaves it.
        {
            let mut t = s.clone();
            t.crashed = !t.crashed;
            if t.crashed && s.reconstructed && m == ShamirMutant::ResidueOnCrash {
                t.residue = true;
            }
            if !t.crashed && m != ShamirMutant::ResidueOnCrash {
                t.residue = false;
            }
            out.push(t);
        }
        if s.crashed {
            return;
        }
        // Custodians present shares; a share may be corrupt.
        for i in 0..3 {
            let bit = 1u8 << i;
            if s.reachable & bit != 0 && s.present & bit == 0 {
                let mut t = s.clone();
                t.present |= bit;
                out.push(t);
                let mut t = s.clone();
                t.present |= bit;
                t.corrupt |= bit;
                out.push(t);
            }
        }
        // Commitment check detects and drops corrupt shares.
        if s.corrupt != 0 && m != ShamirMutant::UseCorrupt {
            let mut t = s.clone();
            t.present &= !t.corrupt;
            t.corrupt = 0;
            out.push(t);
        }
        // Reconstruct: needs >= 2 valid shares (mutants lower/skip).
        let valid = (s.present & !s.corrupt).count_ones() as u8;
        let threshold = if m == ShamirMutant::OneShare { 1 } else { 2 };
        if !s.reconstructed && valid >= threshold {
            let mut t = s.clone();
            t.reconstructed = true;
            t.shares_used = valid;
            out.push(t);
        }
        if m == ShamirMutant::UseCorrupt
            && !s.reconstructed
            && s.present.count_ones() >= 2
            && s.corrupt != 0
        {
            let mut t = s.clone();
            t.reconstructed = true;
            t.wrong_secret = true;
            t.shares_used = valid;
            out.push(t);
        }
        // Seal again: reconstructed secret is dropped, no residue.
        if s.reconstructed {
            let mut t = s.clone();
            t.reconstructed = false;
            t.present = 0;
            t.corrupt = 0;
            out.push(t);
        }
    }
    fn violation(&self, s: &ShamirState) -> Option<&'static str> {
        if s.reconstructed && s.shares_used < 2 {
            return Some("reconstructed from fewer than 2 valid shares");
        }
        if s.wrong_secret {
            return Some("corrupt share used without detection");
        }
        if s.residue {
            return Some("plaintext residue reachable after crash");
        }
        None
    }
}

/// All four correct models with their reports (for the binary/CI log).
pub fn all_reports() -> Vec<(&'static str, Report)> {
    vec![
        ("cutover-abort", explore(&Cutover(CutoverMutant::None))),
        ("envoy-rollback", explore(&Envoy(EnvoyMutant::None))),
        ("openbao-lease-fencing", explore(&Lease(LeaseMutant::None))),
        ("shamir-recovery", explore(&Shamir(ShamirMutant::None))),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correct_models_have_no_violation_and_real_state_space() {
        for (name, r) in all_reports() {
            assert_eq!(r.violation, None, "{name}: {:?}", r.violation);
            assert!(r.states > 50, "{name}: only {} states", r.states);
            assert!(r.transitions > r.states, "{name}: degenerate graph");
            assert!(r.max_depth >= 5, "{name}: shallow graph {}", r.max_depth);
            println!(
                "{name}: states={} transitions={} depth={}",
                r.states, r.transitions, r.max_depth
            );
        }
    }

    #[test]
    fn every_mutant_is_caught() {
        let mutants: Vec<(&str, Report)> = vec![
            (
                "cutover/dual-writer",
                explore(&Cutover(CutoverMutant::DualWriter)),
            ),
            (
                "cutover/abort-after-ponr",
                explore(&Cutover(CutoverMutant::AbortAfterPonr)),
            ),
            (
                "cutover/ignore-drift",
                explore(&Cutover(CutoverMutant::IgnoreDrift)),
            ),
            (
                "envoy/activate-unhealthy",
                explore(&Envoy(EnvoyMutant::ActivateUnhealthy)),
            ),
            (
                "envoy/rollback-unproven",
                explore(&Envoy(EnvoyMutant::RollbackToUnproven)),
            ),
            (
                "envoy/serve-partial",
                explore(&Envoy(EnvoyMutant::ServePartial)),
            ),
            ("lease/no-fencing", explore(&Lease(LeaseMutant::NoFencing))),
            ("shamir/one-share", explore(&Shamir(ShamirMutant::OneShare))),
            (
                "shamir/use-corrupt",
                explore(&Shamir(ShamirMutant::UseCorrupt)),
            ),
            (
                "shamir/residue-on-crash",
                explore(&Shamir(ShamirMutant::ResidueOnCrash)),
            ),
        ];
        for (name, r) in mutants {
            assert!(r.violation.is_some(), "mutant {name} NOT caught");
            println!(
                "mutant {name}: caught {:?} states={}",
                r.violation, r.states
            );
        }
    }
}
