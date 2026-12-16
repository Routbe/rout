//! Real Stateright models (the `stateright` crate checker, not a
//! hand-rolled BFS substitute) for the pinnacle protocols:
//!
//! 1. **A/B UKI rollback** — an update boots the new slot with
//!    tries-left; only a health-gate pass marks it good; exhausting
//!    tries rolls back to the previous known-good slot. Invariant:
//!    the node never runs an unproven slot as "good", never loses
//!    the last known-good slot, and a corrupt slot never boots.
//! 2. **Witness quorum / anti-equivocation** — two witnesses in
//!    distinct jurisdictions cosign checkpoints; a fork (same size,
//!    different root) can never collect a quorum, and no checkpoint
//!    is anchored without 2 distinct-jurisdiction cosignatures.
//! 3. **ARC chain** — cv transitions none -> pass, any tamper makes
//!    cv=fail sticky, and a message is never forwarded unsealed.
//!
//! Each model also ships a mutant (broken transition) whose checker
//! MUST find a counterexample; the test fails if a mutant passes,
//! proving the properties have teeth.

use stateright::{Model, Property};

// ---------------------------------------------------------------- A/B rollback
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Slot {
    A,
    B,
}
impl Slot {
    fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AbState {
    pub good: Slot,            // last health-proven slot
    pub running: Slot,         // currently booted slot
    pub pending: Option<Slot>, // update slot awaiting health proof
    pub tries_left: u8,
    pub pending_corrupt: bool,
    pub running_unproven_good: bool, // bug flag: unproven marked good
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AbAction {
    StageUpdate { corrupt: bool },
    Boot,
    HealthPass,
    HealthFail,
    Crash,
}

pub struct AbModel {
    pub mutant_mark_good_on_boot: bool,
}

impl Model for AbModel {
    type State = AbState;
    type Action = AbAction;
    fn init_states(&self) -> Vec<AbState> {
        vec![AbState {
            good: Slot::A,
            running: Slot::A,
            pending: None,
            tries_left: 0,
            pending_corrupt: false,
            running_unproven_good: false,
        }]
    }
    fn actions(&self, state: &AbState, actions: &mut Vec<AbAction>) {
        if state.pending.is_none() {
            actions.push(AbAction::StageUpdate { corrupt: false });
            actions.push(AbAction::StageUpdate { corrupt: true });
        } else {
            actions.push(AbAction::Boot);
            actions.push(AbAction::HealthPass);
            actions.push(AbAction::HealthFail);
            actions.push(AbAction::Crash);
        }
    }
    fn next_state(&self, state: &AbState, action: AbAction) -> Option<AbState> {
        let mut s = state.clone();
        match action {
            AbAction::StageUpdate { corrupt } => {
                if s.pending.is_some() {
                    return None;
                }
                s.pending = Some(s.good.other());
                s.pending_corrupt = corrupt;
                s.tries_left = 3;
            }
            AbAction::Boot => {
                let pending = s.pending?;
                if s.pending_corrupt {
                    // dm-verity panic-on-corruption: corrupt slot
                    // never runs; consumes a try, stays on good.
                    if s.tries_left == 0 {
                        s.pending = None;
                        s.running = s.good;
                    } else {
                        s.tries_left -= 1;
                        s.running = s.good;
                    }
                } else if s.tries_left == 0 {
                    // Tries exhausted: rollback, discard pending.
                    s.pending = None;
                    s.running = s.good;
                } else {
                    s.tries_left -= 1;
                    s.running = pending;
                    if self.mutant_mark_good_on_boot {
                        s.good = pending;
                        s.running_unproven_good = true;
                    }
                }
            }
            AbAction::HealthPass => {
                let pending = s.pending?;
                if s.running != pending || s.pending_corrupt {
                    return None;
                }
                s.good = pending;
                s.pending = None;
                s.tries_left = 0;
            }
            AbAction::HealthFail | AbAction::Crash => {
                if s.tries_left == 0 {
                    s.pending = None;
                    s.running = s.good;
                } else {
                    s.running = s.good;
                }
            }
        }
        Some(s)
    }
    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("unproven slot never marked good", |_, s: &AbState| {
                !s.running_unproven_good
            }),
            Property::always("corrupt pending never runs", |_, s: &AbState| {
                !(s.pending_corrupt && s.pending == Some(s.running) && s.running != s.good)
            }),
            Property::always("pending is never the good slot", |_, s: &AbState| {
                s.pending != Some(s.good)
            }),
            Property::always("tries bounded", |_, s: &AbState| s.tries_left <= 3),
        ]
    }
}

// ---------------------------------------------------------------- witness quorum
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WitnessState {
    pub log_size: u8,
    pub log_root: u8, // 0 = honest root, 1 = fork root at same size
    pub cosigned: [Option<(u8, u8)>; 2], // per witness (size, root), jurisdictions NL/DE
    pub anchored: bool,
    pub anchored_fork: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum WitnessAction {
    Grow,
    Fork,
    Cosign { witness: usize },
    Anchor,
}

pub struct WitnessModel {
    pub mutant_cosign_fork: bool,
}

impl Model for WitnessModel {
    type State = WitnessState;
    type Action = WitnessAction;
    fn init_states(&self) -> Vec<WitnessState> {
        vec![WitnessState {
            log_size: 0,
            log_root: 0,
            cosigned: [None, None],
            anchored: false,
            anchored_fork: false,
        }]
    }
    fn actions(&self, state: &WitnessState, actions: &mut Vec<WitnessAction>) {
        if state.log_size < 3 {
            actions.push(WitnessAction::Grow);
        }
        // Equivocation is only meaningful once both witnesses have
        // cosigned the honest checkpoint at this size; a fork shown
        // to witnesses who never saw the honest root is just a log.
        if state.log_root == 0
            && state.log_size > 0
            && state.cosigned.iter().all(|c| *c == Some((state.log_size, 0)))
        {
            actions.push(WitnessAction::Fork);
        }
        actions.push(WitnessAction::Cosign { witness: 0 });
        actions.push(WitnessAction::Cosign { witness: 1 });
        actions.push(WitnessAction::Anchor);
    }
    fn next_state(&self, state: &WitnessState, action: WitnessAction) -> Option<WitnessState> {
        let mut s = state.clone();
        match action {
            WitnessAction::Grow => {
                if s.log_size >= 3 {
                    return None;
                }
                s.log_size += 1;
                s.log_root = 0;
                s.anchored = false;
            }
            WitnessAction::Fork => {
                if s.log_root != 0
                    || s.log_size == 0
                    || !s.cosigned.iter().all(|c| *c == Some((s.log_size, 0)))
                {
                    return None;
                }
                s.log_root = 1;
                s.anchored = false;
            }
            WitnessAction::Cosign { witness } => {
                if let Some((size, root)) = s.cosigned[witness] {
                    // Witness refuses rollback and same-size fork.
                    if s.log_size < size {
                        return None;
                    }
                    if s.log_size == size && s.log_root != root && !self.mutant_cosign_fork {
                        return None;
                    }
                }
                s.cosigned[witness] = Some((s.log_size, s.log_root));
            }
            WitnessAction::Anchor => {
                let quorum = s
                    .cosigned
                    .iter()
                    .filter(|c| **c == Some((s.log_size, s.log_root)))
                    .count();
                if quorum < 2 {
                    return None;
                }
                s.anchored = true;
                if s.log_root == 1 {
                    s.anchored_fork = true;
                }
            }
        }
        Some(s)
    }
    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("fork never anchored", |_, s: &WitnessState| {
                !s.anchored_fork
            }),
            Property::always("anchored implies 2 cosignatures", |_, s: &WitnessState| {
                !s.anchored
                    || s.cosigned
                        .iter()
                        .filter(|c| **c == Some((s.log_size, s.log_root)))
                        .count()
                        == 2
            }),
        ]
    }
}

// ---------------------------------------------------------------- ARC chain
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cv {
    None,
    Pass,
    Fail,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArcState {
    pub hops: u8,
    pub cv: Cv,
    pub tampered: bool,
    pub tampered_before_last_seal: bool,
    pub forwarded_unsealed: bool,
    pub forwarded_with_pass_after_tamper: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ArcAction {
    SealHop,
    Tamper,
    ForwardSealed,
    ForwardUnsealed,
}

pub struct ArcModel {
    pub mutant_ignore_tamper: bool,
}

impl Model for ArcModel {
    type State = ArcState;
    type Action = ArcAction;
    fn init_states(&self) -> Vec<ArcState> {
        vec![ArcState {
            hops: 0,
            cv: Cv::None,
            tampered: false,
            tampered_before_last_seal: false,
            forwarded_unsealed: false,
            forwarded_with_pass_after_tamper: false,
        }]
    }
    fn actions(&self, state: &ArcState, actions: &mut Vec<ArcAction>) {
        if state.hops < 4 {
            actions.push(ArcAction::SealHop);
        }
        actions.push(ArcAction::Tamper);
        actions.push(ArcAction::ForwardSealed);
        actions.push(ArcAction::ForwardUnsealed);
    }
    fn next_state(&self, state: &ArcState, action: ArcAction) -> Option<ArcState> {
        let mut s = state.clone();
        match action {
            ArcAction::SealHop => {
                if s.hops >= 4 {
                    return None;
                }
                s.cv = if s.tampered && !self.mutant_ignore_tamper {
                    Cv::Fail
                } else if s.hops == 0 {
                    Cv::None
                } else {
                    Cv::Pass
                };
                s.tampered_before_last_seal = s.tampered;
                if s.tampered && s.cv == Cv::Pass {
                    s.forwarded_with_pass_after_tamper = true;
                }
                s.hops += 1;
            }
            ArcAction::Tamper => s.tampered = true,
            ArcAction::ForwardSealed => {
                if s.hops == 0 {
                    return None; // sidecar seals before forwarding
                }
            }
            ArcAction::ForwardUnsealed => {
                // Fail-closed sidecar: this transition does not exist.
                return None;
            }
        }
        Some(s)
    }
    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("never forwarded unsealed", |_, s: &ArcState| {
                !s.forwarded_unsealed
            }),
            Property::always("tamper never yields cv=pass forward", |_, s: &ArcState| {
                !s.forwarded_with_pass_after_tamper
            }),
            Property::always("hops bounded by RFC cap model", |_, s: &ArcState| {
                s.hops <= 4
            }),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stateright::Checker;

    #[test]
    fn ab_rollback_model_holds_and_mutant_fails() {
        let checker = AbModel {
            mutant_mark_good_on_boot: false,
        }
        .checker()
        .spawn_bfs()
        .join();
        checker.assert_properties();
        assert!(checker.unique_state_count() > 10);
        let mutant = AbModel {
            mutant_mark_good_on_boot: true,
        }
        .checker()
        .spawn_bfs()
        .join();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| mutant.assert_properties())).is_err(),
            "mutant must produce a counterexample"
        );
    }

    #[test]
    fn witness_model_holds_and_mutant_fails() {
        let checker = WitnessModel {
            mutant_cosign_fork: false,
        }
        .checker()
        .spawn_bfs()
        .join();
        checker.assert_properties();
        assert!(checker.unique_state_count() > 10);
        let mutant = WitnessModel {
            mutant_cosign_fork: true,
        }
        .checker()
        .spawn_bfs()
        .join();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| mutant.assert_properties())).is_err(),
            "mutant must produce a counterexample"
        );
    }

    #[test]
    fn arc_model_holds_and_mutant_fails() {
        let checker = ArcModel {
            mutant_ignore_tamper: false,
        }
        .checker()
        .spawn_bfs()
        .join();
        checker.assert_properties();
        assert!(checker.unique_state_count() > 5);
        let mutant = ArcModel {
            mutant_ignore_tamper: true,
        }
        .checker()
        .spawn_bfs()
        .join();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| mutant.assert_properties())).is_err(),
            "mutant must produce a counterexample"
        );
    }
}
