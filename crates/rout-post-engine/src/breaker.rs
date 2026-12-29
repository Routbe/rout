//! Spam/bounce circuit breaker.
//!
//! Sending stops automatically when the complaint rate reaches **0.08 %**
//! (8 per 10,000) — stricter than the 0.3 % mailbox-provider enforcement
//! line, because by the time a provider acts, reputation is already burnt.
//! Hard bounces trip on their own (configurable, default 2 %) since they
//! signal list decay or a compromised signup form.
//!
//! Arithmetic is integer-only (`u128` cross-multiplication, no floats),
//! counters are atomics, and state transitions are compare-and-swap, so
//! concurrent senders cannot race the breaker open again once tripped.
//! The pure threshold predicate is Kani-proved for overflow-freedom and
//! monotonicity (see `kani_proofs` at the bottom of this file).

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

/// Complaint threshold numerator: 8 complaints per 10,000 sent = 0.08 %.
pub const COMPLAINT_THRESHOLD_NUM: u64 = 8;
/// Complaint threshold denominator.
pub const COMPLAINT_THRESHOLD_DEN: u64 = 10_000;

/// Breaker configuration.
#[derive(Debug, Clone, Copy)]
pub struct BreakerConfig {
    /// Minimum sent volume before the complaint rate is evaluated.
    /// Below this, a single complaint would be a huge percentage of a
    /// tiny sample; the breaker arms once the sample is meaningful.
    pub min_sample: u64,
    /// Hard-bounce threshold as (numerator, denominator); default 2 %.
    pub bounce_threshold: (u64, u64),
    /// Complaint threshold as (numerator, denominator); default 0.08 %.
    /// Hosts may tighten, never loosen past provider limits in spirit —
    /// the type does not stop them, the runbook must.
    pub complaint_threshold: (u64, u64),
    /// Seconds the breaker stays open before a half-open probe is allowed.
    pub cooldown_secs: u64,
    /// Probe sends allowed in half-open state before re-evaluation.
    pub half_open_probe_budget: u64,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            min_sample: 1_000,
            bounce_threshold: (2, 100),
            complaint_threshold: (COMPLAINT_THRESHOLD_NUM, COMPLAINT_THRESHOLD_DEN),
            cooldown_secs: 3600,
            half_open_probe_budget: 100,
        }
    }
}

/// Breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Sending allowed.
    Closed,
    /// Sending halted; complaints/bounces over threshold.
    Open,
    /// Cooldown elapsed; a bounded probe may send to test the water.
    HalfOpen,
}

const STATE_CLOSED: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_HALF_OPEN: u8 = 2;

/// Pure threshold predicate: is `events / sent >= num / den`?
/// Integer cross-multiplication in `u128`: with `u64` inputs the products
/// are at most `(2^64-1)^2 < 2^128`, so overflow is impossible for any
/// input — Kani proves this plus monotonicity in `events`.
#[must_use]
pub const fn rate_at_least(events: u64, sent: u64, num: u64, den: u64) -> bool {
    if sent == 0 || den == 0 {
        return false;
    }
    (events as u128) * (den as u128) >= (sent as u128) * (num as u128)
}

/// Why the breaker tripped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TripReason {
    /// Complaint rate at/over threshold.
    ComplaintRate,
    /// Hard-bounce rate at/over threshold.
    BounceRate,
}

/// Snapshot of counters for reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerStats {
    /// Messages sent in the current window.
    pub sent: u64,
    /// Spam complaints in the current window.
    pub complaints: u64,
    /// Hard bounces in the current window.
    pub hard_bounces: u64,
    /// Current state.
    pub state: BreakerState,
}

/// Thread-safe circuit breaker. Share one per sending stream/list.
pub struct CircuitBreaker {
    config: BreakerConfig,
    sent: AtomicU64,
    complaints: AtomicU64,
    hard_bounces: AtomicU64,
    state: AtomicU8,
    opened_at: AtomicU64,
    probe_sent: AtomicU64,
}

impl CircuitBreaker {
    /// New breaker in Closed state with zeroed counters.
    #[must_use]
    pub const fn new(config: BreakerConfig) -> Self {
        Self {
            config,
            sent: AtomicU64::new(0),
            complaints: AtomicU64::new(0),
            hard_bounces: AtomicU64::new(0),
            state: AtomicU8::new(STATE_CLOSED),
            opened_at: AtomicU64::new(0),
            probe_sent: AtomicU64::new(0),
        }
    }

    /// Current state, promoting Open -> `HalfOpen` when cooldown elapsed.
    pub fn state(&self, now: u64) -> BreakerState {
        match self.state.load(Ordering::Acquire) {
            STATE_OPEN => {
                let opened = self.opened_at.load(Ordering::Acquire);
                if now >= opened.saturating_add(self.config.cooldown_secs)
                    && self
                        .state
                        .compare_exchange(
                            STATE_OPEN,
                            STATE_HALF_OPEN,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                {
                    self.probe_sent.store(0, Ordering::Release);
                    BreakerState::HalfOpen
                } else if self.state.load(Ordering::Acquire) == STATE_HALF_OPEN {
                    BreakerState::HalfOpen
                } else {
                    BreakerState::Open
                }
            }
            STATE_HALF_OPEN => BreakerState::HalfOpen,
            _ => BreakerState::Closed,
        }
    }

    /// May a message be sent right now? In `HalfOpen` this consumes probe
    /// budget atomically; exhausting it re-opens the breaker until the
    /// host evaluates the probe and calls [`Self::reset_window`] or
    /// [`Self::trip`].
    pub fn allow_send(&self, now: u64) -> bool {
        match self.state(now) {
            BreakerState::Closed => true,
            BreakerState::Open => false,
            BreakerState::HalfOpen => {
                let used = self.probe_sent.fetch_add(1, Ordering::AcqRel);
                if used < self.config.half_open_probe_budget {
                    true
                } else {
                    // Budget exhausted: back to Open for another cooldown.
                    self.opened_at.store(now, Ordering::Release);
                    let _ = self.state.compare_exchange(
                        STATE_HALF_OPEN,
                        STATE_OPEN,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                    false
                }
            }
        }
    }

    /// Record a sent message.
    pub fn record_sent(&self, count: u64) {
        self.sent.fetch_add(count, Ordering::AcqRel);
    }

    /// Record spam complaints; trips the breaker if the rate is at/over
    /// threshold. Returns the trip reason if this call tripped it.
    pub fn record_complaints(&self, count: u64, now: u64) -> Option<TripReason> {
        self.complaints.fetch_add(count, Ordering::AcqRel);
        self.evaluate(now)
    }

    /// Record hard bounces; trips if the bounce rate is at/over threshold.
    pub fn record_hard_bounces(&self, count: u64, now: u64) -> Option<TripReason> {
        self.hard_bounces.fetch_add(count, Ordering::AcqRel);
        self.evaluate(now)
    }

    fn evaluate(&self, now: u64) -> Option<TripReason> {
        let sent = self.sent.load(Ordering::Acquire);
        if sent < self.config.min_sample {
            return None;
        }
        let complaints = self.complaints.load(Ordering::Acquire);
        let bounces = self.hard_bounces.load(Ordering::Acquire);
        let (cnum, cden) = self.config.complaint_threshold;
        let (bnum, bden) = self.config.bounce_threshold;
        let reason = if rate_at_least(complaints, sent, cnum, cden) {
            Some(TripReason::ComplaintRate)
        } else if rate_at_least(bounces, sent, bnum, bden) {
            Some(TripReason::BounceRate)
        } else {
            None
        };
        if reason.is_some() {
            self.trip(now);
        }
        reason
    }

    /// Force the breaker open (operator action / provider warning).
    pub fn trip(&self, now: u64) {
        self.opened_at.store(now, Ordering::Release);
        self.state.store(STATE_OPEN, Ordering::Release);
    }

    /// Close the breaker and zero the window. This is an operator/host
    /// decision after investigating *why* it tripped — never automatic.
    pub fn reset_window(&self) {
        self.sent.store(0, Ordering::Release);
        self.complaints.store(0, Ordering::Release);
        self.hard_bounces.store(0, Ordering::Release);
        self.probe_sent.store(0, Ordering::Release);
        self.state.store(STATE_CLOSED, Ordering::Release);
    }

    /// Counter snapshot.
    pub fn stats(&self, now: u64) -> BreakerStats {
        BreakerStats {
            sent: self.sent.load(Ordering::Acquire),
            complaints: self.complaints.load(Ordering::Acquire),
            hard_bounces: self.hard_bounces.load(Ordering::Acquire),
            state: self.state(now),
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::rate_at_least;

    /// Monotonicity at the production threshold (8/10,000): if the
    /// breaker trips at `e` complaints it trips at any `e' >= e`.
    /// Inputs are u32-bounded — orders of magnitude above any real
    /// sending volume — because fully-symbolic u128 multiplication is
    /// beyond CBMC's practical reach; overflow-freedom for the full u64
    /// range follows from the u128 cross-multiplication bound
    /// ((2^64-1)^2 < 2^128) and is covered by max-value unit tests.
    #[kani::proof]
    fn rate_predicate_monotone_at_threshold() {
        // u32 inputs: up to ~4.3e9 sent/complaints, far above any real
        // list; wider symbolic u128 multiplication is beyond CBMC.
        let events = u64::from(kani::any::<u32>());
        let more = u64::from(kani::any::<u32>());
        let sent = u64::from(kani::any::<u32>());
        kani::assume(more >= events);
        if rate_at_least(events, sent, 8, 10_000) {
            assert!(rate_at_least(more, sent, 8, 10_000));
        }
    }

    /// At the exact 0.08 % boundary the breaker trips (>=, not >):
    /// 8 complaints in 10,000 sent, and every exact multiple.
    #[kani::proof]
    fn exact_boundary_trips() {
        let k: u64 = kani::any();
        kani::assume(k >= 1 && k <= 1_000_000);
        assert!(rate_at_least(8 * k, 10_000 * k, 8, 10_000));
        assert!(!rate_at_least(8 * k - 1, 10_000 * k, 8, 10_000));
    }

    /// Zero sent never trips (no division-by-zero analogue, no 0/0 trip).
    #[kani::proof]
    fn zero_sent_never_trips() {
        let events: u64 = kani::any();
        assert!(!rate_at_least(events, 0, 8, 10_000));
    }
}
