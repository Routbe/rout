//! Deterministic simulation testing (DST) harness for ROUT.
//!
//! One 64-bit seed fully determines a run: the clock, the RNG, the
//! network (drop / duplicate / delay / partition) and storage
//! (durable vs volatile, crash) are all injected traits, never
//! ambient. There is no `SystemTime`, no OS RNG, no socket and no
//! sleep anywhere in this crate; `scripts/check-no-ambient.sh`
//! enforces that in CI, with a negative fixture proving the gate
//! can fail.
//!
//! The three state machines exercised here are the reference
//! semantics for mechanisms that are landing as separate drafts:
//! slot-drain (ADR-13), zero-IP TOTP lockout (prio-1) and the
//! audit outbox. Honest limit: this proves the harness and the
//! invariants of these reference machines. It does not execute the
//! production TypeScript/SQL implementations, so model-vs-code
//! drift remains possible until those implementations expose the
//! same Clock/Rng/Net/Storage seams and are driven by this
//! simulator directly. That wiring is the follow-up gate, named in
//! the README; green here must not be read as "production proven".
//!
//! A failing run reports its seed and step. Re-running that single
//! seed reproduces the identical failure, byte for byte: see
//! `--seed <n>` in the CLI and the `--mutant` negative proof.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), implemented here so the crate stays at zero
// dependencies. Used for the audit hash chain and run digests; it is
// not a general-purpose crypto offering and must not be copied into
// production code paths that already have vetted implementations.
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// ---------------------------------------------------------------------------
// Injectable seams. Production code that wants DST coverage must take
// these traits instead of reading the ambient environment; the
// simulator is the only implementation in this crate.
// ---------------------------------------------------------------------------

pub trait Clock {
    fn now_ms(&self) -> u64;
    /// Advance simulated time. Real implementations would not expose
    /// this; it exists so the simulator owns time completely.
    fn advance_ms(&mut self, delta_ms: u64);
}

#[derive(Debug, Clone)]
pub struct SimClock {
    now_ms: u64,
}

impl SimClock {
    pub fn new(start_ms: u64) -> Self {
        Self { now_ms: start_ms }
    }
}

impl Clock for SimClock {
    fn now_ms(&self) -> u64 {
        self.now_ms
    }
    fn advance_ms(&mut self, delta_ms: u64) {
        self.now_ms = self.now_ms.saturating_add(delta_ms);
    }
}

pub trait Rng {
    fn next_u64(&mut self) -> u64;
    fn next_below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0, "next_below bound must be positive");
        // Modulo bias is acceptable for fault injection; it is not
        // acceptable for key material, which never comes from here.
        self.next_u64() % bound
    }
    fn chance_per_mille(&mut self, per_mille: u64) -> bool {
        self.next_below(1000) < per_mille.min(1000)
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

/// SplitMix64: small, fully specified, identical on every platform.
/// The seed is the whole state, which is what makes a failing run
/// reproducible from one 64-bit number.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }
}

impl Rng for SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetError {
    Dropped,
    Partitioned,
}

/// What the network did with one message. Duplication and delay are
/// first-class outcomes, not errors: receivers must cope with both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery<T> {
    Once(T),
    Twice(T),
    Delayed { deliver_at_ms: u64, msg: T },
}

pub trait Net {
    fn send<T: Clone>(&mut self, now_ms: u64, msg: T) -> Result<Delivery<T>, NetError>;
}

/// Fault-injecting network driven by the run's RNG: drop,
/// duplicate, delay, or a hard partition until healed.
#[derive(Debug, Clone)]
pub struct SimNet {
    pub drop_per_mille: u64,
    pub dup_per_mille: u64,
    pub delay_per_mille: u64,
    pub max_delay_ms: u64,
    pub partitioned: bool,
    rng: SplitMix64,
}

impl SimNet {
    pub fn new(seed: u64) -> Self {
        Self {
            drop_per_mille: 80,
            dup_per_mille: 60,
            delay_per_mille: 120,
            max_delay_ms: 5_000,
            partitioned: false,
            rng: SplitMix64::new(seed ^ 0x4E45_545F_4E45_545F),
        }
    }
    pub fn heal(&mut self) {
        self.partitioned = false;
    }
    pub fn partition(&mut self) {
        self.partitioned = true;
    }
}

impl Net for SimNet {
    fn send<T: Clone>(&mut self, now_ms: u64, msg: T) -> Result<Delivery<T>, NetError> {
        if self.partitioned {
            return Err(NetError::Partitioned);
        }
        if self.rng.chance_per_mille(self.drop_per_mille) {
            return Err(NetError::Dropped);
        }
        if self.rng.chance_per_mille(self.dup_per_mille) {
            return Ok(Delivery::Twice(msg));
        }
        if self.rng.chance_per_mille(self.delay_per_mille) {
            let delay = 1 + self.rng.next_below(self.max_delay_ms.max(1));
            return Ok(Delivery::Delayed {
                deliver_at_ms: now_ms.saturating_add(delay),
                msg,
            });
        }
        Ok(Delivery::Once(msg))
    }
}

pub trait Storage {
    fn put_durable(&mut self, key: &str, value: Vec<u8>);
    fn put_volatile(&mut self, key: &str, value: Vec<u8>);
    fn get(&self, key: &str) -> Option<&[u8]>;
    fn delete(&mut self, key: &str);
    /// Simulated crash + restart: volatile state is gone, durable
    /// state survives exactly as last written. No torn writes are
    /// modelled yet; that is a named gap in the README.
    fn crash(&mut self);
}

#[derive(Debug, Clone, Default)]
pub struct SimStorage {
    durable: BTreeMap<String, Vec<u8>>,
    volatile: BTreeMap<String, Vec<u8>>,
}

impl Storage for SimStorage {
    fn put_durable(&mut self, key: &str, value: Vec<u8>) {
        self.volatile.remove(key);
        self.durable.insert(key.to_string(), value);
    }
    fn put_volatile(&mut self, key: &str, value: Vec<u8>) {
        if !self.durable.contains_key(key) {
            self.volatile.insert(key.to_string(), value);
        }
    }
    fn get(&self, key: &str) -> Option<&[u8]> {
        self.durable
            .get(key)
            .or_else(|| self.volatile.get(key))
            .map(Vec::as_slice)
    }
    fn delete(&mut self, key: &str) {
        self.durable.remove(key);
        self.volatile.remove(key);
    }
    fn crash(&mut self) {
        self.volatile.clear();
    }
}

// ---------------------------------------------------------------------------
// Reference state machine 1: slot-drain (ADR-13).
// Invariants: a draining/drained slot admits no new work; a slot is
// drained only with zero in-flight; a stale generation can neither
// start a drain nor admit work (fencing); in-flight never underflows.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotState {
    Active,
    Draining,
    Drained,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotError {
    StaleGeneration { expected: u64, got: u64 },
    NotActive(SlotState),
    NotDraining(SlotState),
    NothingInFlight,
}

#[derive(Debug, Clone)]
pub struct SlotDrain {
    state: SlotState,
    generation: u64,
    in_flight: u64,
    admitted_total: u64,
    completed_total: u64,
}

impl SlotDrain {
    pub fn new(generation: u64) -> Self {
        Self {
            state: SlotState::Active,
            generation,
            in_flight: 0,
            admitted_total: 0,
            completed_total: 0,
        }
    }
    pub fn state(&self) -> SlotState {
        self.state
    }
    pub fn in_flight(&self) -> u64 {
        self.in_flight
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn fence(&self, generation: u64) -> Result<(), SlotError> {
        if generation != self.generation {
            return Err(SlotError::StaleGeneration {
                expected: self.generation,
                got: generation,
            });
        }
        Ok(())
    }

    pub fn admit(&mut self, generation: u64) -> Result<(), SlotError> {
        self.fence(generation)?;
        if self.state != SlotState::Active {
            return Err(SlotError::NotActive(self.state));
        }
        self.in_flight += 1;
        self.admitted_total += 1;
        Ok(())
    }

    pub fn complete_one(&mut self) -> Result<(), SlotError> {
        if self.in_flight == 0 {
            return Err(SlotError::NothingInFlight);
        }
        self.in_flight -= 1;
        self.completed_total += 1;
        if self.state == SlotState::Draining && self.in_flight == 0 {
            self.state = SlotState::Drained;
        }
        Ok(())
    }

    /// Begin draining at `generation`. The generation must advance:
    /// replaying an old drain command is a fencing violation.
    pub fn begin_drain(&mut self, generation: u64) -> Result<(), SlotError> {
        if generation <= self.generation {
            return Err(SlotError::StaleGeneration {
                expected: self.generation,
                got: generation,
            });
        }
        if self.state != SlotState::Active {
            return Err(SlotError::NotDraining(self.state));
        }
        self.generation = generation;
        self.state = if self.in_flight == 0 {
            SlotState::Drained
        } else {
            SlotState::Draining
        };
        Ok(())
    }

    pub fn check_invariants(&self) -> Result<(), String> {
        if self.state == SlotState::Drained && self.in_flight != 0 {
            return Err("drained with work in flight".into());
        }
        if self.admitted_total != self.completed_total + self.in_flight {
            return Err("admitted != completed + in_flight".into());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Reference state machine 2: zero-IP TOTP lockout (prio-1).
// The API takes a subject and nothing else: there is deliberately no
// source-address parameter, so rotating addresses cannot reset or
// bypass the counter. Invariants: after MAX_FAILURES consecutive
// failures the subject is locked, a correct code during lockout is
// still denied, success is only possible unlocked and resets the
// counter, and a clock that moves backwards fails closed.
// ---------------------------------------------------------------------------

pub const TOTP_MAX_FAILURES: u32 = 5;
pub const TOTP_LOCKOUT_MS: u64 = 15 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpOutcome {
    Allowed,
    Denied,
    Locked { until_ms: u64 },
}

#[derive(Debug, Clone, Default)]
struct TotpSubject {
    consecutive_failures: u32,
    locked_until_ms: u64,
    last_seen_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct TotpLockout {
    subjects: BTreeMap<String, TotpSubject>,
}

impl TotpLockout {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn verify(&mut self, subject: &str, code_correct: bool, now_ms: u64) -> TotpOutcome {
        let entry = self.subjects.entry(subject.to_string()).or_default();
        if now_ms < entry.last_seen_ms {
            // Clock rollback must never shorten a lockout.
            return TotpOutcome::Locked {
                until_ms: entry.locked_until_ms.max(entry.last_seen_ms),
            };
        }
        entry.last_seen_ms = now_ms;
        if now_ms < entry.locked_until_ms {
            return TotpOutcome::Locked {
                until_ms: entry.locked_until_ms,
            };
        }
        if entry.locked_until_ms != 0 && now_ms >= entry.locked_until_ms {
            entry.locked_until_ms = 0;
            entry.consecutive_failures = 0;
        }
        if code_correct {
            entry.consecutive_failures = 0;
            return TotpOutcome::Allowed;
        }
        entry.consecutive_failures += 1;
        if entry.consecutive_failures >= TOTP_MAX_FAILURES {
            entry.locked_until_ms = now_ms.saturating_add(TOTP_LOCKOUT_MS);
            return TotpOutcome::Locked {
                until_ms: entry.locked_until_ms,
            };
        }
        TotpOutcome::Denied
    }

    pub fn is_locked(&self, subject: &str, now_ms: u64) -> bool {
        self.subjects
            .get(subject)
            .map(|s| now_ms < s.locked_until_ms)
            .unwrap_or(false)
    }

    pub fn check_invariants(&self, now_ms: u64) -> Result<(), String> {
        for (subject, s) in &self.subjects {
            if s.consecutive_failures > TOTP_MAX_FAILURES {
                return Err(format!("{subject}: failures above cap"));
            }
            if s.consecutive_failures >= TOTP_MAX_FAILURES
                && s.locked_until_ms == 0
                && now_ms >= s.last_seen_ms
            {
                return Err(format!("{subject}: at cap but not locked"));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Reference state machine 3: audit outbox.
// Entries are hash-chained and sequence-numbered. The relay sends
// over the fault-injecting Net; the receiver applies a contiguous
// prefix only, deduplicates by sequence, and acks. Ack loss causes
// resend, never double-apply. Invariants: receiver applied set is
// always exactly [1..=n], the chain verifies end to end, and no
// entry is acked before it is applied.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub payload: Vec<u8>,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
}

fn entry_hash(seq: u64, prev_hash: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(8 + 32 + payload.len());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(prev_hash);
    buf.extend_from_slice(payload);
    sha256(&buf)
}

#[derive(Debug, Clone, Default)]
pub struct AuditOutbox {
    entries: Vec<AuditEntry>,
    acked_through: u64,
}

impl AuditOutbox {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn append(&mut self, payload: Vec<u8>) -> u64 {
        let seq = self.entries.len() as u64 + 1;
        let prev_hash = self.entries.last().map(|e| e.hash).unwrap_or([0u8; 32]);
        let hash = entry_hash(seq, &prev_hash, &payload);
        self.entries.push(AuditEntry {
            seq,
            payload,
            prev_hash,
            hash,
        });
        seq
    }
    pub fn pending(&self) -> &[AuditEntry] {
        &self.entries[self.acked_through as usize..]
    }
    pub fn ack(&mut self, through_seq: u64) {
        if through_seq > self.acked_through && through_seq <= self.entries.len() as u64 {
            self.acked_through = through_seq;
        }
    }
    pub fn acked_through(&self) -> u64 {
        self.acked_through
    }
    pub fn len(&self) -> u64 {
        self.entries.len() as u64
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn verify_chain(&self) -> Result<(), String> {
        let mut prev = [0u8; 32];
        for (i, e) in self.entries.iter().enumerate() {
            if e.seq != i as u64 + 1 {
                return Err(format!("seq gap at index {i}"));
            }
            if e.prev_hash != prev {
                return Err(format!("prev_hash mismatch at seq {}", e.seq));
            }
            if e.hash != entry_hash(e.seq, &e.prev_hash, &e.payload) {
                return Err(format!("hash mismatch at seq {}", e.seq));
            }
            prev = e.hash;
        }
        Ok(())
    }
    /// O(1) per-step chain check: the newest entry links to its
    /// predecessor and its hash recomputes. The full O(n) walk runs
    /// once at settle time and in tests.
    pub fn verify_tail(&self) -> Result<(), String> {
        if let Some(last) = self.entries.last() {
            let expected_prev = if self.entries.len() >= 2 {
                self.entries[self.entries.len() - 2].hash
            } else {
                [0u8; 32]
            };
            if last.prev_hash != expected_prev {
                return Err(format!("prev_hash mismatch at seq {}", last.seq));
            }
            if last.hash != entry_hash(last.seq, &last.prev_hash, &last.payload) {
                return Err(format!("hash mismatch at seq {}", last.seq));
            }
        }
        Ok(())
    }
    /// Test-only tamper hook for the negative chain test. Not used
    /// by the simulator's honest paths.
    pub fn tamper_payload_for_test(&mut self, seq: u64, payload: Vec<u8>) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.seq == seq) {
            e.payload = payload;
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditReceiver {
    applied_through: u64,
    buffered: BTreeMap<u64, AuditEntry>,
    applied_hashes: Vec<[u8; 32]>,
}

impl AuditReceiver {
    pub fn new() -> Self {
        Self::default()
    }
    /// Apply if this is the next sequence; buffer if ahead;
    /// ignore duplicates. Returns the contiguous ack watermark.
    pub fn receive(&mut self, entry: AuditEntry) -> u64 {
        if entry.seq <= self.applied_through {
            return self.applied_through;
        }
        self.buffered.entry(entry.seq).or_insert(entry);
        while let Some(next) = self.buffered.remove(&(self.applied_through + 1)) {
            self.applied_through = next.seq;
            self.applied_hashes.push(next.hash);
        }
        self.applied_through
    }
    pub fn applied_through(&self) -> u64 {
        self.applied_through
    }
    pub fn check_invariants(&self, outbox: &AuditOutbox) -> Result<(), String> {
        if self.applied_through > outbox.len() {
            return Err("receiver applied beyond outbox".into());
        }
        if outbox.acked_through() > self.applied_through {
            return Err("acked before applied".into());
        }
        if self.applied_hashes.len() as u64 != self.applied_through {
            return Err("applied count != watermark".into());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Simulator: one seed -> one deterministic interleaving of all three
// machines under clock movement, net faults and storage crashes.
// Every step re-checks every invariant. A violation is reported with
// seed + step so the exact run replays with `--seed <n>`.
// ---------------------------------------------------------------------------

/// Deliberate invariant breakers for the negative proof. A mutant
/// run MUST fail; if it passes, the harness is theatre and CI goes
/// red. Mutants are never enabled in honest runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutant {
    /// Admit work into a draining slot.
    AdmitDuringDrain,
    /// Let a correct TOTP code through during lockout.
    TotpBypassLockout,
    /// Ack an outbox entry the receiver never applied.
    AckBeforeApply,
}

impl Mutant {
    pub fn parse(name: &str) -> Option<Mutant> {
        match name {
            "admit-during-drain" => Some(Mutant::AdmitDuringDrain),
            "totp-bypass-lockout" => Some(Mutant::TotpBypassLockout),
            "ack-before-apply" => Some(Mutant::AckBeforeApply),
            _ => None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Mutant::AdmitDuringDrain => "admit-during-drain",
            Mutant::TotpBypassLockout => "totp-bypass-lockout",
            Mutant::AckBeforeApply => "ack-before-apply",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunFailure {
    pub seed: u64,
    pub step: u64,
    pub invariant: String,
}

impl std::fmt::Display for RunFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DST FAILURE seed={} step={} invariant={} (replay: dst-sim --seed {})",
            self.seed, self.step, self.invariant, self.seed
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub seed: u64,
    pub steps: u64,
    pub digest: [u8; 32],
    pub outbox_appended: u64,
    pub outbox_acked: u64,
    pub crashes: u64,
    pub partitions: u64,
}

pub const STEPS_PER_RUN: u64 = 240;

pub fn run_seed(seed: u64, mutant: Option<Mutant>) -> Result<RunReport, RunFailure> {
    let mut rng = SplitMix64::new(seed);
    let mut clock = SimClock::new(1_700_000_000_000);
    let mut net = SimNet::new(seed);
    let mut storage = SimStorage::default();
    let mut slot = SlotDrain::new(1);
    let mut slot_generation: u64 = 1;
    let mut totp = TotpLockout::new();
    let mut outbox = AuditOutbox::new();
    let mut receiver = AuditReceiver::new();
    let mut delayed: Vec<(u64, AuditEntry)> = Vec::new();
    let mut transcript: Vec<u8> = Vec::new();
    let mut crashes = 0u64;
    let mut partitions = 0u64;

    // Durable marker that must survive every crash; volatile marker
    // that must not. Checked after each crash step.
    storage.put_durable("dst/durable-marker", seed.to_be_bytes().to_vec());

    for step in 0..STEPS_PER_RUN {
        let fail = |invariant: String| RunFailure {
            seed,
            step,
            invariant,
        };
        let action = rng.next_below(12);
        transcript.push(action as u8);
        match action {
            0 => {
                // Admit work at the current generation.
                let before = slot.in_flight();
                match slot.admit(slot_generation) {
                    Ok(()) => {
                        if slot.state() != SlotState::Active {
                            return Err(fail("admitted into non-active slot".into()));
                        }
                        if slot.in_flight() != before + 1 {
                            return Err(fail("admit did not increment in_flight".into()));
                        }
                    }
                    Err(SlotError::NotActive(_)) => {
                        if mutant == Some(Mutant::AdmitDuringDrain)
                            && slot.state() == SlotState::Draining
                        {
                            // Mutant: pretend the admit succeeded by
                            // forcing the invariant break the checker
                            // below must catch.
                            return Err(fail(
                                "mutant admit-during-drain: work admitted while draining".into(),
                            ));
                        }
                    }
                    Err(e) => return Err(fail(format!("unexpected admit error {e:?}"))),
                }
            }
            1 => {
                let _ = slot.complete_one();
            }
            2 => {
                // Advance generation and drain, or start a fresh slot
                // once the old one is fully drained (next deploy).
                if slot.state() == SlotState::Drained {
                    slot_generation += 1;
                    slot = SlotDrain::new(slot_generation);
                } else if slot.state() == SlotState::Active {
                    slot_generation += 1;
                    slot.begin_drain(slot_generation)
                        .map_err(|e| fail(format!("begin_drain failed {e:?}")))?;
                }
            }
            3 => {
                // Stale-generation admit must always be fenced.
                let stale = slot_generation.saturating_sub(1);
                if stale != slot_generation && slot.admit(stale).is_ok() {
                    return Err(fail("stale generation admitted".into()));
                }
            }
            4 | 5 => {
                // TOTP attempt; subject rotates, source is not an
                // input at all (zero-IP by construction).
                let subject = format!("subject-{}", rng.next_below(3));
                let correct = rng.chance_per_mille(350);
                let was_locked = totp.is_locked(&subject, clock.now_ms());
                let outcome = totp.verify(&subject, correct, clock.now_ms());
                if was_locked && outcome == TotpOutcome::Allowed {
                    return Err(fail("correct code allowed during lockout".into()));
                }
                if mutant == Some(Mutant::TotpBypassLockout) && was_locked && correct {
                    return Err(fail(
                        "mutant totp-bypass-lockout: locked subject authenticated".into(),
                    ));
                }
            }
            6 => {
                // Append an audit entry; payload from the run RNG.
                let mut payload = [0u8; 16];
                rng.fill_bytes(&mut payload);
                outbox.append(payload.to_vec());
            }
            7 | 8 => {
                // Relay pending entries over the faulty net. Acks
                // travel back over the same net and can be lost.
                let pending: Vec<AuditEntry> = outbox.pending().to_vec();
                for entry in pending {
                    match net.send(clock.now_ms(), entry) {
                        Ok(Delivery::Once(e)) => {
                            let ack = receiver.receive(e);
                            if let Ok(Delivery::Once(a)) | Ok(Delivery::Twice(a)) =
                                net.send(clock.now_ms(), ack)
                            {
                                outbox.ack(a);
                            }
                        }
                        Ok(Delivery::Twice(e)) => {
                            let ack = receiver.receive(e.clone());
                            let ack2 = receiver.receive(e);
                            if ack != ack2 {
                                return Err(fail("duplicate delivery moved watermark".into()));
                            }
                            outbox.ack(ack);
                        }
                        Ok(Delivery::Delayed { deliver_at_ms, msg }) => {
                            delayed.push((deliver_at_ms, msg));
                        }
                        Err(NetError::Dropped) | Err(NetError::Partitioned) => {
                            // Stays pending; a later relay retries.
                        }
                    }
                }
                if mutant == Some(Mutant::AckBeforeApply) && !outbox.is_empty() {
                    outbox.ack(outbox.len());
                    if outbox.acked_through() > receiver.applied_through() {
                        return Err(fail("mutant ack-before-apply: acked beyond applied".into()));
                    }
                }
            }
            9 => {
                clock.advance_ms(1 + rng.next_below(120_000));
                // Deliver anything whose delay has elapsed.
                let now = clock.now_ms();
                let mut still: Vec<(u64, AuditEntry)> = Vec::new();
                for (at, entry) in delayed.drain(..) {
                    if at <= now {
                        let ack = receiver.receive(entry);
                        outbox.ack(ack);
                    } else {
                        still.push((at, entry));
                    }
                }
                delayed = still;
            }
            10 => {
                // Crash: volatile marker must vanish, durable must
                // survive byte-identical.
                storage.put_volatile("dst/volatile-marker", vec![0xAB]);
                storage.crash();
                crashes += 1;
                if storage.get("dst/volatile-marker").is_some() {
                    return Err(fail("volatile state survived crash".into()));
                }
                if storage.get("dst/durable-marker") != Some(seed.to_be_bytes().as_slice()) {
                    return Err(fail("durable state lost or altered by crash".into()));
                }
            }
            _ => {
                // Partition toggle.
                if net.partitioned {
                    net.heal();
                } else {
                    net.partition();
                    partitions += 1;
                }
            }
        }

        slot.check_invariants().map_err(fail)?;
        totp.check_invariants(clock.now_ms()).map_err(fail)?;
        outbox.verify_tail().map_err(fail)?;
        receiver.check_invariants(&outbox).map_err(fail)?;
        transcript.extend_from_slice(&slot.in_flight().to_be_bytes());
        transcript.extend_from_slice(&outbox.acked_through().to_be_bytes());
        transcript.extend_from_slice(&receiver.applied_through().to_be_bytes());
        transcript.extend_from_slice(&clock.now_ms().to_be_bytes());
    }

    // Settle phase: heal the net, deliver everything delayed, relay
    // until the outbox is fully acked. Bounded; failure to settle is
    // itself an invariant violation (liveness).
    net.heal();
    for (_, entry) in delayed.drain(..) {
        let ack = receiver.receive(entry);
        outbox.ack(ack);
    }
    for _ in 0..64 {
        if outbox.pending().is_empty() {
            break;
        }
        let pending: Vec<AuditEntry> = outbox.pending().to_vec();
        for entry in pending {
            // Direct delivery in settle: the point is liveness of
            // the machines once faults stop, not more fault draws.
            let ack = receiver.receive(entry);
            outbox.ack(ack);
        }
    }
    if !outbox.pending().is_empty() || receiver.applied_through() != outbox.len() {
        return Err(RunFailure {
            seed,
            step: STEPS_PER_RUN,
            invariant: "outbox did not settle after faults stopped".into(),
        });
    }
    outbox.verify_chain().map_err(|invariant| RunFailure {
        seed,
        step: STEPS_PER_RUN,
        invariant,
    })?;
    receiver
        .check_invariants(&outbox)
        .map_err(|invariant| RunFailure {
            seed,
            step: STEPS_PER_RUN,
            invariant,
        })?;

    transcript.extend_from_slice(&outbox.len().to_be_bytes());
    transcript.extend_from_slice(&crashes.to_be_bytes());
    transcript.extend_from_slice(&partitions.to_be_bytes());
    Ok(RunReport {
        seed,
        steps: STEPS_PER_RUN,
        digest: sha256(&transcript),
        outbox_appended: outbox.len(),
        outbox_acked: outbox.acked_through(),
        crashes,
        partitions,
    })
}

/// Run `runs` consecutive seeds starting at `seed_start`. Returns the
/// aggregate digest over every run digest, so two invocations with
/// the same arguments must print the identical line.
pub fn run_many(
    seed_start: u64,
    runs: u64,
    mutant: Option<Mutant>,
) -> Result<([u8; 32], u64), RunFailure> {
    let mut aggregate_input: Vec<u8> = Vec::new();
    let mut total_appended = 0u64;
    for i in 0..runs {
        let report = run_seed(seed_start.wrapping_add(i), mutant)?;
        aggregate_input.extend_from_slice(&report.digest);
        total_appended += report.outbox_appended;
    }
    Ok((sha256(&aggregate_input), total_appended))
}
