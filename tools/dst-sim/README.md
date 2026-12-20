# dst-sim — deterministic simulation testing

Track G prototype, F0-safe: this crate is not wired into production,
opens no socket, reads no clock and no environment. It exists so
ROUT's state machines can be exercised under fault injection with
exact reproducibility.

## What it proves

- One 64-bit seed fully determines a run. `Clock`, `Rng`, `Net`
  (drop / duplicate / delay / partition) and `Storage`
  (durable vs volatile, crash) are injected traits; the simulator
  owns time, randomness, the network and storage completely.
- Three reference state machines run interleaved for 240 steps per
  seed, with every invariant re-checked after every step:
  - **slot-drain** (ADR-13): no admission while draining/drained,
    drained only at zero in-flight, stale generations fenced.
  - **zero-IP TOTP lockout** (prio-1): the API takes a subject and
    nothing else — there is no source-address input to rotate.
    Correct code during lockout is denied; clock rollback fails
    closed.
  - **audit outbox**: hash-chained, sequence-numbered entries over
    the faulty net; receiver applies a contiguous prefix,
    deduplicates, ack loss causes resend, never double-apply;
    after faults stop the outbox must settle (liveness).
- A failing run prints `seed` + `step` + invariant and replays
  exactly with `dst-sim --seed <n>`.
- Negative proof: `--mutant admit-during-drain|totp-bypass-lockout|ack-before-apply`
  injects the forbidden outcome at the seam; the harness must
  detect it and report a replayable seed. CI requires all three
  mutants to fail, replays each failing seed, and uploads the
  fail-seed artefact. A mutant that passes turns CI red — that is
  the anti-theatre gate.
- Ambient-access gate: `scripts/check-no-ambient.sh` rejects direct
  wall-clock/OS-RNG/socket/sleep usage in `src/`; CI also requires
  the gate to fail on `tests/fixtures/ambient.rs`.

## Run it

```sh
cargo run --release -- --runs 10000            # seeds 0..10000
cargo run --release -- --seed-start 1000000 --runs 10000
cargo run --release -- --seed 42               # replay one seed
cargo run --release -- --runs 1000 --mutant totp-bypass-lockout  # must fail
cargo test --release
```

Same arguments produce the identical summary line, including the
aggregate digest, on any machine. CI runs the 10,000-run sweep
twice and diffs the lines.

## Honest limits

- This proves the harness and the invariants of the reference
  machines in this crate. It does **not** execute the production
  TypeScript/SQL implementations of slot-drain, TOTP lockout or
  the audit outbox, so model-vs-code drift is still possible.
  Follow-up gate: those implementations expose the same
  Clock/Rng/Net/Storage seams and are driven by this simulator
  directly; only then does a green sweep say something about
  production behaviour.
- Mutants inject the forbidden outcome at the checker seam; they
  are fault injection proving detection + seed replay, not code
  mutations of the machines themselves.
- Storage models crash as "volatile lost, durable intact". Torn
  writes, fsync ordering and partial-sector corruption are not
  modelled yet.
- The RNG (SplitMix64) and the local SHA-256 exist for
  determinism at zero dependencies. Neither is a production
  crypto offering.
- Nightly seed sweeps beyond CI's fixed 10,000 (rotating seed
  ranges, fail-seed artefact retention) are a follow-up decision,
  not silently enabled here.
