# Track B — ProVerif + TLA trace-validation fuzz (Draft, isolated)

Attribution: ROUT / Delplanche. `hardware_claim=false` (tier 0,
cross-domain-genesis-v0). Freeze: no live target, no credential,
0 merges/deploys; this directory + one path-filtered workflow only.

## 1. ProVerif (`proverif/`)

- `hybrid-envelope.pv` — one-way envelope to a signed one-time prekey
  bundle; sender encapsulates to **both** X25519 and ML-KEM-768
  prekeys, `K = KDF(ss_x, ss_m, transcript)` (private combiner, both
  legs mandatory), AEAD with transcript as associated data, sender
  signature over `h(transcript, ciphertext)`. Queries: secrecy +
  forward secrecy (phase 1 leaks both long-term identity keys),
  secrecy with the X25519 leg leaked (quantum/classical break),
  secrecy with the ML-KEM leg leaked, sender authentication
  correspondence, reachability.
- `policy-v2-ratchet.pv` — ROUT-POLICY-V2 acceptance core: checkpoint
  log binding (exactly the scheduled variant per epoch) + 2-of-3
  cross-domain quorum over `(epoch, tier, variant, pin)`, verifier
  instantiated per scheduled ratchet step (epoch1/tier0 … epoch4/tier2).
  Queries: accepted ⇒ log-bound, accepted ⇒ quorum-signed, reachability.
- 5 mutants, each must be reported **false** or the proof is vacuous:
  classical-only combiner + leaked `ss_x`; no sender signature;
  static prekeys + phase-1 compromise (no FS); policy without log
  binding (split-view); single-domain policy acceptance with that
  domain compromised (Zero-Muse-Key control).
- `run-proverif.sh` is fail-closed both ways (main all-true with exact
  minimum counts, mutants all-false, `cannot be proved` = failure).

Honest limits: X25519 DH is abstracted as a KEM (no DH algebra,
small-order or contributory behaviour); ML-KEM-768 is an ideal
IND-CCA KEM; signatures/AEAD ideal; envelope replay is excluded by
the POLICY-V2 monotone store (TLA), not by ProVerif. Symbolic proof
of the design, not of any implementation.

## 2. Randomized TLA trace fuzz (`src/`, `formal/`)

Scales the #392 trace validation (3 traces) to **400 randomized
traces** (seeds 1000000…1000399, deterministic xorshift64*). Each
trace: random invalid genesis attempts (≥2 shares in one domain,
tier-0 hardware claim, missing share), valid genesis, then per epoch
4–17 adversarial actions (fork variant, downgrade, replay/future
epoch, expired, attacker pin 11, single-vendor pin 10, missing HW
attestation, weak quorum, missing activate legs, tier skip, random
log appends, random TUF rotations, drops, restarts) with forced
honest progress to epoch 4 / tier 2. Rust asserts the safety
invariants after every step and that rejects never mutate persistent
state; TLC then replays every trace against `TraceValidation.tla`
(exact snapshot fidelity + ZeroMuseKey, Tier0NoHardwareClaim,
NoSplitView, NoDowngrade, NoRollback, Pinning, TraceConsumed).
4 mutant traces must FAIL on a named invariant.
`formal/run-fuzz-tlc.sh` runs TLC per trace in parallel (`JOBS`),
checks trace distinctness via manifest fingerprints, and is
fail-closed on any missing/extra verdict.

Run locally:

```sh
cargo test --locked
cargo build --locked --release
TLA_JAR=/path/tla2tools.jar JAVA=java FUZZ_COUNT=400 JOBS=4 \
  bash formal/run-fuzz-tlc.sh
PROVERIF=proverif bash proverif/run-proverif.sh
```
