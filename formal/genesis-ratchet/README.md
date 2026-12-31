# formal/genesis-ratchet — Genesis ratchet + ROUT-POLICY-V2 (TLA+)

Model-checks the one-way Genesis ratchet and the ROUT-POLICY-V2 monotone
epoch / key-pinning store as one state machine (`GenesisRatchet.tla`),
with TLC in CI (`.github/workflows/tla-genesis-ratchet.yml`, same pinned
tla2tools v1.7.4 / SHA-256 as `tla-recovery-v4.yml`).

## What is modelled

- **Tiers.** Epoch 1 = cross-domain genesis v0 (2-of-3, three legs in
  three distinct failure domains, no domain holds >= 2 shares,
  `assurance_tier=cross-domain-genesis-v0`, no hardware claim);
  epoch 2 = hardware v1 (hardware-2of3 attestation required);
  epoch 3 = multi-vendor v2 (>= 2 distinct vendors, single-vendor key
  set refused); epoch 4 = tier-2 key rotation (new pinned key set).
- **ROUT-POLICY-V2 store.** Monotone `policy_epoch` (exact re-delivery
  is idempotent, anything else at or below the accepted epoch is
  rollback), prev-anchor/checkpoint binding (accepted history is a
  prefix of the append-only log), hybrid AND signatures abstracted as a
  2-of-3 quorum of the authorizing pinned key set, fixed algorithm pair
  (a V1/single-signature downgrade is unparseable, not a proposal).
- **Adversary/environment.** Exactly 1 of 3 signer slots compromised
  (signs anything, double-signs both contents of an epoch); honest
  signers single-sign per epoch and only sign policy-conforming content.
  Network delay/drop/replay (one in-flight slot per verifier, re-fetch
  from the log), verifier restart (volatile state lost, persistent
  epoch/tier/pin/history survive, clock may return offset), clock drift
  bounded by `Drift`, expiry judged on the local clock, fail-closed.
- **Adversary content shapes** (variant 1 per epoch): fork content,
  downgrade, single-vendor set, attacker key set (self-signed quorum),
  missing hardware attestation. `AttackMode` selects fork-only (main /
  live models) or all shapes (faults model / mutants).

## Key finding the model makes explicit

2-of-3 with 1 Byzantine signer does **not** by itself prevent
equivocation: {compromised, honest A} can quorum-sign content X while
{compromised, honest B} quorum-signs content Y for the same epoch.
Split-view freedom rests on the linearizable append-only checkpoint log
(C2SP-style witness checkpoint + consistency proof): accept only logged
content, append only at tip+1, accepted history is a log prefix. The
`NoLogUniqueness` mutant removes exactly that and TLC finds the split
view — the log is load-bearing, not decoration.

## Invariants / properties checked

No downgrade (tier latch, hardware attestation, vendor/domain
diversity), no rollback (`EpochNeverDecreases`, `TierNeverDecreases`,
`TipNeverDecreases`), no split view (`NoSplitView`, `CheckpointPrefix`,
`LogUniqueness`), key pinning (`PinnedKeySetAuthorized`, `QuorumHonest`
— every accepted epoch was approved by at least one honest signer,
`PinMatchesEpoch`), no expired accept under drift (`NoExpiredAccept`),
no deadlock, and liveness `RatchetCompletes` (every verifier reaches
tier 2 at the final epoch under weak fairness on honest signing, log
append, acceptable delivery, restart-up and time).

Catch-up: a verifier may accept epoch `e > accepted+1` directly from
the log, but never across more than one tier step. A verifier offline
across a tier boundary past expiry therefore fails closed instead of
skipping the attestation epoch — a deliberate liveness limit, checked
as safety-only in the faults model.

## Models, mutants, witnesses

| Model | Bounds | Checks |
|---|---|---|
| `GenesisRatchet.cfg` | 2 verifiers, epochs 1..4, fork adversary (epochs 1-2), restart/drop/replay, at most 1 verifier down | safety |
| `GenesisRatchet_faults.cfg` | 1 verifier, epochs 1..3, all adversary shapes, drift ±1, short validity | safety incl. expiry |
| `GenesisRatchet_live.cfg` | 2 verifiers, epochs 1..4, compromised signer + delay/drop/replay/restart, fairness | safety + liveness |
| `mutants/*.cfg` (7) | one protection off, small bounds | must break the named property |
| witnesses `W_*` (12) | main/faults bounds, DFS | must be reached |

Mutants: `NoRatchet`, `NoEpochMonotone`, `NoLogUniqueness`, `NoPinning`,
`NoVendorDiversity`, `NoExpiry`, `NoCheckpointBinding`. Each removes
the rule at signer, log and verifier together (that is what switching
the protection off means) and TLC must report the named property.

Safety models use a TLC `VIEW` quotient: witness flags record history
but never influence transitions, the in-flight variant is stale when
the slot is empty, and signature sets of already-logged epochs are
normalized to their quorum boolean. Witness runs do not use the view.

## Run locally

```sh
TLA_JAR=/path/tla2tools.jar formal/genesis-ratchet/run-tlc.sh
```

## Abstraction limits (honest)

Signatures are unforgeable quorum sets; hashes/anchors are content
identity (epoch, variant); `issued_at` is abstracted to the model start
(one shared validity horizon, stricter than per-epoch windows);
checkpoint tree size/root is the log prefix; replay is modelled for the
current/previous epoch (older replays hit the same monotone guard);
one in-flight message per verifier. Crypto soundness, FROST/ML-DSA
correctness and wire parsing are proved elsewhere (Tamarin / Kani /
KATs); this spec proves the state machine. Attribution: ROUT /
Delplanche.
