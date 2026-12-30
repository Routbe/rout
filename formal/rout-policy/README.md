# formal/rout-policy — ROUT-POLICY-V2 Tamarin model

ROUT / Delplanche. Isolated formal model; production gen59 frozen, no
live wiring. Verified with tamarin-prover 1.12.0 (+ Maude 3.2).

The model is sharded by mechanism (a monolithic theory timed out /
OOMed in the prover; each shard retains exactly the mechanisms its
lemma needs, and the shards compose to the full system):

- `rout_auth.spthy` — hybrid AND authentication. Adversary = Dolev-Yao
  network + compromised web/DB tier. `!EdSigned(policy)` /
  `!MlSigned(policy)` are created only by owner Issue or by Forge after
  that key's compromise. Lemmas: `exists_trace` (verified, 4 steps),
  `no_silent_bcc_no_pgp_swap_hybrid_and` (verified, 11 steps) — accepted
  BCC/PGP are exactly an owner-issued policy's unless BOTH keys are
  compromised; single-key compromise is insufficient.
- `rout_chain.spthy` — anti-rollback hash-chain heads
  (`head' = h(<head, policy>)`, linear client head). Lemmas:
  `exists_trace` (11 steps), `no_rollback_no_fork` (verified, 39 steps)
  — a client head is extended at most once. Issuance is bounded to 2
  policies by restriction (enough to exhibit rollback/fork; unbounded
  monotone epoch is Kani-proved in the Rust crate).
- `rout_checkpoint.spthy` — one honest witness cosigns at most one root
  per tree-size slot. Lemmas: `exists_trace` (4 steps),
  `equivocation_needs_witness_compromise` (verified, 8 steps) — two
  verifiers accepting different roots for one size implies witness
  compromise; otherwise the two cosignatures are detection evidence.

Mutant shards (single-change diffs of their base shard; each target
lemma FALSIFIED with a found trace, as expected):

- `mutant_or_hybrid.spthy` — ML-DSA signature not required in Accept
  (OR/downgrade). `no_silent_bcc_no_pgp_swap_hybrid_and` falsified
  (3 steps, via Ed25519-key compromise).
- `mutant_no_chain.spthy` — client-head check removed.
  `no_rollback_no_fork` falsified (13 steps).
- `mutant_no_witness.spthy` — checkpoint accepted without witness
  cosignature. `equivocation_needs_witness_compromise` falsified
  (4 steps).

Abstractions (honest): signature unforgeability is fact-creation
(only Issue/Forge-after-compromise create signed facts); real
Ed25519/ML-DSA-65 verify primitives are KAT-tested in the Rust crate.
Epoch numbers are represented by the hash-chain head (monotone epoch /
checkpoint-size decisions are Kani-proved). One tree-size slot (`s1`)
stands for each size. Detection is evidence existence, not forced
rule firing.

Run:

```sh
for f in rout_auth rout_chain rout_checkpoint; do
  tamarin-prover --prove $f.spthy   # all lemmas verified
done
for f in mutant_or_hybrid mutant_no_chain mutant_no_witness; do
  tamarin-prover --prove $f.spthy   # target lemma falsified
done
```
