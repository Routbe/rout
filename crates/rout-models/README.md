# rout-models (dev/CI only)

Exhaustive BFS state-space models, zero dependencies, never linked
into production. Crash, partition and clock-skew are explicit
actions in every model; safety invariants are checked in every
reachable state; 10 mutants must each produce a counterexample
(`cargo test` fails if a mutant stays green).

| Model | Invariant core |
|---|---|
| cutover-abort | never two writers; no rollback after point-of-no-return; drift blocks promotion |
| envoy-rollback | never serve health-bad/unproven or partially-applied config |
| openbao-lease-fencing | stale-epoch write always refused at the resource, under partition + skew |
| shamir-recovery | no reconstruction < 2 valid shares; corrupt share detected; no plaintext residue after crash |

Honest scope (GAP): Stateright-style models with an in-crate
exhaustive explorer, not the `stateright` crate (no new supply-chain
dependency for a dev-only checker). This proves protocol design,
not that production cutover/Envoy/OpenBao code implements these
transitions — that wiring proof is staging work. Liveness is not
claimed beyond concrete reaching paths in the graph.
