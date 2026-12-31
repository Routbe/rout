# Track B — ProVerif + TLA fuzz: what is proved, what is not

Attribution: ROUT / Delplanche. Draft only; gen59/main/live frozen.

| Claim | Mechanism | Where |
|---|---|---|
| Hybrid envelope secrecy, also if X25519 leg leaks, also if ML-KEM-768 leg leaks | ProVerif, private 2-leg KDF combiner | `tools/trackb-proverif-tla-fuzz/proverif/hybrid-envelope.pv` |
| Envelope forward secrecy vs later long-term-key compromise | ProVerif phase 1 leak, one-time prekeys never output | same |
| Sender authentication + integrity of envelope | ProVerif correspondence | same |
| Policy accepted ⇒ log-bound variant (anti-split-view) + 2-of-3 quorum | ProVerif correspondence | `proverif/policy-v2-ratchet.pv` |
| No rollback/replay/downgrade/pin substitution in execution | 400 randomized Rust traces replayed in TLC + invariants | `formal/run-fuzz-tlc.sh` |
| Proofs are not vacuous | 5 ProVerif mutants false + 4 TLC mutants fail on named invariants | `proverif/mutant-*.pv`, mutant traces |

Not proved here (honest BLOCKED / elsewhere): implementation
correctness of X25519/ML-KEM/AEAD code (KATs, ctgrind, Kani elsewhere),
DH algebra and small-order points, side channels, envelope replay
without the monotone store, Sigsum submission (Zero-Muse-Key, #392),
any live rout.be property. ProVerif/TLC results are symbolic/design
proofs over the stated abstractions.
