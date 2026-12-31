# Track 2A — TLA trace validation + Sigsum + PQ-TLS (Draft, isolated)

Freeze: gen59 / main / PQ-day Drafts untouched, 0 merges, 0 deploys,
0 live/DNS/token mutations. Builds on Drafts #390 (TLA Genesis ratchet),
#385 (Genesis v0), #387 (enclave), #381 (rout-activate/TUF), #389 (kernel).
Attribution: ROUT / Delplanche. `hardware_claim=false` throughout tier 0.

## 1. Rust traces -> TLC trace validation

The Rust store in `src/lib.rs` mirrors three existing mechanisms:

- **rout-activate** (#381 `activate.rs`): accept is the conjunction of
  8 legs; every missing leg is a recorded reject.
- **TUF ratchet** (#381 `tuf_root.rs`, #385 `policy.rs`): version exactly
  +1, old+new thresholds >= 2 distinct signers, duplicate/revoked signer
  refused; tier ratchet v0 -> hardware v1 -> multi-vendor v2 is one-way.
- **ROUT-POLICY-V2 chaos** (#390 `GenesisRatchet.tla`): monotone epoch,
  key pinning, checkpoint-log binding; seeded adversary (fork variant,
  downgrade, replay, expired, attacker pin 11, single-vendor pin 10,
  missing hw attestation, weak quorum, drop, restart) interleaved with
  scheduled progress. Every attack is asserted rejected in Rust.

Traces (`traces/*.ndjson`, regenerated and diffed in CI):

| Trace | Events | Content |
|---|---:|---|
| `happy-ratchet` | 11 | genesis v0 -> v1 -> v2 -> rotation, TUF rotate, activate |
| `chaos-policy-v2` | 57 | seeded chaos, 35 rejects, 4 accepts, ends epoch 4/tier 2 |
| `activate-tuf` | 22 | Zero-Muse-Key refusals, 8 missing-leg rejects, TUF chaos |
| `mutant-*` (4) | 1-6 | hand-built bypass states TLC must refuse |

`formal/TraceValidation.tla` replays each trace in TLC: step *i* fires
only with the recorded event, the recorded post-state snapshot must match
exactly, and safety invariants judge every reached state
(`ZeroMuseKey`, `Tier0NoHardwareClaim`, `NoSplitView`, `NoDowngrade`,
`NoRollback`, `Pinning`, plus `TraceConsumed` liveness). Mutants fail on
named invariants: `ZeroMuseKey`, `NoSplitView`, `NoDowngrade`,
`NoRollback` — verified locally and in CI
(`formal/run-trace-validation.sh`, fail-closed both ways).

**Zero-Muse-Key:** genesis refuses any domain holding >= 2 shares and any
`hardware_claim=true` at tier 0, in Rust, in the trace, and in TLC.

## 2. Sigsum: real European log, offline verification, submission BLOCKED

Wired against the real public test log of the `sigsum-test1-2025` policy
(`https://test.sigsum.org/barreleye`, Glasklar/Sigsum, Sweden; witnesses
`poc.sigsum.org/nisse`, `rgdd.se/poc-witness`,
`witness1.smartit.nu/witness1`, quorum 2-of-3). `fixtures/sigsum-barreleye.txt`
is real captured log data (2026-12-31, read-only GETs): tree head
size 296311, 15 cosignatures, leaf 0, inclusion proofs at sizes 100000
and 296311, consistency proof 100000 -> 296311.

The offline verifier (`track2a verify-sigsum`, Rust tests) checks, with
no network: log Ed25519 signature over the checkpoint
(`sigsum.org/v1/tree/<sha256(log key)>`), witness cosignatures
(C2SP `cosignature/v1`) meeting quorum (3/3 policy witnesses verified),
leaf hash `SHA256(0x00 || checksum || signature || key_hash)`, RFC 6962
inclusion to the cosigned root, inclusion in the older tree, and
consistency old -> new. Tamper tests (root, nodes, leaf, quorum, size)
all fail closed.

**Submission is BLOCKED, honestly:** `add-leaf` needs a submitter signing
key plus a domain hint authorised in DNS. Generating/holding that key in
an agent or CI would violate Zero-Muse-Key, and no ROUT DNS authorisation
exists. No submission was attempted; this proves offline verification
against real log data only. Unblocking needs an owner-held submitter key
and a DNS authorisation decision — separate akkoord.

Verification page: `docs/track2a-trace-sigsum-pqtls/verify.html` (+
`SIGSUM-VERIFICATION.md`).

## 3. Caddy/Go edge PQ-TLS (X25519MLKEM768)

Go 1.24+ `crypto/tls` and Caddy 2.10+ negotiate hybrid `X25519MLKEM768`
by default; an explicit classical curve list silently removes it.
`pqtls/` proves negotiation behaviourally, not from config text:

- Go edge test: MLKEM-only client vs PQ server PASS, vs classical-only
  server FAIL, vs Go-defaults server PASS; classical fallback PASS.
- CI runs real Caddy (pinned release, checksum-verified) with
  `Caddyfile.pq` (`curves x25519mlkem768 x25519 secp256r1 secp384r1`):
  MLKEM-only dial PASS; with `Caddyfile.classical`
  (`curves x25519 secp256r1`): MLKEM-only dial must FAIL.
- CI dials use Caddy `tls internal` test certificates with
  `InsecureSkipVerify`: this proves key-exchange negotiation only, never
  certificate trust. No production edge was touched.

## Run locally

```sh
cargo test --locked
cargo run --release -- emit-traces traces
cargo run --release -- verify-sigsum fixtures/sigsum-barreleye.txt
TLA_JAR=/path/tla2tools.jar bash formal/run-trace-validation.sh
cd pqtls && go test ./...
```

## Honest limits

Trace validation proves the recorded executions respect the safety
invariants and snapshot fidelity; it does not replace the #390 model
checking of all interleavings, nor crypto soundness (Tamarin/Kani/KAT
elsewhere). The Sigsum fixture is a test log, not a production ROUT log,
and no ROUT leaf is logged (BLOCKED above). PQ-TLS proof is CI-local
negotiation, not a live rout.be measurement.
