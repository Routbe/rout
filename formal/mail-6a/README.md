# Phase 6A mail — formal models (TLA+ / TLC)

Two models for the sovereign-mail blueprint (`sovereign-email-blueprint.md`
§3.2, §5, §7–§10, decisions §13.3), written before any mail code exists
(phase 6A-0). The implementation must follow these transitions; a change
to alias, cache, breaker or TLSA-rotation behaviour updates the model
first and keeps `run-tlc.sh` green.

| File | Models |
|---|---|
| `AliasLifecycle.tla` | Alias states, `revocation_epoch`, policy cache (TTL 30–60 s + LISTEN/NOTIFY), reverse-token epoch check, post-250 message fate, bounce circuit breaker |
| `DaneRollover.tla` | Dual-TLSA DANE key rollover across two MX nodes, incl. rollback |
| `mutants/*.cfg` | One protection switched off per file; TLC must find the named counterexample |
| `run-tlc.sh` | Main models must pass, mutants must break, `W_*` witnesses must be reached |

CI: `.github/workflows/tla-mail-6a.yml` (tla2tools v1.7.4 / TLC 2.19,
pinned by SHA-256, same pin as `tla-recovery-v4.yml`) on every pull
request and push to main.

## AliasLifecycle — the six invariants of blueprint §10.1

Time is discrete; `CacheTTL = 2` ticks stands for a cache TTL chosen in
[30 s, 60 s], so every bound below reads as the hard 60 s cap of
decision §13.3.6. LISTEN/NOTIFY invalidation is modelled as a message
that may be delivered (cache dropped immediately) or lost (the TTL
still bounds staleness) — the bound never depends on NOTIFY arriving.

| # | Blueprint §10.1 | Model property | Mutant that must break it |
|---|---|---|---|
| 1 | Paused/revoked alias accepts no new mail after revocation + 60 s | `Inv1` (ghost `lateAccept` + fresh-cache state form) | `Alias-NoCacheExpiry.cfg` |
| 2 | Old-epoch reverse token never accepted after epoch raise + 60 s | `Inv2` | same mutant (shared cache mechanism) |
| 3 | `handle@rout.be` never reissued after tombstone | `Inv3` | `Alias-AllowReissue.cfg` |
| 4 | Circuit breaker never touches system mail | `Inv4` (`breaker["system"] = "closed"` always; system alarms only) | `Alias-BreakerHitsSystem.cfg` |
| 5 | Every `250` reaches the KumoMTA queue or an honest DSN | `Inv5` safety + `MsgSettles` liveness (weak fairness on queue/DSN) | `Alias-DropAccepted.cfg` |
| 6 | Bounces without valid SRS HMAC change no alias/pool status | `Inv6` | `Alias-CountUnverified.cfg` |

Design points the model pins down for the implementation:

- **The 60 s clock starts at the first bad transition.** Pausing and
  then revoking keeps the pause moment as `badSince`; revoking later
  does not restart the bound.
- **Cache load is the only refresh.** A fresh cache wins over the DB;
  an expired or NOTIFY-invalidated cache forces a DB read. There is no
  "serve stale while revalidating" path — that would break Inv1/Inv2.
- **Epoch and status share one cache entry and one TTL.** Splitting
  them into two caches with different TTLs would need a new model run.
- **Breaker order is throttle → pause, per stream**, counting only
  SRS-HMAC-verified bounces; the system stream counter may rise and
  alarm, its breaker state never leaves `closed`.
- **A paused identity breaker tempfails (`451`) at accept time**; it
  never accepts-then-drops, which is what keeps Inv5 honest.

Witnesses (`W_*`, must be reached): bounded stale accept and stale-token
accept really occur inside the window (the bound is exercised, not
vacuous), NOTIFY invalidation, tombstone, identity breaker pause,
system alarm-only at threshold, message queued, message DSN.

## DaneRollover — dual-TLSA rotation

`published` is the authoritative zone, `propagated` is what a
DANE-validating sender can see; resolver caches converge one key at a
time in either direction. The rollover is: dual-publish new TLSA →
wait for propagation (operations: ≥ old TLSA TTL + margin, verified by
external DNSSEC-validated probes) → switch each MX node → remove the
old TLSA only when no node serves the old key. Rollback is symmetric.

Properties: `ServingKeyVisible` (every served key is in the
sender-visible TLSA set), `TLSANeverEmpty`, `NewKeyPublishedFirst`.
Mutants: `Dane-EarlySwitch.cfg` (switch before propagation),
`Dane-EarlyRemove.cfg` (remove while still serving). Witnesses: dual
publication visible, both nodes on the new key, rollover complete,
rollback performed.

### Finding from the first TLC run (kept as a regression)

The first draft guarded a node switch with `k ∈ propagated` only. TLC
found: publish new → propagate dual → **remove new TLSA** (aborted
rollover cleanup, nobody serving it yet) → node switches to `new`
because resolver caches still hold it → the zone no longer publishes
the key the node serves, and senders whose caches expire first refuse
delivery. The guard is therefore `k ∈ propagated ∧ k ∈ published`:
automation must check the authoritative zone still publishes the key
at switch time, not only that caches once saw it. The same rule binds
rollback switches.

## Limits

Bounded model checking: results hold for the constants in each `.cfg`
(one alias, one message, one reverse token, `MaxNow = 4`,
`MaxEpoch = 1` (plus `AliasLifecycle_epoch.cfg` with `MaxEpoch = 2`
for the double-raise case), breaker threshold 2, system + identity
streams (public is the same non-system breaker class), two MX nodes,
two keys), not for
every size. Cryptography is abstracted (SRS HMAC validity and token
AEAD are booleans/epochs, not computations); sender authentication for
reverse replies (blueprint §4.2) is an implementation gate outside
this state model. TLA+ proves the model, not the implementation:
blueprint §10.1 requires at least one integration test per invariant
in the real chain, mapped from the table above, before any stream
goes live (§11.11).

## Run

```sh
TLA_JAR=/path/to/tla2tools.jar ./formal/mail-6a/run-tlc.sh
```
