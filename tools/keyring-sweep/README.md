# Keyring sweep runner + pepper dual-lookup (draft)

Follow-up to #340 (keyring kid v1→v2 dual-open/rewrap, merged
env-gated) and #347 (Rust Key-Broker kr2 zone, draft stacked
under this PR). #340 named the gaps this closes in draft form:
no batch sweep runner (CAS + journal), pepper dual-lookup with
no broker op, subscriber dedup dual-lookup missing at the DB
layer.

## What is wired

- **Broker pepper-candidates op `0x16`** (`crates/rout-key-broker`,
  #347): typed RPC on an allowlisted pepper slot (kind 3,
  purpose = legacy hash label, here
  `SUBSCRIBER_ENCRYPTION_KEY_PEPPER` / `rout-subscriber-hash`)
  returning current + previous candidates in one call. Material
  never leaves the broker; there is no label/table/normalization
  field to rebind, kind must match opcode, and attempts spend
  the dedicated index breaker (600/min), tighter than seal/open:
  a compromised app gets a bounded dictionary-attack surface,
  named here, not hidden. The legacy TS hash form
  `HMAC-SHA256(key="{label}-{kid}:{material}")` is reproduced
  byte-identically, or dual-lookup would miss every pre-rotation
  row. (Restacked 2026-12-28 onto #347's blind 0x15 / pepper
  0x16 split; this PR's earlier own 0x15 pair-allowlist op is
  superseded and removed in the merge resolution.)
- **TS client + keyring**: `kr2BrokerPepperCandidates` in
  `keyring-broker.server.ts`; `pepperedHashCandidates` routes
  through it whenever a broker is configured (slot convention
  `<name>_PEPPER`), fail-closed with no env-pepper fallback;
  gate-on without a broker throws, gate-off legacy unchanged.
- **Sweep runner** (`sweep.ts`): claim+journal transaction →
  broker open / dual-lookup hash check / rewrap seal / verify
  (no DB transaction held across broker calls) → CAS update +
  journal state in one transaction. Hash migrates to the current
  candidate under a savepoint; a unique-constraint duplicate
  (same person under both hashes) leaves the hash, journals
  `duplicate_hash`, and the verify gate refuses to close the
  window. A row that does not open, or whose stored hash is not
  a dual-lookup candidate for the opened plaintext, aborts the
  run untouched. Window ring required (legacy rows need v1
  material to open; s1 seal + pepper candidates via broker; env
  material removed after sweep + dual-lookup close);
  counts only on stdout.
- **Dual-lookup join draft** (`schema.sql`):
  `join_dual_lookup` finds a person by any candidate hash and
  inserts only with the current hash — the shape
  `rout_subscriber_join` needs during the window.

## Chaos proof (CI)

`.github/workflows/keyring-sweep-chaos.yml`: digest-pinned
PostgreSQL 18.1 + compiled musl broker + `chaos.ts`. SIGKILL at
10 boundaries (after claim commit, after broker open, after
blind-index, after seal, after verify, before CAS tx, inside
CAS tx, after CAS commit, mid-batch, during verify), then
rerun + verify + idempotent rerun (0 migrated), asserting from
DB + broker: row count unchanged, every row opens as
kr2.v2.s1, hash equals current candidate, journal complete, 0
lost/corrupt. Plus CAS-miss (concurrent change never
overwritten), duplicate-hash, corrupt-row abort, and
dual-lookup join cases. Ephemeral synthetic material only.

## Honest gaps / not in this PR

- Fixture schema only (`keyring_sweep_fixture`): production
  journal migration, `profile_subscribers` wiring and the
  `rout_subscriber_join` dual-lookup change are a separate
  reviewed migration + generation + akkoord. The runner refuses
  without `KEYRING_SWEEP_CONFIRM`.
- Subscriber purpose only. Other never-blind-16 purposes adopt
  by provisioning their own pepper/blind slots in a reviewed
  change — deliberately not runtime configurable.
- No caller is migrated to broker-only mode by this PR; gate,
  provisioning slot and epoch wiring stay per-key GO decisions.
- Index breaker budget (600/min) needs a real sweep-size number
  before activation; a large sweep must pace or raise it
  deliberately, never silently.
- Draft only: no merge, no deploy, no production key/database,
  gen59 frozen.
