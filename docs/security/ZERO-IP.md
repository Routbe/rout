# Zero-IP — client addresses nowhere on disk or in Postgres

Status: built in code, migration prepared, nothing applied. Applying
db/0334 on Neon needs the owner's explicit akkoord with the exact SQL
shown first, after this code is deployed. Chaos evidence for the
failure contracts around it lives in `infra/chaos/`.

## The guarantee

A visitor's client IP address is used in memory for exactly two
things — the trusted-edge rate-limit subject (`src/lib/client-ip.ts`)
and coarse egress bucketing for proof-of-work — and is then gone. It
is never written to Postgres, a log file, an access log or an audit
row, in raw form or as a hash. `src/test/zero-ip.test.ts` is the
machine gate behind this claim (schema snapshot, writers, Caddy
logging, Postgres logging, rate-limit storage).

## What the audit found, and what closed it

| Persistence path | Before | Now |
|---|---|---|
| `neon_auth.session."ipAddress"` | Raw client address per session (Better Auth default), shown in admin member view | `disableIpTracking: true`; db/0334 nulls history and adds `CHECK ("ipAddress" is null)`; admin view no longer selects it |
| `public.upload_rate_limits.client_ip` | Raw address as primary key (unused since db/0233) | Table dropped in db/0334 |
| `public.rate_limits` + `rout_rate_limit_*` | Daily keyed HMAC buckets per subject in Postgres | Dropped; rate limiting is volatile Count-Min Sketches in RAM (below) |
| `identity_link_events.ip_hash` | Unkeyed SHA-256 of the address — reversible by dictionary over the IPv4 space | Writer stores null; NOT VALID CHECK refuses new values |
| `identity_disclosure_logs.ip_hash` | Peppered truncated hash | Writer stores null; column nullable; NOT VALID CHECK |
| `security_audit_logs.ip_hash` | Keyed hash, in practice always null (no caller passed an address) | `rout_audit_write` refuses non-null; NOT VALID CHECK |
| `public.user_sessions.ip_hash` | Legacy column, no writer | Nulled; validated CHECK |
| Caddy access logs (`infra/edge/Caddyfile`) | JSON to `/var/log/caddy/*.log` including `request.remote_ip` and all headers | `format filter` deletes remote_ip/port, forwarding headers, Cookie, Authorization; same filter on the default logger in both Caddyfiles |
| Postgres logs | Defaults (connection logging off, but unstated) | Patroni config pins `log_connections/disconnections/hostname: off` and a `log_line_prefix` without `%h`/`%r` |

Historical `ip_hash` values on the append-only ledgers stay. The hash
chains commit to them; rewriting history to erase a keyed hash would
destroy the tamper evidence the chains exist for. The NOT VALID
CHECKs exempt those rows and bind every new one. Retention purge
remains the erasure path for the historical rows themselves.

## Rate limiting: volatile Count-Min Sketches

`src/lib/rate-limit-sketch.server.ts` replaces every database counter
and every per-subject Map:

- Subjects (IP, account, phone, bucket string) are folded through a
  keyed HMAC whose key rotates daily (`rout:cms:v1:<dayEpoch>`,
  purpose-separated per limit). Yesterday's cells cannot be linked to
  today's; a sketch dump reveals no subject.
- Width 8192 × depth 5, conservative update, fixed 160 KiB per
  sketch regardless of attacker count. Estimates never undercount
  the subject: a limit may trip early under collision load, never
  late for the subject itself.
- Sliding-window semantics preserved (previous window weighted by
  overlap); `peek` overcounts rather than undercounts.
- Master key is `QA_HMAC_SECRET` when configured, else an ephemeral
  per-process key that is never written anywhere.
- Trade-off, plainly: sketches are per process. On the own-edge
  two-node deployment the effective limit is at most nodes × limit,
  and a restart resets counters. That is the price of never
  persisting abuse state; fail-closed limits still fail closed on
  internal error. A shared tmpfs sketch per node is possible future
  work; RAM-only already satisfies "volatile", and multi-process
  sharing would need its own concurrency proof.

## Hard code-guessing lockout (db/0335)

The sketch is the ephemeral layer; the load-bearing budget for
guessable codes (TOTP, SMS OTP, backup codes, e-mail login code) is
per account in Postgres (`public.auth_attempt_lockout`, db/0335),
because a sketch resets on restart and multiplies per node. The
gateway reserves one of 5 attempts atomically before the code reaches
the verifier, the 5th failure invalidates the challenge and starts an
exponential cooldown (60 s doubling, cap 3600 s) that challenge
re-issue and source rotation cannot reset. Subjects are account ids
or mailbox SHA-256 hashes; the challenge is referenced only by its
stored identifier hash. No address column exists, and the migration
refuses address-shaped subjects. Better Auth's own account lockout is
pinned to 5 / 60 s as defence in depth under the exponential
schedule. Rollout is the reverse of 0334: apply db/0335 first, then
deploy; code that finds the function missing degrades to the Better
Auth caps with a warning, every other database error fails closed.

## Deliberately kept (not client addresses)

- `oauth_clients.allowed_ips` — an allowlist the client owner typed
  into the developer console. Operator configuration, not visitor
  data; removing it would delete a security feature.
- `agent_sandboxes.ip_bucket` — keyed HMAC network bucket for the
  5-per-network sandbox quota; dies with the 24-hour sandbox row.
- `profile_visits.visitor_hash` / `profile_link_clicks.visitor_hash`
  — daily salted hash for unique-visitor counting, unlinkable across
  days.
- `qa_trust_charges.muter_net` — daily keyed network key for the
  anti-mob mute rule, 90-day charge retention.
- `session_bindings.anchor_ip_hash` (db/0331, session hardening S1) —
  keyed HMAC of the session's /24–/48 network prefix, never an
  address; dies with the session row under the 30-day absolute cap.
  With `disableIpTracking` the session row carries no address to
  anchor from, so the first enforced request anchors its own prefix
  hash (the UA-family anchor still comes from session creation);
  drift after that anchor is detected exactly as before.
- Country/device aggregates (visits, QR scans) and the coarse
  `/24`–`/48` egress bucket inside signed PoW challenges: derived in
  memory, stored only as aggregates or keyed hashes.

These are keyed, bounded-life values, never an address and never
reversible without the server secret. If the ceiling later demands
their removal too, each is a product decision with a visible cost
(analytics uniqueness, sandbox quota, anti-mob), not a silent delete.

## Rollout and rollback

1. Deploy this code (sketch limits, `disableIpTracking`, null
   writers, filtered Caddy logs). It works against the old schema.
2. With akkoord, apply db/0334 (exact SQL shown first). It nulls
   session addresses, drops the two tables and two functions, pins
   the CHECKs and redefines `rout_audit_write` /
   `rout_qa_maintenance`.
3. Do not roll code back across db/0334: old code would call dropped
   rate-limit functions (fail-open or fail-closed per caller) and
   Better Auth would hit the session CHECK. Rollback is a new
   reviewed change, not a revert.
