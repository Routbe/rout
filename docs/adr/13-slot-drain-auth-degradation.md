# ADR-13 — Zero-downtime slot-drain & deterministic auth-degradation

Status: **Proposed; mechanism implemented in a draft PR for CI proof.**
No merge, deploy, desired-state bump or production mutation is
authorised by this document. F0 soak on v9 gen19 runs until Mon
2026-12-21 23:00 CET; merging, wiring the slot agent into the pull
agent/systemd, and the first production switch each need their own
akkoord after F0.

Numbering note: ADR-01..12 exist as design-only documents outside `main`
(`docs/adr/` does not exist on main at `fefc7ca`); this is the first ADR
proposed for `docs/adr/` in-repo and deliberately does not import 01..12.

## Context (verified by plain-text read of main `fefc7ca`)

- Single-sovereign node: host-network Caddy (admin API off) reverse-proxies
  `rout.be` -> `127.0.0.1:3000` and `rout.dlp.li` -> `127.0.0.1:3001`
  (`infra/single-sovereign/Caddyfile`, snippet `rout_proxy`, one upstream
  per host, no `handle_errors`, no active health checks, no load-balancing
  policy). `/api/internal/*` and `/api/readyz` are 403 at the edge.
- Compose (`infra/single-sovereign/compose.yml`): rout mem_limit 1536m,
  rout-admin 1024m, caddy 384m, unbound 192m; `stop_grace_period: 35s`;
  healthchecks hit `/api/healthz` with a Host header every 5s; Caddy has
  deliberately no `depends_on: service_healthy` (gen8 outage lesson: one
  sick app must never keep the edge in `created`; the pull agent
  health-gates and rolls back to N-1).
- Database is Neon (schema 0334), shared by both apps; mail via Brevo
  HTTPS 443 (gen18). Node RAM ceiling: every continuous production node
  <= 8GB (hard OpenTofu precondition).

## Honest scope: what "blue/green" can and cannot mean here

A full dual-slot pair (rout + rout-admin) on the same 8GB node is
**deploy-time zero-downtime only**. It is not HA and must never be sold
as such:

- Shared fate remains: one kernel, one Docker daemon, one Caddy, one
  disk, one Neon database, one network uplink. Node loss, Caddy loss,
  DB loss or disk-full take both slots down together.
- Memory arithmetic is honest: current limits sum to ~3.1GiB
  (1536+1024+384+192 MiB). A second slot pair adds 2560 MiB of limits,
  ~5.7GiB total during a switch, inside 8GB only if the idle slot is
  stopped outside the switch window and page cache / agent / journald
  headroom is measured, not assumed. Running both slots hot
  permanently on 8GB is theater: it halves headroom for the failure
  mode (OOM) that actually kills single nodes.
- Therefore: **slot = container pair on the same node, started for the
  switch, stopped after drain** (phase 1). Node-level slots (second
  node, floating IP / VRRP) belong to ADR-05/08 territory and need
  their own akkoord; this ADR defines the contract so the same state
  machine and probes carry over unchanged.

What this buys, really: app deploys and app crashes stop being
user-visible; a bad new slot never receives traffic; rollback is
"keep pointing at the old slot", not "redeploy N-1 under pressure".

## Decision 1 — Slot-drain at the edge

Slots A/B per app: rout A `127.0.0.1:3000`, rout B `127.0.0.1:3010`;
admin A `127.0.0.1:3001`, admin B `127.0.0.1:3011` (loopback publishes,
same DNAT/trusted-peer rules, each slot its own egress network with
pinned gateway so `ROUT_TRUSTED_PEERS` stays a constant per slot).
Admin slots never hold `ROUT_VAULT_KEK` (unchanged isolation).

- **Readiness is a contract, not a port-open check.** A slot is READY
  only when its internal readiness endpoint (loopback-only, never
  routed by Caddy; the existing `/api/readyz` 403-at-edge pattern)
  reports all of: process up; DB reachable with schema level ==
  expected `CODE_SCHEMA_LEVEL` and no pending migration mismatch;
  enclave/vault port initialised (or explicitly `degraded` with the
  reason named); mail transport configured (provider present, no
  silent SMTP fallback — gen18 lesson); clock sane. Readiness is
  100% or it is not ready: no partial-credit switching.
- **Atomic switch.** The slot agent renders the Caddyfile with the new
  upstream (`scripts/rout-slot.py`, zero-drift: rendering fails if the
  expected `import rout_proxy` lines are absent). Honest correction to
  the first draft of this ADR: with the Caddy admin API off there is
  no graceful `caddy reload`; the reload step is a compose recreate of
  the caddy service only, i.e. a brief edge blip while the app slots
  themselves keep draining in-flight work. Enabling the admin API
  (loopback/unix socket) to remove that blip is a separate security
  decision, not smuggled in here. Switch happens only after READY for a
  sustained window (e.g. 3 consecutive probes, 5s apart) **and** a
  through-Caddy synthetic check against the new slot on a loopback
  Host header (health + passkey-options shape, no real user data).
- **Draining.** After switch, the old slot enters DRAINING: no new
  connections from Caddy; in-flight requests complete within the
  existing 35s stop grace; the slot is stopped only when its
  in-flight count is 0 or the drain deadline passes, whichever first.
  Drain deadline is published in the state machine (below) so clients
  see a real number, not a guess.
- **Automatic fallback.** If the new slot fails readiness, fails the
  synthetic check, or its error rate / health collapses inside a
  bounded post-switch observation window, the agent re-renders the
  previous upstream and reloads — the previous slot was never stopped
  before the window closes. Fallback is a config flip, not a
  redeploy. After the window, the old slot drains and stops; from
  then on rollback is the existing N-1 generation mechanism.
- **One switch at a time.** A lock in the agent serialises switches;
  rout and rout-admin switch independently but never concurrently
  with a generation apply. A switch is refused (fail-closed) if disk
  free space, RAM headroom or DB schema level do not meet the gate.

## Decision 2 — Auth degradation state machine

States: `ONLINE`, `DRAINING`, `DEGRADED_READONLY`, `MAINTENANCE`.
Transitions are owned by the agent/edge state file (single source of
truth, rendered into both Caddy config and an app-readable state file);
the app never invents its own state. Every transition is logged with
reason and deadline.

| State | Meaning | /auth/* + API | Page routes |
|---|---|---|---|
| ONLINE | normal | normal | normal |
| DRAINING | slot switch / planned stop in progress, deadline known | structured JSON, `retryable: true` | served by draining slot until deadline, then maintenance page |
| DEGRADED_READONLY | DB or enclave impaired; reads may work, writes/auth mutations refused | structured JSON, writes refused | read-only banner from app if reachable, else maintenance page |
| MAINTENANCE | no healthy slot | structured JSON from edge | standalone 503 page from edge |

Contract for `/auth/*` and API routes in every non-ONLINE state, and
for upstream failure in any state:

- Always structured JSON, never raw 502/503 HTML, never an uncaught
  UI crash: `{ "state": "...", "error_code": "...",
  "drain_deadline": "<RFC3339|null>", "retry_after_seconds": N,
  "retryable": bool }` with `Cache-Control: no-store`. Error codes are
  a closed enum (`auth_draining`, `auth_maintenance`,
  `auth_degraded_readonly`, `upstream_unavailable`), documented here,
  not free text.
- The edge generates this JSON itself when no upstream can (Caddy
  `handle_errors` + route matchers for `/auth/*` and `/api/*`), so the
  contract holds even when both slots are dead. The app generates the
  identical shape when it is up but degraded. One shape, two
  producers, contract-tested against each other.
- Page routes at real unavailability get a fully standalone 503
  maintenance page served by the edge: inline SVG/CSS only, zero
  external calls (no fonts, no scripts, no images), strict headers
  (CSP `default-src 'none'; style-src 'unsafe-inline'; img-src data:`,
  `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`), and a dynamic `Retry-After` tied
  to the drain deadline / readiness estimate — never a static guess
  presented as fact; when no estimate exists, `Retry-After` is a
  bounded default and the page says so.
- **No fake offline login.** The maintenance page offers no credential
  form, no cached-session theatre. Where safe, only encrypted,
  time-bound intent resumption: the client may store an encrypted
  intent token (return-to path + intent, short TTL, bound to the
  browser) and after ONLINE returns, the user explicitly re-confirms
  before anything resumes. No new OTP mails are sent during DRAINING
  or MAINTENANCE; an OTP requested before drain keeps its original
  expiry and is never silently extended — expired means re-request
  after ONLINE, with the UI saying exactly that.

## Decision 3 — Negative fault-injection CI (real faults, no mocks)

A Boot-e2e extension in the existing single-sovereign CI harness
(real containers, through-Caddy), each case asserting the contract
above and zero uncaught crashes:

1. Upstream SIGKILL mid-login-flow: kill the active rout container
   during an auth request; assert structured JSON (not HTML), UI
   error boundary shows the state, no uncaught exception; fallback
   slot (if started) or maintenance contract otherwise.
2. Half TCP reset: upstream accepts then RSTs mid-response; assert
   the same JSON contract at the edge, no hung connection beyond the
   bounded timeout.
3. Slow DB lock: hold a lock so auth queries stall past deadline;
   assert DEGRADED_READONLY/structured refusal within the bound, no
   queueing collapse, recovery to ONLINE after release.
4. Expired OTP window across drain: request OTP, enter DRAINING,
   advance past expiry, assert no mail sent during drain, expired
   code refused with the named error_code, re-request works after
   ONLINE.
5. Boot-e2e proxy-image assertion: through-Caddy proxy-image never
   returns `image/svg+xml` placeholder for an allowlisted real image
   (the gen11–14 admin placeholder failure mode), on both hosts.

Honest gaps, named now: CI cannot prove node-loss behaviour (single
runner), real Neon latency/lock behaviour under production load, or
browser-side intent-resumption UX end-to-end until a real-browser
harness covers it. Those stay staging/manual gates, not CI claims.
If any case cannot run honestly in CI, it is listed as a gap in the
PR, never replaced by a mock that echoes the expected shape.

## Alternatives rejected

- Static 503 patch only: fixes the page, leaves auth/API contract and
  deploy downtime untouched. Rejected as theater-adjacent.
- Caddy active health checks + `lb_policy` alone: Caddy would route
  around a sick slot but readiness (schema/enclave/mail) and the
  state machine still need an owner; health-check-only switching can
  flap between slots. Probes inform the agent; the agent decides.
- Permanent hot dual-slot on 8GB: rejected above (headroom/SPOF).
- Kubernetes / external LB: violates ruthless-simplicity ops and the
  own-edge decision; no.

## Rollback

Before merge: delete the branch. After a future implementation merge:
the slot mechanism is agent-rendered config; disabling it renders
today's single-upstream Caddyfile, and generation N-1 rollback is
unchanged. The JSON contract is additive for clients.

## Open questions for Jona

1. Drain deadline default (proposal: 120s switch observation, 35s
   drain = existing stop grace) acceptable?
2. Intent resumption: build it, or maintenance-page-only for phase 1?
3. Node-level slot (second node) stays ADR-05/08 scope — confirm this
   ADR must not be read as HA approval.

## Implementation in the draft PR (proof classification)

Real and CI-proven:

- App contract: `src/lib/auth-degradation.ts` (+ `.server.ts` state-file
  reader, fail-closed when configured-but-broken, ONLINE pass-through
  when unconfigured) wired in `src/server.ts` before any handler:
  non-ONLINE auth/API mutations (incl. OTP-send, so no OTP mail during
  DRAINING/MAINTENANCE and no silent expiry extension) get the JSON
  contract; MAINTENANCE page routes get the standalone 503; SIGTERM
  drain counts as DRAINING. Unit/contract tests:
  `src/lib/auth-degradation.test.ts`, including Caddyfile parity.
  Note: the auth API lives under `/api/auth/*`; page routes under
  `/auth/*` are pages, so the JSON matcher is `/api/*`.
- Edge contract: `handle_errors` + bounded `dial_timeout` /
  `response_header_timeout` (60s prod default) in both Caddyfiles.
- Slot mechanism: `infra/single-sovereign/scripts/rout-slot.py`
  (state machine with illegal-transition refusal, atomic state file,
  per-app slot tracking, sustained-probe readiness, disk/RAM gates,
  one-switch flock, fallback = re-render previous upstream) and
  profile-gated `rout-b`/`rout-admin-b` compose services
  (3010/3011, own pinned egress gateways, admin slot without
  `ROUT_VAULT_KEK`, degradation state file mounted read-only).
- Fault injection: `ci/fault-injection.py` extracts the production
  `rout_proxy` snippet verbatim and runs it in a real Caddy against
  real upstream processes: SIGKILL mid-login, half-TCP RST
  mid-headers, stalled upstream past the header bound, dead upstream
  (JSON for API/proxy-image, standalone 503 for pages), healthy
  proxy-image returns real PNG bytes on both hosts, never an
  `image/svg+xml` placeholder. `ci/test-slot.py` proves the agent
  orchestration with reload/probe injected at the process boundary.

Named gaps (not faked, not CI claims):

- The slot agent is not wired into `rout-pull.py`/systemd, slot A has
  no state-file mount/env yet (adding it before the agent owns the
  file would fail production closed), and Unbound has no listeners on
  the slot-B gateways (`.242.1`/`.243.1`) yet. All three are the
  post-F0 wiring akkoord.
- Readiness currently probes `/api/healthz` sustained; the full
  ready contract (schema level, enclave, mail transport, clock) is
  the app `/api/readyz` surface and must be folded into the agent
  probe during wiring, with its token handling decided then.
- Slow-DB-lock proof is the edge stall bound, not real Neon lock
  behaviour; expired-OTP-across-drain is proven at the app boundary
  (mutation refused, expiry untouched), not as a mailbox e2e across a
  production drain. Node loss remains unprovable in CI.
- Intent resumption is not built (open question 2); the maintenance
  page offers no login, by design.
- Edge recreate blip on switch (admin API off), see Decision 1.
