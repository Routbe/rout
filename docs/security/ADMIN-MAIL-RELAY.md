# Internal admin mail relay — prep to remove Brevo/SMTP from rout-admin

Status: **Draft prep only.** No merge, no deploy, no bundle change, no
credential revoked by this change. Activation is its own generation
with its own GO, after the proofs below.

## Problem

ADR-4: rout-admin holds zero mail-provider credentials. Today both
bundles carry `MAIL_PROVIDER=brevo` + `BREVO_API_KEY` (rout-secrets.py
required it on both hosts), and the admin bundle additionally carries
Infomaniak `SMTP_PASS_*`. The old shared Brevo key therefore cannot be
revoked, and a broad SMTP password sits on the admin host for no
current route (SMTP egress is dropped by nftables).

## Design (this PR)

- `MAIL_TRANSPORT=internal-relay` (admin build only): `sendMail` POSTs
  a typed message to `http://rout:3000/api/internal/mail-relay` over
  the internal-only `mail-relay` Docker network
  (172.31.244.0/24, admin .3 → rout .2, pinned in compose + nftables).
- Typed messages only (`src/emails/mail-relay.ts`): known category,
  one recipient, bounded sizes, no caller-set From/headers/template.
  Sender derivation, branding and header policy run once, server-side,
  in the normal `sendMail` pipeline.
- HMAC-SHA256 over `v1.<timestamp>.<nonce>.<sha256(body)>` with
  `ROUT_MAIL_RELAY_SECRET` (current signs, `_PREVIOUS` verifies only),
  120s window, single-use nonce, in-memory rate limit 120/min.
- Handler (`src/lib/mail-relay.server.ts`) refuses on the admin build;
  Caddy already 403s `/api/internal/*` from the internet. No fallback:
  relay failure = failed send, never Brevo/SMTP from admin.
- rout-secrets.py: admin bundle has exactly two legal shapes — legacy
  Brevo (transition) or relay (with `BREVO_API_KEY`, `MAIL_PROVIDER`
  and every `SMTP_*` forbidden). Half-migrated shapes refuse to boot.
  Cross-bundle: admin relay mode boots only when rout holds the same
  current relay secret.

## Activation sequence (each step its own GO)

1. Merge + generation with code only; bundles unchanged (legacy shape
   still boots). Health both hosts, timers, console proof.
2. Boot-e2e / staging proof of directionality: admin → rout:3000
   relay path reachable, rout → admin new connections refused,
   external `/api/internal/mail-relay` = 403. **If bridged traffic
   bypasses the nft forward hook, stop**: activation then waits for a
   separate relay service instead of this shared-network hop.
3. Generation: rout bundle += `ROUT_MAIL_RELAY_SECRET` (fresh,
   sovereign-generated, custody dual-recipient); admin bundle switches
   to relay shape in the same generation (secret must match, proven
   by rout-secrets at boot). Admin `BREVO_API_KEY`/`MAIL_PROVIDER`/
   `SMTP_*` leave the bundle here.
4. Live proof: admin sign-in mail + one system mail through the relay,
   delivered headers clean (no List-*), relay refusal negative test
   (bad signature = 401, nothing sent).
5. Only then: revoke the old shared Brevo key at the provider and the
   Infomaniak SMTP device passwords; negative tests (old key 401,
   SMTP auth refused). The bridging Brevo key in the rout bundle is a
   separate taint item (relay/6A exit), not closed by this step.

## Honest gaps

- The relay server is the public app, not a separate `rout-mail-relay`
  service: Brevo still lives in the rout bundle until the Ultimo
  relay / 6A exit. This PR removes credentials from **admin** only.
- Nonce cache and rate limit are in-memory, single-process. A restart
  reopens a ≤120s replay window for a captured signed request; the
  request still only sends the same typed mail once per nonce claim.
- Directionality of the shared bridge is asserted in nftables, not yet
  proven on the VM (step 2 gate above).
- PGP-required mail is refused over the relay (fail-closed), not
  downgraded. Admin auth/system mail does not use PGP today.

## nftables egress pinning + Neon set resolver

- The generic `br-* tcp {80,443,5432}` accept is gone: 5432 egress is
  pinned to the `neon_pg4`/`neon_pg6` nft sets (Neon endpoint) plus
  the future EU-PostgreSQL private subnet `10.10.4.0/24` (Pad A,
  mTLS enforced by `pg_hba clientcert=verify-full` there — nftables
  cannot verify certificates). Intra-bridge 5432 (CI/local PG) stays.
  Any other container 5432 destination hits an explicit counted drop
  after the pinned accepts, so the non-Neon negative case is
  observable, not just implied by the forward policy.
- The sets ship **empty = fail-closed** and are populated by
  `rout-neon-pg.service` (`scripts/rout-neon-pg-resolver.py`):
  endpoint hostnames come only from `DATABASE_URL` in the rout +
  rout-admin tmpfs runtime envs (union; credentials/hostname never
  logged, counts-only markers), host must be `*.neon.tech` on 5432,
  every resolved address must be global unicast (a private/loopback
  answer = rebinding, refused whole). The replace is one nft
  transaction (`nft -c` pre-check, then a single `nft -f -` with
  flush+add for both families): packets see the old set or the new
  set, never a half-populated one.
- Boot order: `nftables.service` (empty sets) → `rout-secrets.service`
  (tmpfs envs) → `rout-neon-pg.service` (`Before=rout-single.service`,
  `rout-single` Wants+After it) → app. A 2-minute timer refreshes
  pooler DNS rotation; addresses seen within a 600s grace window for
  the same endpoint set stay in the set so a just-rotated-out address
  still connects. DNS failure never flushes: last-good addresses from
  `/var/lib/rout/neon-pg/last-good.json` (0600, survives reboot) are
  re-applied and the run exits 0 degraded; with no last-good the sets
  stay empty and the run exits 1 (OnFailure alert). Config errors
  (non-Neon host, non-5432 port, unreadable runtime env) fail loud
  without touching the sets.
- Every generation: `install_bundle`'s table replace wipes the sets,
  so rout-pull `activate()` enables + starts the resolver (strict —
  failure aborts into rollback) after secrets decrypt and before
  `restart rout-single`; the rollback path repopulates the same way.
  `install.sh` enables resolver + timer before `rout-single` too.
- CI proof (`ci/test-neon-pg-resolver.py`, single-sovereign workflow):
  unit logic with injected DNS/nft boundary (atomic shape,
  keep-last-good, fail-closed without last-good, rebinding/config
  refusal, grace), plus real nft + real getaddrinfo against an
  `/etc/hosts` fixture and a real packet proof from a `br-*` netns —
  SYN to the set member on 5432 increments the Neon accept counter,
  SYN to a non-member increments the explicit 5432 drop counter, and
  a subsequent DNS failure keeps the set contents unchanged.
- Remaining activation gate: Boot e2e / staging on the VM proving
  Neon egress with the populated sets + relay directionality both
  ways, in its own generation with its own GO. Host DNS resolution
  uses the host resolver path (same as apt/git egress); the local
  Unbound container starts with the app, after this unit, so it
  cannot be the boot resolver — noted, not hidden.
- Relay directionality rules now sit before the generic bridge
  accepts, so rout -> admin drops on 80/443/5432 too (previously the
  generic accept won over the drop counter rule).
