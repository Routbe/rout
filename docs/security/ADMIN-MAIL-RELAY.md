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

## nftables egress pinning (foundation, not activatable yet)

- The generic `br-* tcp {80,443,5432}` accept is gone: 5432 egress is
  pinned to the `neon_pg4`/`neon_pg6` nft sets (Neon endpoint) plus
  the future EU-PostgreSQL private subnet `10.10.4.0/24` (Pad A,
  mTLS enforced by `pg_hba clientcert=verify-full` there — nftables
  cannot verify certificates). Intra-bridge 5432 (CI/local PG) stays.
- The sets ship **empty = fail-closed**. Activation gate, in order:
  host resolver populates the sets from the `DATABASE_URL` endpoint
  (A/AAAA, TTL-bounded refresh, atomic replace, counters visible),
  Boot e2e proves Neon egress + relay directionality both ways, then
  this ruleset may ride a generation. Merging/deploying before the
  resolver exists breaks Neon egress by design.
- Relay directionality rules now sit before the generic bridge
  accepts, so rout -> admin drops on 80/443/5432 too (previously the
  generic accept won over the drop counter rule).
