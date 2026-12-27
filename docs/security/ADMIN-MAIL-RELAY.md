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
  `rout-neon-pg.service` (`scripts/rout-neon-pg-resolver.py`) through
  all of these gates, no fallback path:
  - endpoint hostnames only from `DATABASE_URL` in the rout +
    rout-admin tmpfs runtime envs (union; credentials/hostname never
    logged, counts-only markers), shape
    `ep-<id>[-pooler].[c-<n>.]<region>.aws.neon.tech` on 5432 (the
    `c-<n>` cell label is the shape Neon actually serves today,
    verified against the live endpoint 2026-12-27; the older
    5-label form stays accepted), region must equal the pinned
    region (eu-central-1) — another Neon region is a config error,
    widening is a reviewed PR;
  - A/AAAA come only from the **local validating Unbound**
    (`127.0.0.1:53`, `rout-unbound.service` starts it before this
    unit; validator module + root trust anchor,
    `harden-dnssec-stripped`, `val-permissive-mode: no`) over the
    wire with DO+AD set. No getaddrinfo/host-resolver/
    public-recursive fallback exists in the code. DNSSEC-strict
    (AD bit required) applies wherever a zone demonstrably signs —
    and the Neon endpoint zone demonstrably does not: checked
    2026-12-27 through two independent validating resolvers,
    `neon.tech` is signed (DS/DNSKEY/RRSIG, AD) but the
    `aws.neon.tech` delegation has no DS (signed NSEC proof of
    absence in the parent, AD on that proof) and no DNSKEY, so
    endpoint A/AAAA return AD=0 without RRSIG while signed
    controls return AD=1. Requiring AD would be a permanent boot
    lockout, so for the `aws.neon.tech` suffix only
    (`DNSSEC_INSECURE_SUFFIXES`, evidence-dated in code) a NOERROR
    answer without AD is accepted as the validator proved it — an
    insecure, provably unsigned delegation — and logged
    `dnssec=insecure_unsigned_zone`, never as validated. Bogus or
    stripped signatures still SERVFAIL at the validator and keep
    last-good. If Neon starts signing, AD appears on its own, the
    marker flips to `dnssec=ad`, and deleting the insecure-suffix
    entry (AD mandatory) is a reviewed PR. Neon-phase identity is
    therefore validating resolver (bogus refused) ∩ pinned EU
    CIDRs + `sslmode=verify-full` pinned CA below: DNS locates,
    TLS identifies;
  - every resolved address must **intersect the pinned Neon EU
    CIDRs** (`neon-eu-cidrs.json`: AWS-published AMAZON prefixes for
    eu-central-1, collapsed, ip-ranges.json syncToken pinned in git,
    pin refused when older than 180 days). Neon publishes no proxy
    CIDRs, so this is the EU envelope (~5.4M IPv4 addresses), not a
    Neon-only range — server identity is the TLS pin below, this
    gate bounds where a resolved name may point. One address
    outside the pin refuses the whole answer;
  - every address global unicast (rebinding refused whole);
  - **TTL capped** at 300s effective, 2-minute timer re-resolves
    inside it, 600s rotation grace for the same endpoint set.
  The replace is one nft transaction (`nft -c` pre-check, then a
  single `nft -f -` flush+add both families): packets see the old
  set or the new set, never a half-populated one.
- DB TLS identity is pinned separately in `rout-secrets.py`: a Neon
  `DATABASE_URL` leaves the secrets step as `sslmode=verify-full`
  (rewritten, duplicates/libpq file parameters stripped,
  `channel_binding` kept) with `DATABASE_TLS_CA_PEM` injected from
  the bundle `tls/neon-root-ca.pem` — ISRG Root X1 + X2 (Neon chains
  to X2, cross-signed by X1), SHA-256 fingerprints checked in code,
  **never the OS store**. `src/lib/db-tls.ts` then verifies chain +
  hostname with `rejectUnauthorized: true` and no downgrade. A
  bundle carrying its own `DATABASE_TLS_*` next to a Neon URL fails
  closed; a non-Neon URL (future EU PostgreSQL internal CA) is
  untouched. Note: this adds one runtime env name
  (`DATABASE_TLS_CA_PEM`) to both app envs, so custody name counts
  grow by 2 versus the gen59 bundle.
- Boot order: `nftables.service` (empty sets) → `rout-secrets.service`
  (tmpfs envs, TLS pin) → `rout-unbound.service` (validating DNS,
  `--wait` health) → `rout-neon-pg.service`
  (`Before=rout-single.service`) → app. Failure (validator
  SERVFAIL/DNS/pin/intersection) never widens: fresh last-good from
  `/var/lib/rout/neon-pg/last-good.json` (0600, survives reboot,
  filtered through today's pin) is re-applied, exit 0 degraded with
  `alert=degraded` marker; last-good older than 1h exits 1 so
  `OnFailure=rout-alert@` fires; older than 12h it expires, the sets
  are flushed empty (fail-closed) and the run exits 1. No last-good:
  sets stay empty, exit 1. Config errors fail loud without touching
  the sets.
- Every generation: `install_bundle`'s table replace wipes the sets,
  so rout-pull `activate()` enables unbound + resolver + timer,
  starts Unbound (log-only), then the resolver strict (failure
  aborts into rollback) before `restart rout-single`; the rollback
  path repopulates the same way. `install.sh` enables the same order.
- CI proof (`ci/test-neon-pg-resolver.py` + `ci/test-db-tls-pin.py`,
  single-sovereign workflow): wire-parser negatives (AD-less under
  strict, SERVFAIL even for the unsigned suffix, off-chain),
  unsigned-Neon boot with no last-good (lockout regression),
  real `c-<n>` host shape + legacy shape, intersection/rebinding/
  region refusal, TTL cap, last-good degraded/stale/expired, grace,
  TLS-pin rewrite on the real host shape + fingerprint tamper
  refusal; plus real nft + a fake validating DNS server on the wire
  (named boundary) and a real packet proof from a `br-*` netns —
  member SYN accepts, non-member SYN hits the counted 5432 drop,
  AD-less answer afterwards applies fresh, SERVFAIL after that
  keeps last-good.
- Remaining activation gates, staging/Boot-e2e in its own generation
  with its own GO: (1) through the VM Unbound the real endpoint
  resolves NOERROR with `dnssec=insecure_unsigned_zone` (AD=0 is
  the proven reality of the unsigned `aws.neon.tech` delegation,
  2026-12-27 — re-check then; if AD=1 appears instead, Neon
  started signing and the insecure-suffix entry comes out in a
  reviewed PR before activation) and a bogus-name control still
  SERVFAILs; (2) Neon egress with populated sets + relay
  directionality both ways; (3) app DB login under verify-full
  against the pinned roots (pooler + direct hostnames).
- Relay directionality rules now sit before the generic bridge
  accepts, so rout -> admin drops on 80/443/5432 too (previously the
  generic accept won over the drop counter rule).
