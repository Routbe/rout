# ImprovMX + Brevo exit (Phase 6A) — staged, fail-closed

Status: code/config/tests only. Nothing live changed: no DNS, MX, mail,
Vercel or Infomaniak mutation. Defaults preserve today's behaviour, so
merging this PR cannot break live auth mail; the exit itself is a later
cutover with its own akkoord.

## What exists after this PR

1. **Uniform transport layer** (`src/emails/transport.ts`): exactly
   `6a-direct` (own Stalwart submission) and `infomaniak-smtp`.
   `MAIL_TRANSPORT`, when set, must be one of those two; `brevo`,
   `postmark` or a typo refuse to send. A selected-but-incomplete
   transport refuses; there is no cross-provider fallback. The Brevo
   driver is reachable only via the legacy `MAIL_PROVIDER=brevo` while
   `MAIL_TRANSPORT` is unset. An unrecognised legacy `MAIL_PROVIDER`
   keeps today's infomaniak behaviour with a logged warning (production
   currently carries such a value); setting `MAIL_TRANSPORT` removes
   that leniency.
2. **Stalwart engine config** (`infra/mail/`): annotated template +
   intent (submission/MX/IMAP, DKIM per stream, DANE, MTA-STS, SRS).
   Not booted; schema must be re-validated against the pinned version
   on staging.
3. **Alias engine** (`src/lib/mail/alias-engine.ts`): pure state machine
   implementing the `formal/mail-6a/AliasLifecycle.tla` invariants
   (60 s revocation bound, epoch tokens, tombstone-never-reissue,
   breaker never touches system mail, SRS-verified bounces only) plus
   an idempotent desired-vs-actual sync plan with conflict-never-
   overwrite. `MAIL_ALIAS_PROVIDER=stalwart` routes alias operations to
   the internal sidecar contract; unset/empty disables provisioning
   (aliases stay `pending`) — there is no code default and no
   third-party alias provider left in code (purge PR, gated below).
4. **Opt-in OpenPGP/WKD** (`src/emails/pgp.ts`): per-mail
   `pgp: { mode: "required" | "preferred", armoredPublicKey? }`.
   WKD discovery (advanced then direct, HTTPS only, size-capped), key
   validation (user-ID match, not revoked/expired, encryption subkey),
   RFC 3156 PGP/MIME with a generic outer subject. `required` never
   falls back to plaintext and never uses the Brevo route; `preferred`
   downgrades only when no key is published, never on an invalid key.

## Cutover sequence (later, each step own akkoord)

1. Staging: boot pinned Stalwart, validate config schema, deliver to
   test domains, prove DKIM/SPF/DMARC/DANE/MTA-STS with external
   validators; rehearse alias sync plan against a directory snapshot.
2. Set `MAIL_TRANSPORT=infomaniak-smtp` in production (removes legacy
   leniency, proves the layer), then delete `MAIL_PROVIDER` + Brevo
   names and revoke the Brevo key.
3. Point `MAIL_TRANSPORT=6a-direct` at staging-proven submission for
   system mail first, then auth mail; watch bounce/complaint rates.
4. `MAIL_ALIAS_PROVIDER=stalwart` after MX cutover; export the legacy
   forwarder's aliases, reconcile with the sync plan (conflicts
   manual), then remove its DNS/API key. **dlp.li gate (verified
   2026-12-24 via public DoH): dlp.li MX still points at the legacy
   forwarder (mx1/mx2, SPF includes it), while rout.be MX/SPF are
   Infomaniak-only. The code purge therefore must not merge/deploy —
   and the key must not be revoked — until dlp.li alias/forwarding
   is migrated or consciously dropped; existing dlp.li aliases keep
   receiving only while that MX and those aliases stay in place.**
5. Deletion PR: remove `brevo-driver.ts` and the DMARC-guard Brevo
   path. The legacy alias client and its env name are already purged
   from code by the purge PR (CI gate
   `scripts/check-no-improvmx.ts`); the env name stays classified
   `dead-remove` until the live bundle drops it after the dlp.li gate.

## Honest gaps

- Stalwart itself is not deployed or boot-tested here; the template is
  reviewed intent, and the sidecar that applies alias operations to the
  Stalwart directory still has to be built against the pinned version.
- PGP opt-in has no user-facing toggle yet; callers pass `pgp` options.
  WKD publication for `@rout.be` addresses is a DNS/hosting step, not
  part of this PR.
- Brevo code remains until the deletion PR in step 5; the legacy
  alias client is purged from code but its merge/deploy and key
  revocation wait on the dlp.li gate in step 4. This PR
  makes the exit possible and fail-closed, it does not claim the exit
  already happened.

## Exit E addendum (all domains, prepared not executed)

The full Stalwart desired state for every owned domain now lives in
`infra/mail/` (`domains.json`, `dns-desired.json`, `mta-sts/`,
`wireguard/`, `CUTOVER-RUNBOOK.md`) with a fail-closed validator
(`infra/scripts/mail-exit-check.py`, mutant-tested in
`infra/tests/test_mail_exit.py`): DMARC reject/strict, SPF `-all`,
dual Ed25519+RSA-2048 DKIM with OpenBao dual-selector rotation,
MTA-STS enforce, DANE TLSA 3 1 1 inbound+outbound, no catch-all,
SRS/ARC forwarding, encrypted queue/storage at rest, and a
WireGuard EU relay behind `MAIL_EGRESS_MODE` for the case Infomaniak
blocks port 25 or PTR. Defaults preserve today; the zero-loss MX
cutover still waits on staging proof plus the Infomaniak port-25/PTR
answer (or a provisioned relay), each live step with its own akkoord.
### Container-CI rework

The TOML template is gone: Stalwart >= 0.16 reads only `config.json`
(data-store settings) plus configuration objects applied with
`stalwart-cli apply`. `infra/scripts/stalwart-ci.py` now generates that
plan from the desired state, and `.github/workflows/mail-stalwart.yml`
proves it against the pinned `stalwartlabs/stalwart:v1.3.0` container
(linux/amd64 digest in `infra/supply-chain/pins.json`): plan applied
twice in recovery mode (idempotent), SMTP TLS on 465/587/25,
authenticated test mail, exact-alias routing with
unknown/disabled/plus-address refusals, dual Ed25519+RSA-2048 DKIM
sign + cryptographic verify, MTA-STS enforce policy served by the
container, DANE TLSA 3 1 1 from the container certificate, and DMARC
reject/strict alignment. Exactly one active dual DKIM pair per domain
(`default-ed25519`/`default-rsa`): Stalwart keeps at most one active
key per algorithm, so the earlier per-stream selector pairs could
never all sign. SRS envelope rewriting, ARC sealing and
queue/storage encryption at rest are not Stalwart-native and are not
claimed by this proof; they remain sidecar/infra-layer work. Nothing
here is deployed and no live DNS/mail changed.
