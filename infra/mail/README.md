# Phase 6A sovereign mail (Stalwart) — configuration, not deployment

Nothing in this directory is deployed. No DNS, MX, or live mail changes
happen from this PR; cutover needs its own explicit akkoord after staging
proof (see `docs/security/MAIL-EXIT-6A.md`).

## Shape

- **Stalwart Mail** is the 6A engine: SMTP submission (587 STARTTLS /
  465 implicit TLS), MX reception (25), IMAP/JMAP for member mailboxes,
  DKIM signing, DMARC/SPF alignment, DANE TLSA 3 1 1 (rollover controller
  in the 7C PR, model in `formal/mail-6a/DaneRollover.tla`), MTA-STS +
  TLS-RPT, and the alias policy cache bounded
  by the 60 s revocation rule (`src/lib/mail/alias-engine.ts`).
- The app talks to it only through the uniform transport layer
  (`src/emails/transport.ts`): `MAIL_TRANSPORT=6a-direct` selects the
  Stalwart submission service, `infomaniak-smtp` the current Infomaniak
  path. There is no cross-provider fallback in either direction.
- Alias operations go through the internal sidecar contract
  (`MAIL_ALIAS_PROVIDER=stalwart`, `MAIL_6A_ALIAS_ENDPOINT`): the sidecar
  applies create/pause/delete to the Stalwart directory under the
  alias-engine state machine and acks with the alias; the app fails
  closed on any mismatch. Until cutover the default is disabled:
  aliases stay `pending`, no third-party provider is called.


## Backup diode (Exit F)

The mail node backs up through the object-storage egress diode
only: client-side encrypted Stalwart export/snapshot, TCP/443 to
the pinned `object_storage_cidrs`, into the
`rout-stalwart-backup-exit-f` bucket with Object Lock COMPLIANCE.
No other egress exists for backup; an empty CIDR list means no
backup rule and the backup job must alarm, not improvise a wider
path. Restore is a staging drill (fresh node, diode fixture CIDRs,
mailbox counts and DKIM selector continuity) before any MX change.
Port 25 in/out stays closed until Infomaniak proves outbound
TCP/25 and custom PTR in dc4-a (`mail_port25_enabled`); submission
and IMAPS do not depend on that proof.

## Files

- There is no TOML template anymore. Stalwart >= 0.16 does not read a
  monolithic `config.toml`: `config.json` holds only the data-store
  settings and every other setting is a configuration object in the
  data store, applied declaratively with `stalwart-cli apply` (NDJSON
  plan). The reviewed intent is therefore the generator
  `infra/scripts/stalwart-ci.py`, which renders the plan from
  `domains.json` + `dns-desired.json` + `mta-sts/*.txt` (domains,
  dual DKIM, role accounts, exact alias, MtaSts enforce, outbound
  DANE/MTA-STS TLS strategy, SenderAuth DMARC strict on port 25).
  Secrets never come from this repo: DKIM private keys are `File`
  secrets delivered into tmpfs (OpenBao in production, ephemeral
  openssl keys in CI), account passwords are ephemeral in CI.
- Pinned engine: `stalwartlabs/stalwart:v1.3.0` and
  `ghcr.io/stalwartlabs/cli:2.0.1`, linux/amd64 manifest digests in
  `infra/supply-chain/pins.json` + `images.lock.json`. Production
  nodes still pull only via the mirrored registry after cosign/SBOM
  verification; the digest pin is what CI proves.
- `.github/workflows/mail-stalwart.yml` — real-container CI: applies
  the generated plan twice (idempotency) to the pinned container in
  recovery mode, restarts it normally, and proves SMTP TLS
  (465 implicit, 587/25 STARTTLS, no AUTH before STARTTLS),
  authenticated test mail, exact-alias routing with
  unknown/disabled/plus-address refusals, dual Ed25519+RSA-2048 DKIM
  sign + cryptographic verify (tamper refused), the MTA-STS enforce
  policy served by the container, DANE TLSA 3 1 1 generated from the
  container certificate SPKI, DMARC reject/strict alignment, and
  management-API read-back of the applied settings. Loopback ports
  and ephemeral credentials only; no live DNS/mail contact.

## Exit E — all domains, desired state + cutover gate

- `domains.json` — register of every owned domain (rout.be,
  send.rout.be, dlp.li, maximilien.brussels, maximilien.site,
  delplanche.com, delplanche.cloud; ik.me is not owned and stays
  out): role mailboxes, member-alias policy (exact
  `username@rout.be`, never catch-all), transactional streams,
  feature-flag defaults that preserve today
  (`MAIL_TRANSPORT=infomaniak-smtp`, `MAIL_ALIAS_PROVIDER=disabled`,
  `MAIL_EGRESS_MODE=direct|wireguard-relay`).
- `dns-desired.json` + `mta-sts/*.txt` — desired DNS per domain:
  MX mx1/mx2, SPF `v=spf1 mx -all`, DMARC p=reject/sp=reject/
  pct=100/strict alignment, exactly one active dual Ed25519+RSA-2048 DKIM pair per domain
  (`default-ed25519`/`default-rsa`; Stalwart keeps at most one active
  key per algorithm, so per-stream selector pairs cannot all sign —
  stream separation lives in accounts/queues/egress), MTA-STS enforce, TLS-RPT, inbound DANE TLSA 3 1 1, PTR,
  null MX for rout.dlp.li. Placeholders only; nothing is live.
- `infra/scripts/mail-exit-check.py` — fail-closed validator
  (`--check` in CI via infra tests; `--apply-ready` refuses while
  any placeholder or the port-25/PTR proof is outstanding).
- `CUTOVER-RUNBOOK.md` — zero-loss MX sequence (add-don't-swap,
  old MX demoted not deleted, 7d soak, rollback per step).
- `wireguard/` — EU relay shape for the port-25-blocked case:
  PROXY v2 inbound, relay-IP egress with PTR, queue holds on tunnel
  failure, never a provider fallback.
- DKIM private keys live in OpenBao and rotate by dual-selector
  publication (publish new pair, propagate, switch the active pair,
  keep the old selectors published for in-flight verification).
  Outbound DANE + MTA-STS are applied whenever the recipient
  publishes them, invalid certificates are never accepted, and the
  outbound strategy never retries under an invalid-TLS fallback, so
  enforcing peers get no plaintext or invalid-cert downgrade.
- Honest boundaries the container CI does not prove: external alias
  forwarding with SRS envelope rewriting and ARC sealing are not
  Stalwart-native (Stalwart verifies ARC; it does not seal, and it
  does not SRS-rewrite forwarded mail) — that remains sidecar/
  forwarding-layer work before any dlp.li cutover. Queue/storage
  encryption at rest is likewise an infra-layer property (blob
  encryption + OpenBao Transit-wrapped volume DEKs), not a Stalwart
  config key, and is not claimed by the CI proof. Port 25 + PTR on
  Infomaniak (or the WireGuard relay) remains the external cutover
  blocker.
