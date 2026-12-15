# Phase 6A sovereign mail (Stalwart) — configuration, not deployment

Nothing in this directory is deployed. No DNS, MX, or live mail changes
happen from this PR; cutover needs its own explicit akkoord after staging
proof (see `docs/security/MAIL-EXIT-6A.md`).

## Shape

- **Stalwart Mail** is the 6A engine: SMTP submission (587 STARTTLS /
  465 implicit TLS), MX reception (25), IMAP/JMAP for member mailboxes,
  DKIM signing, DMARC/SPF alignment, DANE TLSA 3 1 1 (rollover controller
  in the 7C PR, model in `formal/mail-6a/DaneRollover.tla`), MTA-STS +
  TLS-RPT, SRS for alias forwarding, and the alias policy cache bounded
  by the 60 s revocation rule (`src/lib/mail/alias-engine.ts`).
- The app talks to it only through the uniform transport layer
  (`src/emails/transport.ts`): `MAIL_TRANSPORT=6a-direct` selects the
  Stalwart submission service, `infomaniak-smtp` the current Infomaniak
  path. There is no cross-provider fallback in either direction.
- Alias operations go through the internal sidecar contract
  (`MAIL_ALIAS_PROVIDER=stalwart`, `MAIL_6A_ALIAS_ENDPOINT`): the sidecar
  applies create/pause/delete to the Stalwart directory under the
  alias-engine state machine and acks with the alias; the app fails
  closed on any mismatch. ImprovMX stays the default until cutover.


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

- `stalwart.toml.example` — annotated configuration template. Every
  secret is a placeholder; real values come from SOPS/age into tmpfs at
  deploy time, never from this repo. The exact Stalwart version and
  image digest are pinned at deploy time (digest-pinned, Cosign-verified
  per the Phase 5 image policy); config keys must be re-validated
  against that pinned version on staging before any MX change, because
  Stalwart's config schema evolves between releases. This template is
  the reviewed intent (ports, TLS, DKIM, limits), not a claim that it
  was booted.
