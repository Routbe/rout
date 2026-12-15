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

## Exit E — all domains, desired state + cutover gate

- `domains.json` — register of every owned domain (rout.be,
  send.rout.be, dlp.li, maximilien.brussels, maximilien.site,
  delplanche.com, delplanche.cloud; ik.me is not owned and stays
  out): role mailboxes, member-alias policy (exact
  `username@rout.be`, never catch-all), transactional streams,
  feature-flag defaults that preserve today
  (`MAIL_TRANSPORT=infomaniak-smtp`, `MAIL_ALIAS_PROVIDER=improvmx`,
  `MAIL_EGRESS_MODE=direct|wireguard-relay`).
- `dns-desired.json` + `mta-sts/*.txt` — desired DNS per domain:
  MX mx1/mx2, SPF `v=spf1 mx -all`, DMARC p=reject/sp=reject/
  pct=100/strict alignment, dual Ed25519+RSA-2048 DKIM selectors per
  stream, MTA-STS enforce, TLS-RPT, inbound DANE TLSA 3 1 1, PTR,
  null MX for rout.dlp.li. Placeholders only; nothing is live.
- `infra/scripts/mail-exit-check.py` — fail-closed validator
  (`--check` in CI via infra tests; `--apply-ready` refuses while
  any placeholder or the port-25/PTR proof is outstanding).
- `CUTOVER-RUNBOOK.md` — zero-loss MX sequence (add-don't-swap,
  old MX demoted not deleted, 7d soak, rollback per step).
- `wireguard/` — EU relay shape for the port-25-blocked case:
  PROXY v2 inbound, relay-IP egress with PTR, queue holds on tunnel
  failure, never a provider fallback.
- Queue and mailbox storage are encrypted at rest with OpenBao
  Transit-wrapped DEKs; DKIM private keys live in OpenBao and rotate
  by dual-selector publication. Outbound DANE + MTA-STS are enforced;
  no plaintext fallback for enforcing peers.
