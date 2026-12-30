# ROUT / Delplanche — ImprovMX exit (dogfood cutover incl. dlp.li)

Starting facts: ImprovMX code purged from production in gen55; the
`dlp.li` MX records still point at ImprovMX, so inbound mail for that
domain still transits a third party. Target zone:
`dns/zones/dlp.li.target.zone` (own MX in `rout-prod-mail`, SPF `-all`,
DMARC `p=reject`, dual DKIM, DANE TLSA, MTA-STS, TLS-RPT).

## Principle: dogfood first, then flip

1. Stand up `rout-prod-mail` receive path for a test subdomain first
   (e.g. a dedicated test host under `routmail.eu` profile B), prove
   receive → store → IMAPS read, spam/virus filtering, and bounce
   behaviour with external senders.
2. Publish `dlp.li` target records except MX (SPF/DKIM/DMARC/DANE) with
   low TTL (300) at least 48h before the MX flip; verify from external
   resolvers. DMARC starts at `p=reject` only because alignment is proven
   in step 1 — if reports show a legitimate sender, fix the sender, never
   weaken DMARC to `p=none` as a shortcut.
3. Lower `dlp.li` MX TTL to 300, wait one old-TTL period.
4. Flip MX to `mx.dlp.li` (own mail project). Keep ImprovMX forwarding
   configured but unreferenced during observation.
5. Observe 7 days: inbound volume parity, DMARC aggregate reports,
   TLS-RPT, queue/bounce logs. Send/receive test matrix from at least
   three external providers.
6. Remove ImprovMX domain/aliases, then close the account. Separate GO.
   Raise MX TTL back to 3600.

## Rollback

MX flip is reversible within the 300s TTL: point MX back to ImprovMX
(still configured during observation). Mail accepted by the own server in
the window stays readable via IMAPS; no mail is deleted on rollback.
Account closure (step 6) is the only irreversible step and happens last.

## Gates that block

- Dogfood receive path unproven (no external-sender test matrix).
- DKIM signing not verified by an external checker for both selectors.
- `rout.dlp.li` admin host affected: admin origin records must be
  byte-identical before/after; this cutover touches MX/SPF/DKIM/DMARC
  only, never the admin A/AAAA or its CAA.
