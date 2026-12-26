# Zero-loss MX cutover runbook — ImprovMX/Brevo exit (Exit E)

Status: **prepared, not executed.** Every numbered step that touches
live DNS, mail, flags or providers needs its own explicit akkoord.
Defaults today: `MAIL_TRANSPORT=infomaniak-smtp`,
`MAIL_ALIAS_PROVIDER=disabled` (fail-closed; aliases pending),
`MAIL_EGRESS_MODE=direct`. Desired
state lives in `domains.json` + `dns-desired.json`; the gate is
`infra/scripts/mail-exit-check.py --apply-ready` (refuses placeholders).

## Hard gates before any MX change

1. **Port 25 + PTR answer.** Infomaniak confirms outbound+inbound
   port 25 and forward-confirmed PTR for mx1/mx2 IPs, **or** the
   WireGuard EU relay (`wireguard/`) is provisioned with PTR control.
   Until one of these is proven, cutover waits — this is the known
   external blocker, not a code gap.
2. **Staging proof.** Pinned Stalwart booted on staging with the
   generated plan (`infra/scripts/stalwart-ci.py`, container-CI proven
   in `.github/workflows/mail-stalwart.yml`), external validators pass
   SPF/DKIM (Ed25519 + RSA-2048)/DMARC/DANE/MTA-STS on a test domain.
3. **Alias reconciliation.** ImprovMX alias export diffed against the
   alias-engine desired set; conflicts resolved manually, never
   overwritten (sync plan from #99). Member aliases
   (`username@rout.be`) enumerated from the database, destinations
   confirmed.
4. **DMARC rua soak.** For domains whose desired state tightens today
   (maximilien.site: no DMARC -> reject; send.rout.be: p=none ->
   reject), aggregate reports prove no legitimate sender is missed
   before the tightening record is published.

## Sequence (zero-loss by construction)

1. **T-48h:** lower MX/SPF/DKIM/DMARC TTLs to 300 on all seven zones.
   No record values change yet. Verify propagation from two resolvers.
2. **Publish-before-sign:** publish dual DKIM selectors (Ed25519 +
   RSA-2048, OpenBao-generated), `_mta-sts` TXT + policy host in
   `testing` mode, TLS-RPT, and DANE TLSA for mx1/mx2. Wait full
   propagation. Signing/MX still on the old path; nothing can break.
3. **Add, don't swap:** add `30 mx1.rout.be` / `40 mx2.rout.be` below
   the existing MX (ImprovMX on dlp.li, Infomaniak elsewhere).
   Stalwart accepts and queues/forwards for every domain; prove with
   external test mail to each role mailbox and a sample of aliases.
4. **Outbound first, system stream:** flip `MAIL_TRANSPORT=6a-direct`
   for system mail only; watch bounce/complaint/DMARC rua for 48h.
   Then auth stream. Brevo/SES records stay published during soak.
5. **Egress decision:** if port 25/PTR on Infomaniak is proven, stay
   `MAIL_EGRESS_MODE=direct`; otherwise flip to `wireguard-relay`
   and re-prove PTR/SPF/DKIM alignment from the relay IP.
6. **MX swap window:** promote mx1/mx2 to 10/20, demote old MX to
   50 (never delete in the same step). Old provider keeps accepting
   and forwarding for 7 days, so a sender with a stale cache still
   delivers; Stalwart queue is the single sink. Monitor both queues
   hourly; zero messages may sit undelivered > 1h without alarm.
7. **Enforce:** MTA-STS `testing` -> `enforce` (policy files in
   `mta-sts/`), DMARC tightening records for maximilien.site and
   send.rout.be, SPF to exactly `v=spf1 mx -all`. One domain at a
   time, dlp.li last (highest forwarding volume).
8. **Soak 7d:** DMARC rua + TLS-RPT clean, no queue growth, alias
   revocation <= 60s spot-checked, bounce circuit breaker exercised
   with a controlled bad destination.
9. **Decommission (separate akkoord):** remove old MX records, raise
   TTLs to 3600, `MAIL_ALIAS_PROVIDER=stalwart`, export final
   ImprovMX state for the archive, then delete ImprovMX/Brevo
   accounts, DNS records and API keys. Deletion PR removes the
   legacy drivers from code only after this step is proven live.

## Rollback

- Steps 1-5: revert the single flag/record changed; old path is
  untouched and still authoritative.
- Step 6-7: re-promote old MX (still published at priority 50,
  TTL 300); Stalwart drains its queue to the old provider via SRS
  forwarding. No message is deleted in any rollback path.
- After step 9 there is no rollback, only forward-fix — which is why
  decommission is its own akkoord after a clean soak.

## What this runbook never does

- No catch-all, on any domain, at any step.
- No plaintext fallback for DANE/MTA-STS-enforcing peers.
- No secret values in repo, DNS or tickets; DKIM private keys stay in
  OpenBao, delivered as tmpfs files.
- No bulk alias overwrite: conflicts are manual, tombstoned aliases
  are never reissued.

## Warmup schema (before step 4, outbound-first)

Per sending domain and per stream (`auth` and `system` warm separately;
the auth stream is never warmup traffic — real auth mail only, capped by
the same table). Caps are desired state in `domains.json`
(`policy.warmup`), validator-pinned monotonic, day-1 cap <= 50:

| Day | Max per domain per day |
|---|---|
| 1 | 50 |
| 2 | 100 |
| 3 | 250 |
| 4 | 500 |
| 5 | 1000 |
| 6 | 2500 |
| 7 | 5000 |

- Seed list per major receiver (Gmail, Outlook, Yahoo, iCloud, Proton)
  checked daily for inbox/spam placement before raising the cap.
- Automatic pause (no cap raise, hold queue, alarm) at bounce rate
  > 2% or complaint rate > 0.1% on any stream/domain, or any DMARC
  rua failure spike. Resume only after the cause is named in the
  cutover log; never resume by raising thresholds.
- Warmup traffic is real system mail only; no synthetic bulk to seeds
  beyond the seed-list checks.

## BIMI / CAA / DNSSEC / MTA-STS max_age (desired state, gated)

- **DNSSEC first:** every zone signed (ECDSA P-256 or Ed25519), DS at
  the registrar, AD bit verified from two resolvers, before DANE TLSA
  publication in step 2. `dns-desired.json` carries
  `REPLACE_DNSSEC_DS_DIGEST` per zone; `--apply-ready` refuses until
  the real DS digests replace them.
- **CAA:** desired records allow only `letsencrypt.org` (issue +
  issuewild, iodef postmaster@rout.be). Publish only after the CA
  inventory proves no other CA renews any host in the zone
  (`policy.caa.publish_gate`); an LE-only CAA published early breaks
  a Vercel/other-CA renewal. Publication is its own akkoord step.
- **BIMI:** `default._bimi` desired records exist for the four sending
  domains with the self-hosted SVG Tiny-PS logo
  (`https://rout.be/brand/bimi.svg`) and `a=PENDING_BIMI_CERT_DECISION`.
  Activate only after the DMARC p=reject pct=100 soak with clean rua
  reports, and after the CMC-vs-VMC decision; BIMI never gates the
  mail cutover itself.
- **MTA-STS max_age:** 86400 during the enforce soak; raise policy
  files to 604800 only after the 7d soak (step 8) is clean, one
  domain at a time, bumping the `_mta-sts` TXT id each time.

## Verplicht staging-runbook (gate vóór activatie, 2026-12-15)

De CI-containerproof draaide Stalwart met een **self-signed ephemeral
certificaat** en zonder extern port-25/PTR-bewijs. Dat zijn expliciete
gaps, geen activatiebewijs. Vóór enige MX-/transportwijziging moet op
staging, met bewijs in het activatiedossier, worden aangetoond:

1. Echt CA-certificaat (ACME) op mx1/mx2, DANE TLSA 3 1 1 matcht de
   echte SPKI, MTA-STS `enforce` door de staging-container geserveerd.
2. Inbound én outbound port 25 + forward-confirmed PTR (Infomaniak
   dc4-a antwoord of WireGuard-relay), externe SMTP-handshake
   STARTTLS TLSv1.3, 465/587, dual DKIM (Ed25519 + RSA) cryptografisch
   geverifieerd door een externe validator, DMARC-alignment.
3. Geen placeholders (`REPLACE_*`) in dns-desired; recovery-admin
   alleen via tmpfs/secret, niet als blijvende env.

Zolang een punt openstaat blijft mail op het huidige pad; geen
DNS-, MX- of providerwijziging zonder apart akkoord per punt.
