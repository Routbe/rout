# Exit/cutover-runbook — Neon/Vercel naar Zwitserse eigen stack (Fase 5/6A)

Status: **voorbereiding, niets uitgevoerd.** Dit document is de enige
overkoepelende volgorde voor de exit; de deelontwerpen blijven leidend
voor hun onderdeel en worden hier niet gedupliceerd:

- PostgreSQL 18 + rolmodel + dump/restore-fallback:
  [`SELFHOST-PG18-CUTOVER.md`](SELFHOST-PG18-CUTOVER.md),
  [`../infra/postgres-ha/README.md`](../infra/postgres-ha/README.md)
  (strict `remote_apply`, gate G9 beslist 2026-12-14)
- OpenBao Transit + rewrap-ceremonie:
  [`security/OPENBAO-TRANSIT.md`](security/OPENBAO-TRANSIT.md)
  (db/0330 live in legacy-modus; transit-flip nog niet gedaan)
- Mail-exit (ImprovMX/Brevo → Stalwart/Infomaniak):
  [`security/MAIL-EXIT-6A.md`](security/MAIL-EXIT-6A.md)
- Storage-exit (Scaleway → Infomaniak):
  [`security/STORAGE-EXIT-INFOMANIAK.md`](security/STORAGE-EXIT-INFOMANIAK.md)
- DANE-rollover + DNS-as-code:
  [`security/DANE-MIRROR-7C.md`](security/DANE-MIRROR-7C.md),
  [`../infra/dns/README.md`](../infra/dns/README.md)
- Edge/admin-gate: [`../infra/edge/README.md`](../infra/edge/README.md),
  [`security/ADMIN-ISOLATION.md`](security/ADMIN-ISOLATION.md)
- Post-cutover gates: [`security/COMPLIANCE-GATE.md`](security/COMPLIANCE-GATE.md),
  [`security/ROUT-VERIFY.md`](security/ROUT-VERIFY.md)
- Neon-exit-engine (logische replicatie, Merkle-rijchecksum 0 drift,
  drain < 5s, mTLS + SCRAM-SHA-256-PLUS met 15-minuten OpenBao-materiaal):
  [`security/NEON-EXIT-ENGINE.md`](security/NEON-EXIT-ENGINE.md)
  (`infra/neon-exit/`, CI-bewijs met twee PG18 onder schrijflast)
- ZK-activatie (0333) + rewrap na de exit:
  [`security/ZK-ACTIVATION-REWRAP.md`](security/ZK-ACTIVATION-REWRAP.md)
- Neon-decommission + crypto-wipe als slotstuk:
  [`security/NEON-DECOMMISSION.md`](security/NEON-DECOMMISSION.md)

Bindende keuzes die dit runbook niet heropent: own-edge dual-stack
**zonder Octavia** (floating-IP-paar + Caddy op beide edge-nodes),
2-node HA in gescheiden zones + witness, strict synchrone replicatie
(`synchronous_commit=remote_apply`, geen async-degradatie ooit),
passkeys-only, vault-KEK strikt buiten de admin-edge, geen enkele
live mutatie zonder expliciet akkoord van Jona per stap.

Mechanische bewaking: `infra/scripts/cutover-checklist.py` (dry-run
only, geen netwerk, geen execute-modus) kent elke gate hieronder bij
id, eist vers bewijs per gate en faalt gesloten. `verify-refs`
bewijst dat elk hier gerefereerd pad nog bestaat;
`infra/tests/test_cutover_runbook.py` houdt runbook en script in sync.

## Afhankelijkheden die vandaag nog open staan (eerlijk)

| # | Afhankelijkheid | Gate-id | Blokkeert |
|---|---|---|---|
| 1 | Infomaniak-ticket `INK-WZY-83648-794` beantwoord en uitkomst verwerkt | `ticket-ink` | provisioning-beslissingen die op het antwoord wachten |
| 2 | App-credential `rout-staging-automation` via secure page geleverd, daarna read-only geverifieerd; secret nooit in chat/git/env-bestand | `credential-delivered` | elke OpenStack-automatisering |
| 3 | Quota bewezen voldoende (ports-quota was krap voor HA: 20) | `quotas-ports` | node-/netwerkcreatie |
| 4 | Ceph S3 Object Lock COMPLIANCE 30d + private endpoint op staging bewezen | `object-lock-proven` | pgBackRest-productie-repo |
| 5 | OpenBao-cluster + key-ceremonie op staging (Shamir 5/3), policies uit `deploy/openbao/policies/` | onderdeel van `openbao-rewrap-zero` | transit-flip |
| 6 | Stalwart gepind + geboot op staging, alias-sidecar gebouwd | `mail-staging-proven` | MX-cutover |
| 7 | Storage presigned/publicRead-callers omgezet (avatars/badges/shared-files) | onderdeel van `storage-migrate-verified` | `STORAGE_PROVIDER`-flip |
| 8 | Ceiling-PRs #103–#112 | — | **geen** cutover-blocker; apart mergen, daarna gates opnieuw draaien |

Zolang 1 of 2 open staat is er geen T0. Dat is geen vertragingstactiek:
zonder credential is er geen automatisering en zonder ticketantwoord
worden provisioning-keuzes gegokt, en gokken is hier verboden.

## Rollen en beslislog

- **Operator**: voert stappen uit, één tegelijk, kondigt elke stap aan
  vóór uitvoering.
- **Verifier** (tweede paar ogen, niet de operator): controleert elke
  gate-uitkomst tegen de drempel in dit document en tekent het
  beslislog af. Geen zelfverificatie.
- **Comms**: statusbericht en onderhoudsmelding (sjablonen onderaan).
- **Jona**: akkoord per mutatiestap (DNS, freeze, flip, decommission);
  een akkoord dekt alleen de genoemde stap en condities.
- Beslislog: tijdstip (CET), stap, verwachte uitkomst, gemeten
  uitkomst, beslissing, wie. Elke afwijking van dit runbook wordt
  gelogd als afwijking, nooit stilzwijgend genormaliseerd.

## Tijdlijn

### T-14d tot T-7d — staging bewijzen (geen productiecontact)

- [ ] Staging-stack volledig op `eu-staging.rout.be`: app + Caddy
  beide edge-nodes, PG18 Patroni/etcd strict, Valkey RAM-only,
  OpenBao, Stalwart, storage-buckets.
- [ ] `staging-pinnacle-v4` + `staging-pinnacle-v6`:
  `bun scripts/compliance-gate.ts --base https://eu-staging.rout.be
  --profile pinnacle` PASS 0 fails, apart geforceerd over IPv4 en
  IPv6, ongeproxied, openssl ≥ 3.5 voor de PQ-groepprobe.
- [ ] `staging-admin-gate`: `--profile admin` PASS 0 fails plus de
  negatieve mTLS-tests uit `infra/edge/README.md` (geen cert,
  service-CA-cert, verlopen, niet-allowlisted, geldige gate + foute
  passkey, geldige passkey zonder gate).
- [ ] `patroni-failover-drill` + `watchdog-proven`: activatiegates
  4–5 uit `infra/postgres-ha/README.md`, gemeten, niet aangenomen.
- [ ] `pitr-drill`: wekelijkse drill één keer volledig gedraaid met
  rij-aantallen, hash-chain en RLS-probe, zonder productie-KEK's.
- [ ] `restore-drill-neon-copy`: `scripts/pg18/cutover.sh
  dump|restore|verify` op een echte Neon-kopie; duur vastgelegd als
  gemeten fallback-RTO. `scripts/pg18/backup-drill.sh` groen.
- [ ] `mail-staging-proven`: DKIM/SPF/DMARC/DANE/MTA-STS met externe
  validators, alias-sync-plan tegen directory-snapshot geoefend.
- [ ] `rollback-rehearsed`: rollback (sectie hieronder) volledig
  geoefend op staging, binnen de drempels.
- [ ] `secrets-rotated-plan`: rotatielijst uit
  `SELFHOST-PG18-CUTOVER.md` ingevuld; alles nieuw op de doelhost,
  SOPS/age naar RAM-tmpfs, niets gekopieerd uit Vercel/Neon.
  Data-openende sleutels verhuizen uitsluitend via de
  Transit-rewrap, nooit als env-waarde.

### T-72h — data-paden klaarzetten

- [ ] Logische replicatie Neon → Swiss PG18 inrichten. Voorwaarden,
  elk eigen akkoord: logical replication op Neon aanzetten is een
  bewuste, effectief onomkeerbare stap met restart — alleen in dit
  venster, nooit als bijproduct. Pre-flight: replica identity per
  tabel, extensies-inventaris gelijk, geen large objects, DDL-freeze
  vanaf nu (geen migraties meer tot na T+24h; schema blijft op het
  dan-live niveau, nu 0334). De publicatie noemt elke tabel expliciet
  (`FOR ALL TABLES` geweigerd) en de engine-preflight
  (`infra/neon-exit/neon_exit.py`) weigert pk-loze tabellen zonder
  REPLICA IDENTITY FULL + allowlist, unlogged tabellen en
  DDL-drift tussen publisher en subscriber.
- [ ] Rollen/grants op doel aangemaakt (`infra/postgres-ha/postgres/roles.sql`
  + capability-model); replicatie kopieert geen rollen.
- [ ] `sequence-sync-plan`: sync-procedure op staging bewezen —
  sequences repliceren niet mee, dus expliciet:
  `select setval(seq, (select max(id) from tbl))` per sequence, daarna
  assertie `last_value > max(id)` voor elke sequence. Eén sequence
  onder `max(id)` = NO-GO (PK-collisies na cutover).
- [ ] Storage-migratie dry-run per bucket-kind gereviewd
  (`scripts/storage-migrate.ts`, dry-run is default).
- [ ] `caa-pinned` + `dnssec-ds` geverifieerd op de huidige zone,
  inclusief admin-host zonder CNAME-gat in DNSSEC.

### T-24h — DNS voorbereiden, nog niets omschakelen

- [ ] `ttl-lowered-60`: TTL van `rout.be`, `www`, `u`, wildcards en
  admin-host naar **60s**, bevestigd via 3 onafhankelijke resolvers.
  Pas 24h later mag T0 (oude TTL moet overal verlopen zijn).
- [ ] `dane-dual-publish`: nieuwe TLSA naast oude gepubliceerd via
  `infra/scripts/dane_rollover.py plan` (plan is read-only; apply
  vereist `--execute` + `DANE_EXECUTE_CONFIRM=yes` + eigen akkoord).
  Propagatiegate: ≥ oude TTL + **3600s** marge én 2 probes zien
  beide records. Switch alleen naar published én propagated.
- [ ] `backup-pre-cutover`: Neon-snapshot + `pg_dump`-manifest met
  SHA-256, rij-aantallen en audit-head, restore ervan geverifieerd.
- [ ] `comms-ready`: onderhoudsvenster aangekondigd (minstens 24h
  vooraf), sjablonen klaar, rollen benoemd.

### T-2h — go/no-go

- [ ] `python3 infra/scripts/cutover-checklist.py check --state
  evidence.json` → **GO** (alle 30 gates, vers bewijs). Eén NO-GO =
  venster afblazen en opnieuw plannen; er bestaat geen
  "GO met waarschuwingen".
- [ ] `logical-replication-lag`: `replay_lag < 1s` én
  `latest_end_lsn` gelijk aan publisher-WAL, 3 samples 60s uit
  elkaar, alle drie groen:

  ```sql
  -- doel (subscriber)
  select latest_end_lsn, latest_end_time from pg_stat_subscription;
  select replay_lag from pg_stat_replication; -- publisher-kant
  ```

- [ ] `rowcount-audit-baseline`: rij-aantallen per tabel +
  audit-hash-chain-head vastgelegd aan beide kanten, exact gelijk.
- [ ] `merkle-zero-drift`: Merkle-rijchecksum over alle gerepliceerde
  tabellen exact **0 drift** met identieke globale root
  (`infra/neon-exit/merkle_checksum.py`); rij-aantallen alleen zijn
  geen bewijs meer. Eén afwijkende rij = NO-GO, gelokaliseerd per
  tabel+pk.
- [ ] `drain-under-5s`: drain na write-freeze geoefend op staging en
  gemeten **< 5s** tot exacte LSN-gelijkheid; overschrijding tijdens
  T0 is abort R1, het budget wordt nooit verlengd.
- [ ] `mtls-scram-plus-15min`: doel-auth bewezen op staging — mTLS
  `clientcert=verify-full` met 15-minuten OpenBao-PKI-certificaat
  (CN = dynamische gebruikersnaam) plus SCRAM-SHA-256-PLUS
  (`channel_binding=require`) op een dynamische 15-minuten-lease
  van de OpenBao database-engine, geen statische login of
  wachtwoord ergens; negatieve matrix (geen cert, verkeerde CN,
  verlopen cert/lease, gerevokeerde lease, fout wachtwoord,
  plaintext) allemaal geweigerd.
- [ ] `openbao-rewrap-zero`: `bun scripts/kek-rewrap.ts` dry-run
  inventaris: legacy-tellingen **0** in alle tabellen inclusief de
  bekende sweep-blockers (`user_integrations`,
  `user_presence_connections`, webhook/calendar-credentials);
  niet-nul daar blokkeert de flip tot hun sweep bestaat.
- [ ] `storage-migrate-verified`: execute gedaan onder eigen
  akkoord, re-run **100% skip**, 0 checksum-mismatches, 0
  onopgeloste conflicten, bron onaangeroerd.
- [ ] `dns-verify-staging`: `python3 infra/scripts/verify-dns-cutover.py
  --name eu-staging.rout.be --phase staging --max-ttl 60
  --require-caa --require-dnssec --require-tlsa` groen, A+AAAA
  pariteit met verwachte adres-sets.
- [ ] `freeze-window-akkoord`: expliciet akkoord van Jona voor dit
  venster, met stop-condities letterlijk in het beslislog.

### T0 — cutover (minuut voor minuut, doel: freeze < 5 min)

1. **T0+0** Write-freeze aan: app in onderhoudsmodus (writes
   geweigerd met nette 503 + Retry-After, reads mogen door tot
   stap 4). Cron/systemd-timers gepauzeerd. Freeze-klok start.
2. **T0+1** Drain: wachten tot `latest_end_lsn` >= de
   freeze-WAL-positie én apply-lag 0. Budget: **5 seconden**
   (`drain-under-5s`); niet gedraineerd binnen het budget — ook
   niet als hij daarna alsnog inhaalt — → rollback R1 (freeze
   opheffen, subscription/publicatie droppen, niets omgeschakeld).
   Het budget wordt nooit tijdens de vlucht verlengd.
3. **T0+2** Sequence-sync uitvoeren + assertie elke sequence
   `> max(id)`. Eén falende assertie → R1.
4. **T0+3** Verificatie op doel: Merkle-rijchecksum exact 0 drift
   met identieke globale root (`merkle-zero-drift`), rij-aantallen
   exact gelijk aan baseline, audit-head exact gelijk,
   hash-chain-verificatie groen, RLS-probes
   (`scripts/pg18/probes.ts`) groen, rolprobes groen.
   Elke afwijking → R1. Geen "bijna gelijk".
5. **T0+4** OpenBao-rewrap-sweep in het freeze-venster:
   `bun scripts/kek-rewrap.ts --apply-env-to-transit`, daarna
   tweede sweep moet **0 wijzigingen** geven; inventaris opnieuw
   legacy = 0. Falen → R1 (env-modus blijft leidend, niets geflipped).
6. **T0+5** App op Swiss-stack starten met
   `ROUT_KEK_PROVIDER=openbao-transit`, statische KEK's afwezig;
   `bun scripts/verify-selfhost.ts` groen; smoke op staging-naam:
   profiel, OIDC-discovery, passkey-login, vault-open, upload/
   download, mail-verzending naar testadres.
7. **T0+6** DNS-switch (eigen akkoord, letterlijk): A+AAAA van
   `rout.be`/`www`/`u`/wildcards naar het floating-IP-paar, admin-host
   naar admin-edge. TTL blijft 60s. Dit is het **point of no
   return** zodra de eerste write op de Swiss-stack landt (zie
   rollback).
8. **T0+7** Freeze opheffen op de nieuwe stack. Freeze-duur
   vastleggen; doel < 5 min, harde grens **15 min** — wordt die
   vóór stap 7 overschreden, dan R1 in plaats van doordrukken.
9. **T0+10** Eerste post-gates (sectie hieronder) draaien;
   DANE-node-switch alleen als dual-publish-gate nog steeds groen is.

### T+15m / T+1h / T+4h / T+24h — bewaking met drempels

Meten tegen de pre-cutover baseline (7 dagen), verifier tekent af:

| Signaal | Drempel | Actie |
|---|---|---|
| 5xx-ratio | > 1% over 5 min, of > 0.5% over 15 min | incident; rollback-beoordeling R2 |
| p95-latency | > 2× baseline gedurende 10 min | incident, oorzaak vóór T+4h bekend |
| Passkey-login succes | < 99% bij ≥ 20 pogingen | incident; auth is nooit "bijna goed" |
| Health-schema | één afwijking | gate rood, direct onderzoeken |
| Compliance pinnacle/admin | één fail | incident, geen uitzondering zonder akkoord + expiry |
| PG strict-sync | writes geblokkeerd > 60s | incident; **nooit** async degraderen als fix |
| Mail bounce / complaint | ≥ 2% / ≥ 0.1% | mail-transport terug naar vorige stap (eigen akkoord) |
| Disk/RAM | > 75% | alarm, capaciteit vóór T+24h opgelost |
| Replicatie Neon-kant | n.v.t. na switch | Neon blijft read-only vangnet tot T+7d |

- T+24h: TTL van 60s naar 300s als alle signalen groen zijn.
- T+7d: TTL terug naar normaal; Neon/Vercel pas nu decommission-
  kandidaten (aparte akkoorden, zie exit-criteria).
- T+30d: Object-Lock-venster van pre-cutover back-ups verlopen;
  pas daarna mag `min_decryption_version` omhoog als de rewrap-sweep
  bewezen compleet is inclusief `ob2.`-DEK-wraps.

## Rollback — triggers en exact gedrag

- **R1 — vóór DNS-switch (stap 7)**: altijd veilig en volledig.
  Freeze opheffen op Neon/Vercel, replicatie laten doorlopen of
  netjes stoppen, beslislog bijwerken, nieuw venster plannen.
  Triggers: drain niet binnen 5 seconden, sequence-assertie
  faalt, Merkle-drift ≠ 0 of rij-aantal/audit-head wijkt af,
  rewrap niet op 0,
  verify-selfhost of smoke rood, freeze > 15 min vóór switch.
- **R2 — na DNS-switch, vóór eerste write op Swiss**: DNS terug
  (TTL 60s begrenst de schade tot ~1 min propagatie), freeze
  opheffen op Neon. Alleen zolang aantoonbaar nul writes op de
  nieuwe stack zijn geland; dat bewijs komt uit de audit-log, niet
  uit een aanname.
- **R3 — na eerste write op Swiss**: **forward-fix is de norm.**
  Terug naar Neon verliest elke write sinds de switch en vereist
  daarom een expliciet akkoord van Jona met het verliesvenster
  letterlijk benoemd. Alleen bij catastrofe: data-corruptie,
  auth volledig stuk > 30 min zonder fixpad, of vault onopenbaar.
  Reverse replicatie bestaat niet als kant-en-klaar pad; wie R3
  nodig heeft, herstelt Neon uit de pre-cutover snapshot en
  accepteert het verlies — daarom is R1/R2-discipline de echte
  rollback-strategie.
- Mail/storage hebben eigen, kleinere rollbacks per deelrunbook
  (transport terugzetten, provider-flip terug) en slepen de
  DB/DNS-cutover nooit mee terug.

## Post-cutover gates (allemaal, ongeproxied)

```sh
bun scripts/compliance-gate.ts --base https://rout.be --profile pinnacle
bun scripts/compliance-gate.ts --base https://rout.dlp.li --profile admin
bun scripts/verify-selfhost.ts
python3 infra/scripts/verify-dns-cutover.py --name rout.be --name www.rout.be \
  --phase cutover --max-ttl 60 --require-caa --require-dnssec --require-tlsa
cargo run --release --locked --manifest-path tools/rout-verify/Cargo.toml -- live --json
```

Eis: pinnacle PASS 0 fails over IPv4 én IPv6 apart, admin PASS
0 fails, rout-verify 0 failures (warnings alleen de vooraf bekende
en gelogde), alias-host hard 421. Eén fail = incident volgens de
drempeltabel, geen "morgen kijken". Externe scores (internet.nl)
zijn cross-check, nooit het enige bewijs.

## Exit-criteria — wanneer is de exit echt klaar

Pas als alles hieronder waar is, elk met eigen akkoord en eigen
deletie-PR waar code verdwijnt:

- [ ] Neon: gedecommissioned volgens
  [`security/NEON-DECOMMISSION.md`](security/NEON-DECOMMISSION.md)
  (T+7d-hold, crypto-wipe via rewrap + `min_decryption_version`,
  rollen ingetrokken, project verwijderd, schriftelijke
  verwijderbevestiging gearchiveerd), geen `DATABASE_URL` wijst
  nog naar Neon (env-inventaris bewezen).
- [ ] Vercel: projecten `rout`/`rout-admin` verwijderd, tokens
  ingetrokken, `*.vercel.app` dient niets meer.
- [ ] Brevo/ImprovMX: keys ingetrokken, DNS-records weg, code weg
  (deletie-PR uit `MAIL-EXIT-6A.md` stap 5).
- [ ] Scaleway: credentials ingetrokken, buckets leeg-en-verwijderd
  na verificatie, code weg.
- [ ] Statische KEK's: nergens meer aanwezig, split-custody-records
  bijgewerkt, oude waarden dood omdat er geen v1-wrap meer bestaat.
- [ ] DANE: oude TLSA verwijderd via de controller (alleen
  ongeserveerd, set nooit leeg), zone-file zonder placeholders.
- [ ] Gates 7 dagen aaneengesloten groen (pinnacle + admin +
  rout-verify), PITR-drill op productie-stack geslaagd.

## Comms-sjablonen (NL, invullen, niet improviseren)

Onderhoudsvenster (T-24h):

> ROUT verhuist naar eigen Europese infrastructuur. Op [datum] tussen
> [start] en [eind] CET is inloggen kort niet mogelijk (maximaal
> [X] minuten). Je profiel, kaart en gegevens blijven ongewijzigd.

Start (T0):

> De verhuizing is gestart. We melden het zodra alles weer werkt.

Klaar (na post-gates groen, niet eerder):

> ROUT draait nu volledig op eigen Europese infrastructuur. Alles
> werkt weer; merk je iets vreemds, meld het via [kanaal].

Rollback (R1/R2):

> De verhuizing is uitgesteld; er is niets veranderd aan je account.
> Een nieuwe datum volgt.

## Wat dit runbook bewust niet doet

Geen live stap wordt hier uitgevoerd of geautomatiseerd: geen
Neon-SQL, geen DNS-write, geen Vercel/Infomaniak-mutatie, geen
secret-waarde. Het checklist-script kan alleen oordelen over
bewijs dat een operator aanlevert. Elke mutatie in de tijdlijn
vereist op het moment zelf het expliciete akkoord van Jona voor
die stap.
