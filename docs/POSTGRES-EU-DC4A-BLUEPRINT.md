# EU-PostgreSQL dc4-a blueprint — Pad A uitvoeringsontwerp

Status: **design/IaC-only, 2026-12-26, Draft PR #325.** Niets in dit
document of in `infra/postgres-eu/` + `infra/opentofu/environments/
postgres-eu/` maakt een resource aan, raakt Neon, de live v9-node, DNS
of Infomaniak aan, of bevat een secret. Elke fase heeft een eigen
expliciete GO van Jona; resource-creatie en spending sowieso. Dit
document maakt [`POSTGRES-EU-PAD-A.md`](POSTGRES-EU-PAD-A.md) concreet
voor dc4-a: exacte topologie, exacte netwerk-/LUKS-/backup-semantiek,
parallelle migratie naast Neon, en de exacte
`CEPH_1_perf1` → `CEPH_1_perf2` overstap. Waar Pad A een open meting
noemt, blijft die open; dit document vult geen aannames in als feiten.

## Beslissingen in één oogopslag

| Onderwerp | Beslissing | Waarom / eerlijke grens |
|---|---|---|
| Plaats | Infomaniak Public Cloud **dc4-a** (Geneva, CH), zelfde project als v9, AZ `az-1` (zelfde AZ als v9) | Data blijft CH/EU; zelfde AZ = laagste app↔DB-latency en volume-attach zonder AZ-migratie. AZ-uitval = downtime tot restore/fallback; dat is de benoemde Pad A-afweging, geen HA-claim. |
| Node | 1 dedicated DB-node `rout-db-1`, flavor `a4-ram8-disk50-perf1` (4 vCPU / 8 GiB RAM / 50 GB root), Debian 13 trixie | ≤ 8 GiB RAM is de harde regel (2027-prijs). 8 GiB start omdat PostgreSQL + PgBouncer + pgBackRest naast elkaar draaien; terug naar 4 GiB (`a2-ram4-disk50-perf1`) kan alleen na gemeten working set in rehearsal, als eigen beslissing. |
| Datavolume | Apart Cinder-volume `rout-db-data`, start **20 GiB**, type **`CEPH_1_perf1`** (500 IOPS / 200 MB/s), los van het OS-volume | DB is nu klein (dump ~6 MB, 1.790 rijen pre-0338); 20 GiB is startpunt, definitieve grootte pas na fase-0-meting (DB-grootte + WAL-groei + spool). Volume-type is een IaC-variabele (`data_volume_type`), geen hardcoded aanname. |
| perf2 | `CEPH_1_perf2` (1.000 IOPS / 400 MB/s) is alleen op aanvraag beschikbaar; activatie loopt via Infomaniak-ticket **#INK-WZY-83648-794** | perf2 is **geen blocker** voor de start. Overstap = gepland venster met korte downtime, geen herbouw (exacte procedure onderaan). Online retype is bij Infomaniak **onbewezen** en wordt nergens als feit geclaimd. |
| Netwerk | Nieuw privaat tenant-netwerk `rout-db-net` (`10.10.4.0/24`), DB-node **alleen** daarop: geen ext-net1-port, geen floating IP, geen publiek IP | 0 publieke 5432 én 0 publieke 6432, structureel: er bestaat geen publiek adres om te bereiken. Secgroup + nftables + `pg_hba` zijn de tweede, derde en vierde laag, niet de enige. |
| Egress DB-node | Router `rout-db-router` met SNAT naar ext-net1, **alleen uitgaand** (443/80/53/123), geen inbound-regel, geen FIP op de DB-port | pgBackRest → Scaleway fr-par, package-updates en NTP hebben egress nodig. Eerlijke grens: de router-gateway heeft een extern adres voor SNAT; dat adres forwardt niets naar de DB-node. Wie dat te veel vindt, kiest de egress-proxy-variant (zie Alternatieven) als eigen beslissing vóór fase 3. |
| v9-kant | v9 krijgt een **tweede NIC** op `rout-db-net` (vast `10.10.4.11`) als eigen v9-generatie met eigen GO | v9 zit nu direct op ext-net1 zonder privaat netwerk. De tweede NIC is een live-mutatie op v9 en hoort dus in een eigen generatie met rollback-pin, nooit gebundeld met de DATABASE_URL-switch. |
| Versleuteling at rest | **LUKS2** op het datavolume (PGDATA + WAL-spool), XFS, mount op filesystem-UUID, `initdb --data-checksums` | Beschermt tegen detached-volume/snapshot-lek, niet tegen compromis van de draaiende VM. Geen keyfile op de node (theater): unlock via console-passphrase + recovery-slot in dual-recipient age-custody. Reboot = handmatige unlock; drill is acceptatiecriterium. |
| Verbinding | PgBouncer `:6432` (transaction pooling) + directe `:5432` alleen voor omni/migrator/backup, alles **TLS 1.3 verify-full + mTLS**, cert-CN = loginrol | Alleen vanaf `10.10.4.11/32` (v9). Geen wachtwoord-login over het netwerk, geen `host` (niet-TLS) regels, geen trust, nergens. |
| Backup/PITR | pgBackRest: continue WAL-archivering (`archive_timeout=60s`, async spool) + wekelijks full / dagelijks differential, client-side AES-256 versleuteld naar Scaleway fr-par Object Lock COMPLIANCE (30 d), retentie 35/14 d; dagelijkse age-kopie naar kDrive | RPO ≤ ~1–5 min. Backup zonder geslaagde PITR-restore-drill telt als niet-bestaand. Details: `infra/postgres-eu/pgbackrest/WORM-PROOF.md`. |
| Migratie | **Parallel naast Neon**: EU-node eerst volledig opbouwen en bewijzen terwijl `DATABASE_URL` op Neon blijft; cutover = één env-generatie op v9 | Neon blijft tot en met de 72u-fallback de rollback-pin. Geen big-bang, geen schema-migraties in het fallback-venster. |

## Topologie

```
                        publiek (80/443)
                              │
                       ┌──────▼───────┐        rout-db-net 10.10.4.0/24 (privaat, dc4-a)
                       │  v9 appnode  │  10.10.4.11 ──────────────┐
                       │  ext-net1    │   mTLS verify-full        │
                       │  rout/admin  │   alleen vanaf .11/32     │
                       └──────────────┘                    ┌──────▼───────────────┐
                                                           │ rout-db-1            │
   Neon (DATABASE_URL tot cutover,                         │  PgBouncer :6432     │
         daarna 72u fallback, dan exit)                    │  PostgreSQL :5432    │
                                                           │  pgBackRest WAL      │
   Scaleway fr-par Object Lock (WORM) ◄── egress 443 ──────┤  LUKS2 datavolume    │
   kDrive (age-kopie, dual-recipient) ◄── egress 443 ──────┤  CEPH_1_perf1 → perf2│
   Debian mirror / NTP / DNS          ◄── egress ──────────┤  geen publiek IP     │
                                                           └──────────────────────┘
                              rout-db-router: SNAT-egress alleen, geen inbound, geen FIP op DB
```

Vaste private adressen (IaC, geen DHCP-verrassing): gateway
`10.10.4.1`, v9 `10.10.4.11`, DB-node `10.10.4.21`. Interne naam
`db.rout.internal` wijst alleen in de lokale resolver-config van v9 en
de DB-node naar `10.10.4.21` en staat in het servercertificaat (SAN);
er komt geen publieke DNS-record voor de DB-node.

## Netwerk: 0 publieke 5432 in vier lagen

1. **Topologie:** de DB-instance heeft exact één network-block
   (`rout-db-net`). Er is geen ext-net1-attachment en geen floating IP
   in de IaC; de mock-plan-test assert dat als topologie-invariant
   (0 FIP, 1 netwerk, geen publiek adres in de outputs).
2. **Security group** `rout-db` (`delete_default_rules = true`):
   ingress alleen TCP 6432 + 5432 vanaf `10.10.4.11/32`, plus ICMP
   alleen vanaf datzelfde /32 voor PMTUD-diagnose. Egress alleen
   TCP 443/80, UDP+TCP 53, UDP 123 naar buiten en TCP 6432/5432
   terugverkeer is stateful (geen aparte regel nodig). Geen SSH-regel,
   nergens, op geen enkele familie. Het subnet is IPv4-only: er is
   geen tenant-IPv6 op `rout-db-net`, dus ook geen IPv6-pad naar 5432
   dat per ongeluk open kan staan. (Dual-stack-pariteit geldt voor de
   publieke edge op v9; een privaat DB-net zonder publiek adres heeft
   geen tweede familie nodig en krijgt er bewust geen.)
3. **Host-nftables** (`infra/postgres-eu/network/db.nft`): default-drop
   op input/forward/output, DHCP-renewal (67/547) expliciet toegestaan
   zodat de lease niet na dagen sterft, 6432/5432 alleen vanaf
   `10.10.4.11`, egress alleen de poorten hierboven. Zelfde regels als
   de secgroup, onafhankelijk afgedwongen: een secgroup-fout alleen
   opent niets.
4. **`pg_hba.conf` + PgBouncer:** alleen `hostssl … cert
   clientcert=verify-full` vanaf `10.10.4.11/32`, per loginrol; lokale
   peer-auth alleen voor de bootstrap-`postgres` op de node zelf.
   `listen_addresses` is het private adres + loopback, nooit `*`.

Negatieve proeven die in fase 2/3 op staging moeten slagen vóór
cutover (niet alleen in CI): verbinding vanaf een ander privaat adres
dan `.11` wordt geweigerd; verbinding zonder clientcert, met verkeerde
CA, met cert van rol A als rol B, en plain (niet-TLS) worden allemaal
geweigerd; een portscan vanaf internet op de router-gateway en op v9
toont geen 5432/6432.

## LUKS2: exacte semantiek

- Het datavolume wordt bij eerste bootstrap één keer geformatteerd:
  `cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64
  --key-size 512 --hash sha512 --pbkdf argon2id` op het hele volume
  (geen partitietabel ertussen), daarna XFS met label `rout-db-data`.
  De bootstrap weigert te formatteren als er al een LUKS-header of
  filesystem-signatuur op het volume staat (fail-closed tegen
  per-ongeluk-herformatteren van een bestaand volume).
- **Slot 0:** owner-passphrase, alleen bekend bij Jona, invoer via de
  Nova-console bij unlock. **Slot 1:** recovery-passphrase die alleen
  bestaat in de dual-recipient age-custody (v9-recipient + Jona's
  SSH-key) op kDrive. Geen keyfile op de node, geen passphrase in
  cloud-init, IaC, git of chat — ooit.
- Mount via `/etc/crypttab` met `noauto` + systemd-unit
  `srv-dbdata.mount` op filesystem-UUID (`UUID=…`), `noatime`.
  PostgreSQL en PgBouncer hebben `Requires=` op die mount: zonder
  unlock start er niets, en dat is zichtbaar falen, geen stille
  fallback naar het root-volume. PGDATA staat uitsluitend op de
  LUKS-mount; een pre-start-check weigert te starten als PGDATA niet
  op het verwachte device/UUID staat.
- Reboot-runbook en unlock-drill: `infra/postgres-eu/runbooks/
  LUKS-UNLOCK.md`. Acceptatie: geoefende unlock + PostgreSQL-start +
  health binnen een gemeten tijd, vóór cutover, niet erna.
- Eerlijke grens, opnieuw: LUKS dekt volume-/snapshot-lek. De draaiende
  VM, het geheugen en een gecompromitteerde v9 met geldig clientcert
  vallen erbuiten; daarvoor zijn rolmodel, RLS en audit-chain er.

## PostgreSQL + PgBouncer configuratie

Render-templates in `infra/postgres-eu/postgres/` en
`infra/postgres-eu/pgbouncer/`; waarden die van metingen afhangen
(shared_buffers, effective_cache_size, max_connections) zijn
template-variabelen met de 8 GiB-startwaarden als default en worden in
rehearsal bijgesteld op bewijs, niet op gevoel. Kerninvarianten die
niet onderhandelbaar zijn:

- `ssl = on`, `ssl_min_protocol_version = TLSv1.3`, interne CA,
  servercert met SAN `db.rout.internal` + `10.10.4.21`.
- `password_encryption = scram-sha-256` (alleen voor lokale/peer-
  uitzonderingen; netwerk-login is cert-only, rollen hebben
  `PASSWORD NULL` — zie `postgres/roles.sql`).
- `wal_level = replica`, `archive_mode = on`,
  `archive_command = pgbackrest --stanza=rout archive-push %p`,
  `archive_timeout = 60s`, `max_wal_senders` minimaal voor backup.
- `data_checksums` aan bij `initdb`; `fsync` en `full_page_writes`
  aan, nooit uit voor snelheid op een 500-IOPS-volume.
- PgBouncer `pool_mode = transaction`, `auth_type = cert` aan de
  clientkant (cert-CN = loginrol, pool per database/rol-paar),
  `server_tls_sslmode = verify-full` naar PostgreSQL met een eigen
  PgBouncer-certificaat (CN `rout_pgbouncer`) dat via `pg_ident`
  alleen de drie runtime-rollen mag worden. Geen gedeeld
  pool-wachtwoord dat alle rollen kan worden. Voorwaarde uit Pad A blijft gelden:
  geen session-level `SET`/advisory-locks/temp-tabellen in app-code;
  dat wordt in rehearsal bewezen, niet aangenomen.
- Directe 5432 alleen voor omni (LISTEN/NOTIFY), migrator (DDL, alleen
  in migratievenster, rol normaal `NOLOGIN`) en backup (alleen vanaf
  de DB-node zelf). Al het andere via 6432.

## Backup en PITR (versleuteld, twee providers)

Zie `infra/postgres-eu/pgbackrest/pgbackrest.conf.example` en
`WORM-PROOF.md` voor de bestaande uitwerking; dit blueprint voegt toe:

- WAL-spool staat op het LUKS-volume (`/var/spool/pgbackrest`), zodat
  ook niet-gearchiveerde WAL versleuteld at rest is. Spool-diepte is
  het RPO-alarm; archiveringsachterstand > 5 min is een incident,
  geen logregel.
- Repo-encryptie (AES-256, passphrase in dual-recipient custody) vóór
  upload; de Scaleway-backupkey heeft geen delete-recht, expire draait
  als aparte ceremonie met een aparte key, Object Lock COMPLIANCE
  30 d onder retentie 35/14 d.
- Dagelijkse age-kopie (dual-recipient) van laatste full+differential
  + WAL-manifest naar kDrive met SHA-256-manifest en download-back-
  check. Tweede provider, geen schijn-integratie.
- Wekelijkse PITR-drill naar een scratch-doel met rij-aantallen,
  audit-head, RLS-probes en schema-niveau; eerste drill vóór cutover.
  Een backup zonder geslaagde drill telt als niet-bestaand.
- Restore-doel is altijd een vers volume/node; nooit in-place over de
  enige kopie heen restoren.

## Parallelle migratie naast Neon (DATABASE_URL blijft staan)

De EU-node wordt volledig gebouwd, gevuld en bewezen terwijl productie
op Neon draait. `DATABASE_URL` (en auth/system/omni-URLs) wijzigen pas
in de cutover-generatie. Volgorde, elke stap eigen GO/proof:

1. **Fase 0 — meten (read-only):** Neon PG-major/regio, DB-grootte,
   grootste tabellen, dump-duur. Beslist dump/restore vs logische
   replicatie op bewijs. Verwachting op basis van de huidige grootte
   (~6 MB dump) is dump/restore met kort freeze-venster; logische
   replicatie alleen als de meting dat weerlegt.
2. **Fase 1 — IaC + CI (dit PR):** tofu mock-plan-tests,
   config-validatie en negatieve tests groen. Geen resources.
3. **Fase 2 — staging/rehearsal:** wegwerp-node met exact deze IaC,
   dump → restore, `parity.ts` exact groen (per-tabel SHA-256,
   sequences, audit-head, structuur), rol-/TLS-negatieve proeven,
   LUKS-unlock-drill, PITR-drill, app-smoke tegen de staging-DB.
   Herhalen tot gemeten downtime in het venster past.
4. **Fase 3 — productie-DB-node bouwen:** echte node + volume +
   netwerk, backup-keten + WORM-canary-proeven, custody-proof van
   LUKS-recovery + pgBackRest-passphrase. Nog steeds geen
   DATABASE_URL-wijziging; de node draait parallel en leeg-of-
   rehearsal-gevuld naast Neon.
5. **v9 tweede NIC** als eigen generatie (netwerk + nft + resolver),
   bewezen met een mTLS-probe naar PgBouncer zonder dat de app de DB
   gebruikt. Rollback = NIC/config terug, Neon onaangeroerd.
6. **Cutover-venster:** writes bevriezen, laatste dump (of replicatie-
   catch-up), restore, parity exact, `roles.sql` audit-contract,
   dan pas DATABASE_URL-set omzetten als eigen v9-generatie met
   Neon-config als rollback-pin. Health op beide hosts IPv4+IPv6,
   timers, console, functionele smoke (passkey, OIDC, profiel, QR,
   mail). Schema-niveau op dat moment is wat live is (nu 0338);
   geen schema-migraties tijdens het fallback-venster.
7. **72u Neon-fallback:** Neon ongemoeid en bereikbaar, dagelijkse
   delta-dump van de nieuwe DB, vooraf vastgelegde rollback-criteria.
   Eerlijke semantiek uit Pad A blijft: rollback na eerste echte
   writes is niet verliesvrij zonder delta-export; er is geen
   reverse-replicatie.
8. **Neon-exit** als aparte GO na 72u groen + custody-proof:
   rollen intrekken, project verwijderen, verifiëren dat nergens nog
   een DATABASE_URL naar Neon wijst.

## CEPH_1_perf1 start → CEPH_1_perf2: exacte overstap

Start: `data_volume_type = "CEPH_1_perf1"` (default in IaC, validatie
staat alleen `CEPH_1_perf1` en `CEPH_1_perf2` toe). perf1 is het
publiek gedocumenteerde default-type (500 IOPS / 200 MB/s); perf2
(1.000 IOPS / 400 MB/s) is alleen op aanvraag en wordt via ticket
#INK-WZY-83648-794 voor het project geactiveerd. Tot die activatie
bevestigd is, is perf2 geen planbare datum en blokkeert het niets:
de DB start en draait op perf1, en de rehearsal meet of 500 IOPS
volstaat voor de echte workload (checkpoint/WAL-latency in het
fase-2-rapport, geen aanname).

Zodra Infomaniak in #INK-WZY-83648-794 bevestigt dat perf2 voor het
project actief is, is de overstap een gepland venster met korte
downtime — geen herbouw van node, app of config. Twee paden, in deze
volgorde; pad A alleen als Infomaniak het expliciet ondersteunt:

**Pad A — Cinder-retype (alleen na schriftelijke Infomaniak-
bevestiging dat retype perf1→perf2 op een bestaand volume wordt
ondersteund; online-gedrag is onbewezen, dus plan als downtime):**

1. Voorwaarden: verse pgBackRest-full + WAL-archief bijgewerkt,
   PITR-drill groen in de afgelopen week, parity-snapshot genomen,
   onderhoudsvenster + rollback-criteria vastgelegd, eigen GO.
2. Writes bevriezen (app in maintenance / PgBouncer `PAUSE`),
   PostgreSQL schoon stoppen, LUKS-volume unmounten en sluiten
   (`cryptsetup close`), volume detacheren van de instance.
   Snapshots van het volume eerst verwijderen of klonen — een volume
   met snapshots kan niet retypen/migreren.
3. `openstack volume set --type CEPH_1_perf2 --retype-policy on-demand
   <volume-id>` (equivalent: `cinder retype --migration-policy
   on-demand <volume-id> CEPH_1_perf2`). Wachten tot status weer
   `available`/`in-use` is en `openstack volume show` type
   `CEPH_1_perf2` toont; `migration_status` alleen is geen bewijs.
4. Volume opnieuw attacheren aan `rout-db-1`, LUKS-unlock via console,
   mount op UUID controleren, PostgreSQL starten, parity-snapshot
   vergelijken met stap 1 (exact, sequences vooruit-only), smoke,
   writes vrijgeven.
5. IaC bijwerken in dezelfde wijziging: `data_volume_type =
   "CEPH_1_perf2"` in tfvars, zodat plan en werkelijkheid niet
   divergeren. Zonder die commit is de overstap niet af.
6. Faalt de retype halverwege: volume blijft op perf1 of wordt door
   Cinder teruggerold; niet forceren. Dan geldt pad B of uitstel, en
   het ticket krijgt de exacte foutmelding. Data staat in alle
   gevallen ook in de pgBackRest-keten; het volume is nooit de enige
   kopie.

**Pad B — snapshot/kloon naar nieuw perf2-volume (fallback als retype
niet ondersteund of mislukt):**

1. Zelfde voorwaarden en freeze als pad A stap 1–2.
2. Nieuw volume `rout-db-data-perf2` aanmaken met type
   `CEPH_1_perf2`, zelfde grootte of groter, in dezelfde AZ.
3. Data overzetten op blokniveau vanaf een snapshot van het oude
   volume (snapshot → volume-from-snapshot met type perf2) of, als
   dat type-keuze bij snapshot-restore niet toelaat, via
   pgBackRest-restore op een vers LUKS2-volume. De LUKS-header reist
   mee bij blokkopie; bij restore-pad wordt een nieuwe LUKS2-header
   met dezelfde slot-semantiek aangemaakt en custody bijgewerkt.
4. Attach, unlock, mount-op-UUID (UUID blijft gelijk bij blokkopie;
   bij restore-pad wordt fstab/crypttab in dezelfde wijziging
   bijgewerkt), PostgreSQL-start, parity exact, smoke, vrijgeven.
5. Oud perf1-volume blijft bestaan tot na een groene PITR-drill op
   perf2 + 72u observatie; daarna pas verwijderen als aparte GO.
   IaC `data_volume_type = "CEPH_1_perf2"` in dezelfde wijziging.

In beide paden: node, flavor, netwerk, certs, rollen, PgBouncer- en
PostgreSQL-config en DATABASE_URL veranderen niet. Alleen het
volume-type (en bij pad B het volume-ID) wijzigt. Gemeten IOPS/latency
vóór en na (zelfde fio-/pgbench-profiel als rehearsal) gaat in het
venster-rapport; zonder meting geen claim dat perf2 iets verbeterde.

## IaC en config in dit PR

| Pad | Inhoud |
|---|---|
| `infra/opentofu/environments/postgres-eu/` | DB-node, privaat netwerk/subnet/router, secgroup, datavolume (`CEPH_1_perf1` default), mock-plan-tests; geregistreerd in de pre-apply-gate zodat CI het valideert |
| `infra/postgres-eu/cloud-init/` | Bootstrap-template: hardening, LUKS-voorbereiding zonder sleutels, packages gepind, console-zichtbare failure-markers, idempotent |
| `infra/postgres-eu/network/db.nft` | Host-nftables default-drop, spiegel van de secgroup |
| `infra/postgres-eu/postgres/` | `postgresql.conf`-template, `pg_hba.conf`, bestaande `roles.sql` |
| `infra/postgres-eu/pgbouncer/` | `pgbouncer.ini`-template, cert-auth, verify-full naar PostgreSQL |
| `infra/postgres-eu/systemd/` | Mount-, PostgreSQL-, PgBouncer- en pgBackRest-units/timers met sandboxing |
| `infra/postgres-eu/scripts/` | Bestaande `parity.ts` + `validate-blueprint.py` (statische invarianten, negatieve tests) |
| `infra/postgres-eu/runbooks/` | LUKS-unlock, cutover, perf1→perf2, restore-drill — elk met gates en rollback |
| `infra/tests/test_postgres_eu_blueprint.py` | CI-proef dat de invarianten hierboven in de bestanden zelf zitten (0 publieke 5432, geen secrets, perf1-default, LUKS2) |

Regels die overal gelden: geen secrets in git/IaC/cloud-init (levering
via SOPS/age naar RAM-tmpfs zoals v9), digest-/versie-gepinde packages,
config alleen via gereviewde PR, geen handmatige edits op de node
(drift = bug), PostgreSQL als eigen systemd-service met sandboxing,
niet als root en niet in de app-compose.

## Alternatieven die bewust niet gekozen zijn

- **DB op de v9-node zelf:** goedkoper, maar app-compromis =
  DB-host-compromis en gedeeld RAM/disk-budget. Verworpen in Pad A.
- **HA-cluster (Patroni/etcd) nu:** `infra/postgres-ha/` blijft het
  latere traject; eerst exit + restore bewijzen met de simpelste
  veilige topologie. Watchdog/vTPM op Infomaniak zijn onbewezen.
- **Egress-proxy via v9 in plaats van router-SNAT:** strikter (DB-node
  heeft dan helemaal geen internetroute), maar pgBackRest-S3 en
  package-updates via een CONNECT-proxy zijn een extra te bewijzen
  schakel. Router-SNAT met egress-allowlist + 0 inbound is de
  ruthless-simple keuze; proxy-variant blijft een benoemde optie vóór
  fase 3 als Jona de router-gateway te veel vindt.
- **Automatische LUKS-unlock (Tang/Clevis/vTPM):** pas als vTPM op
  staging bewezen is en als eigen beslissing. Een keyfile op de node
  is theater en komt er niet.
- **Wachten op perf2 vóór de start:** perf2-activatie is een
  ticket-afhankelijkheid zonder datum; de DB is klein en perf1 is
  gedocumenteerd beschikbaar. Starten op perf1 + geplande overstap
  wint van wachten.

## Open metingen en gates (niet invullen met aannames)

- Fase 0: Neon PG-major/regio/grootte/WAL-groei, dump-duur.
- Privaat netwerk: tweede NIC op v9 zonder downtime of met korte
  reboot — staging-bewijs; gemeten app↔DB-latency op `rout-db-net`.
- LUKS-performance op perf1 onder WAL-load; unlock-drill-tijd.
- perf1-IOPS onder echte checkpoint-/backup-load; pas daarna is
  perf2 urgentie een meting in plaats van een gevoel.
- Scaleway WORM-bucket/IAM + canary-proeven (fase 3, zie WORM-PROOF).
- kDrive-kopie-mechanisme + download-back-check bewijzen.
- Kosten zonder credits (node + volume + Scaleway) vóór fase 3 aan
  Jona voorleggen; geen spending zonder GO.
- Ticket #INK-WZY-83648-794: perf2-activatie + schriftelijk antwoord
  of Cinder-retype perf1→perf2 ondersteund wordt (pad A vs B).
