# EU-PostgreSQL migratieplan — IaC Pad A (dedicated DB-node)

Status: **design-only, 2026-12-24; dc4-a uitvoeringsblueprint 2026-12-26 in [`POSTGRES-EU-DC4A-BLUEPRINT.md`](POSTGRES-EU-DC4A-BLUEPRINT.md)** (privaat netwerk, LUKS2, CEPH_1_perf1-start met exacte perf2-overstap, IaC/runbooks in Draft #325). Waar dat document concreter is, wint het; schema-niveau live is inmiddels 0338, de 0337-verwijzingen hieronder lezen als het niveau op het cutover-moment. Niets hier raakt Neon, de live v9-node,
DNS of Infomaniak aan. Elke fase hieronder heeft een eigen expliciete GO nodig;
resource-creatie en spending sowieso. Dit document is het uitvoeringsplan voor
Pad A en bouwt voort op [`SELFHOST-PG18-CUTOVER.md`](SELFHOST-PG18-CUTOVER.md)
(rolmodel, TLS, dump/restore, rotatiechecklist) en `infra/postgres-ha/`
(inert HA-ontwerp). Waar dit document daarvan afwijkt, wint dit document voor
Pad A; de HA-laag blijft een latere, aparte stap.

## Beslissing: Pad A = één dedicated DB-node, geen HA-cluster

Pad A vervangt Neon door **één** eigen PostgreSQL-node naast de bestaande
v9-appnode. Patroni/etcd/HA (`infra/postgres-ha/`) is bewust **niet** Pad A:
eerst de data-soevereiniteit en de exit uit Neon bewijzen met de simpelste
topologie die veilig is, daarna pas HA als eigen traject met eigen gates
(watchdog/vTPM op Infomaniak zijn nog onbewezen). Beschikbaarheid in Pad A
komt van snelle restore (pgBackRest PITR) en de 72u Neon-fallback, niet van
failover. Dat is een bewuste, benoemde afweging: een DB-node-uitval betekent
downtime tot restore of fallback, geen dataverlies voorbij de RPO hieronder.

## Topologie

```
                 publiek (80/443)
                        │
                 ┌──────▼──────┐   privaat netwerk (Infomaniak, Geneva CH)
                 │  v9 appnode │ ───────────────┐
                 │ rout/admin  │   mTLS verify-full, alleen appnode-IP
                 │ cron, edge  │                │
                 └─────────────┘         ┌──────▼───────────────┐
                                         │  db-node (nieuw)     │
   Neon (72u fallback, daarna exit)      │  PgBouncer :6432     │
   Scaleway fr-par Object Lock (WORM) ◄──┤  PostgreSQL :5432    │
   kDrive (age-encrypted kopie)      ◄──┤  pgBackRest WAL      │
                                         │  LUKS2 datavolume    │
                                         └──────────────────────┘
```

- **Plaats:** Infomaniak Public Cloud, Geneva (CH), zelfde project/regio als
  v9. Data blijft in CH/EU; geen enkele component buiten EU/CH.
- **Aparte node**, niet op de v9-appnode: blast-radius-scheiding (app-compromis
  ≠ DB-host-compromis), eigen RAM/disk-budget, eigen reboot-/upgrade-cadans.
- **≤ 8 GiB RAM** (harde regel voor continue productienodes). Startpunt
  4 vCPU / 8 GiB, datavolume apart van het OS-volume. Definitieve sizing pas
  na meting van de echte Neon-DB-grootte en working set (open meting, zie
  onderaan) — geen sizing op gevoel.
- **Geen publiek IP** op de DB-node als het private netwerk dat toelaat; anders
  nftables default-drop met uitsluitend: PgBouncer/PostgreSQL vanaf het
  private IP van de v9-node, uitgaand alleen naar Scaleway S3 (fr-par),
  kDrive en de package-mirror. Geen SSH vanaf internet; beheer via console/
  gitops-pull zoals v9, geen nieuwe inbound beheerpoort.
- **LUKS2** op het datavolume (PGDATA + WAL), `initdb --data-checksums`.
  Eerlijke grens: LUKS beschermt tegen volume-snapshot/detached-disk-lek,
  niet tegen compromis van de draaiende VM. Daarom **geen keyfile op de
  node zelf** (dat is theater): unlock met owner-passphrase via console na
  reboot, plus een recovery-slot waarvan de passphrase alleen bestaat in de
  dual-recipient age-custody (v9 + Jona's SSH-key) op kDrive. Gevolg, bewust
  geaccepteerd: een DB-node-reboot vraagt een handmatige unlock; de
  reboot-runbook en een geoefende unlock-drill zijn onderdeel van de
  acceptatie, geen bijzaak. Automatische unlock (Tang/Clevis/TPM) pas als
  vTPM op staging bewezen is en als eigen beslissing.

## IaC-opzet

Nieuwe map `infra/postgres-eu/`, inert tot activatie, zelfde conventies als
`infra/single-sovereign/` en `infra/opentofu/`:

| Onderdeel | Inhoud |
|---|---|
| `opentofu/` | DB-node, privaat netwerk/subnet, datavolume, security groups; precondition RAM ≤ 8 GiB; geen `apply` zonder GO |
| `cloud-init.yaml` | OS-hardening, LUKS-voorbereiding (geen sleutels), systemd-units, nftables; idempotent, console-zichtbare failure-markers |
| `postgres/` | `postgresql.conf`-template, `pg_hba.conf`, `roles.sql` (bootstrap, idempotent), extensie-allowlist |
| `pgbouncer/` | `pgbouncer.ini`-template, userlist via secret-levering (nooit in git) |
| `pgbackrest/` | `pgbackrest.conf`-template, stanza-definitie, retention |
| `ci/` | Echte PG-containerproef: bootstrap + migratie-replay t/m 0337 + rolprobes + negatieve TLS-tests + backup/restore-drill |
| `scripts/parity.ts` | Pariteitsscript (spec hieronder), read-only op beide kanten |

Regels: digest-/versie-gepinde packages en images, geen secrets in git
(levering via SOPS/age naar RAM-tmpfs, zoals de bestaande custody), config
alleen via gereviewde PR, geen handmatige edits op de node (drift = bug).
PostgreSQL draait als eigen systemd-service met sandboxing
(`ProtectSystem=strict`, `NoNewPrivileges`, private tmp), niet als root en
niet in de app-compose.

## PostgreSQL-versie: 18 als doel, 17 als terugval

- **Doel PG18**: de replay- en integratie-CI draait al op echte PostgreSQL
  18.1 met interne CA + mTLS (`pg18-integration.yml`,
  `src/test/pg18-role-split-replay.test.ts`). Extensies in `db/` zijn alleen
  `pgcrypto` en `btree_gist`; het `neon_auth`-schema is gewone tabellen, geen
  Neon-magie die mee moet.
- **Gate vóór keuze:** Neon `server_version` read-only uitlezen. Is Neon op
  PG17 en blijkt een PG18-restore van de echte dump in rehearsal niet
  schoon, dan start Pad A op PG17 (zelfde major als bron = minste variabelen)
  en wordt 18 een apart upgrade-traject. Nooit versie-upgrade en
  provider-exit in één onbewezen sprong combineren als de rehearsal dat niet
  draagt.
- `pg_dump`/`pg_restore` altijd van de doelversie (≥ bron), custom format,
  mét privileges, zoals `scripts/pg18/cutover.sh` al doet.

## Verbinding: PgBouncer + TLS verify-full + mTLS

- **PgBouncer op de DB-node**, `pool_mode=transaction`, alleen bereikbaar
  vanaf het private IP van de v9-node. De app is hier al op voorbereid:
  `prepare: false` (`src/lib/neon.ts:146`) en elke batch doet
  `SET LOCAL ROLE` + RLS-context binnen de transactie. Voorwaarde die in CI
  bewezen moet worden: geen session-level `SET`, geen session advisory locks,
  geen temp-tabellen die een transactie overleven in app-code.
- **TLS overal verify-full, geen terugval:** app → PgBouncer én
  PgBouncer → PostgreSQL, interne CA, `ssl_min_protocol_version=TLSv1.3`,
  servernaam in het certificaat = interne DB-DNS-naam
  (`DATABASE_TLS_CA_PEM`/`DATABASE_TLS_SERVERNAME`, zie `SELFHOST.md`).
- **mTLS met cert-CN = loginrol:** `hostssl … cert clientcert=verify-full`
  aan PostgreSQL-kant; PgBouncer eist een clientcertificaat en geeft de
  identiteit door, geen gedeeld pool-wachtwoord dat alle rollen kan worden.
  Elke login (app/auth/system/omni/migrator) heeft een eigen certificaat;
  intrekken = certificaat intrekken + rol `NOLOGIN`.
- **Directe verbindingen buiten PgBouncer**, alleen vanaf de v9-node en
  alleen voor wie het echt nodig heeft: Omni-worker (LISTEN/NOTIFY kan niet
  door PgBouncer, `OMNI_DATABASE_URL`), migrator (DDL), backup/restore.
  Al het andere dat poort 5432 direct probeert, wordt geweigerd.
- Negatieve proeven in CI en op staging: verkeerde CA, verkeerde
  servernaam, ontbrekend clientcertificaat, certificaat van rol A als rol B
  — allemaal geweigerd, geen enkele stille downgrade.

## Rolmodel: vier clusterrollen

Bovenop het bestaande capability-model (`rout_app`/`rout_auth`/`rout_system`
uit db/0309, één login per capability, `INHERIT FALSE`) komen vier
clusterrollen met elk één taak. Niemand is superuser behalve de lokale
bootstrap-`postgres` (alleen via peer-auth op de node zelf, nooit netwerk).

| Rol | Login? | Mag | Mag expliciet niet |
|---|---|---|---|
| `rout_owner` | NOLOGIN (login `rout_migrator` is lid, alleen tijdens migraties actief) | Eigenaar van alle objecten, DDL via migraties | Runtime-queries, netwerk-login buiten migratievenster |
| `rout_app` | NOLOGIN capability; logins `rout_runtime_app/auth/system` elk lid van exact één capability | DML + EXECUTE zoals de migraties granta, onder RLS | DDL, objecten bezitten, BYPASSRLS, zijwaarts naar een andere capability |
| `rout_admin` | Login alleen met eigen certificaat, normaal `NOLOGIN` (ceremonie om te activeren) | Audit lezen + append-only schrijven (zie onder), break-glass inzage | Audit UPDATE/DELETE/TRUNCATE, app-data muteren, DDL |
| `rout_backup` | Login alleen vanaf de DB-node zelf | pgBackRest non-superuser-rechten: `pg_read_all_settings`, `pg_checkpoint`, EXECUTE op `pg_backup_start/stop`, `pg_switch_wal`, `pg_create_restore_point` | Tabellen lezen (bewust géén `pg_read_all_data`: pgBackRest kopieert datafiles als OS-user en leest nooit rijen via SQL), app-data wijzigen, DDL, rollen beheren |

- **Audit append-only, in lagen:** `security_audit_logs` en `audit_outbox`
  krijgen `FORCE ROW LEVEL SECURITY`; `UPDATE`/`DELETE`/`TRUNCATE` wordt
  gerevoked van **iedere** rol inclusief `rout_admin` en `rout_app` (de
  bekende expand-restant-DELETE uit `SELFHOST-PG18-CUTOVER.md` wordt hier
  gecontracteerd); schrijven kan alleen via de bestaande SECURITY DEFINER
  keten (`rout_audit_enqueue` → relay → hash-chain). Eerlijke grens: de
  object-owner kan grants technisch terugzetten, dus de echte garantie is
  de combinatie hash-chain + externe checkpoint-anchoring + WORM-backup —
  append-only is hier detectie + frictie, geen natuurwet, en zo wordt het
  ook gerapporteerd.
- Default privileges blijven deny-by-default (db/0309): nieuwe objecten
  geven niets automatisch weg; elke migratie grant expliciet.
- Wachtwoorden/certificaten voor alle logins worden **nieuw gegenereerd op
  de doelkant**, nooit gekopieerd uit Neon/Vercel. Data-openende sleutels
  (`ROUT_VAULT_KEK` e.d.) verhuizen ongewijzigd via custody, zoals in de
  rotatiechecklist van `SELFHOST-PG18-CUTOVER.md`.

## Backup: pgBackRest WAL → Scaleway WORM + kDrive

- **pgBackRest** op de DB-node: `archive_mode=on`, async WAL-archivering,
  `archive_timeout=60s` → RPO ≤ ~1–5 min. Full wekelijks, differential
  dagelijks, PITR binnen het retentievenster.
- **Repo 1 — Scaleway Object Storage (fr-par), Object Lock COMPLIANCE:**
  aparte bucket in een apart project met een eigen IAM-applicatie
  (alleen objects read/write op die bucket, geen delete), los van de
  app-buckets en hun sleutels. Bucket-default-retention = pgBackRest-
  retentie + buffer, versioning aan. Bewust gevolg: pgBackRest-`expire`
  kan pas echt verwijderen nádat de lock verloopt; retentie en lock worden
  daarom op elkaar afgestemd en een mislukte expire vóór lock-verval is
  verwacht gedrag, geen alarm. Repo-versleuteling (AES-256) met passphrase
  in dual-recipient age-custody; zonder passphrase is de WORM-kopie waardeloos
  voor een aanvaller én voor ons — custody-proof is dus een harde gate.
- **Repo 2 — kDrive:** pgBackRest kent geen kDrive-backend, dus geen
  schijn-integratie. Dagelijkse age-versleutelde kopie van de laatste
  full+differential + WAL-manifest naar kDrive (dual-recipient, zoals de
  bestaande custody-exports), met SHA-256-manifest en download-back-check.
  Dit is de tweede, provider-onafhankelijke kopie (3-2-1-1-0 richting).
- **Restore-drill is de backup:** wekelijkse PITR-restore naar een
  scratch-database/node met verificatie (rij-aantallen, audit-head,
  RLS-probes, schema 0337) en een negatieve proef dat verwijderen uit de
  WORM-bucket met de backup-sleutel faalt. Een backup zonder geslaagde
  drill telt als niet-bestaand. Eerste drill vóór cutover, niet erna.

## Pariteitsscript (schema 0337)

**Gebouwd 2026-12-24** als parity package in `infra/postgres-eu/`
(README daar is de index; CI `postgres-eu-parity.yml` bewijst het op
synthetische data met echte PostgreSQL 18, inclusief negatieve
mutatieproef en rolprobes als echte logins). Nog nooit tegen de echte
Neon-database of een echte restore gedraaid — dat is fase 2-rehearsal,
geen claim hier. Onderdelen: `scripts/parity.ts` (snapshot + strict
compare), `postgres/roles.sql` (vier clusterrollen hierboven,
idempotent en zelf-asserterend), `pgbackrest/pgbackrest.conf.example`
+ `pgbackrest/WORM-PROOF.md` (bucket/IAM-ceremonie en canary-negatieve
proeven). Afwijkingen van `infra/postgres-ha/` zijn bewust: geen
replicator/rewind, geen `synchronous_commit=remote_apply` (single
node), geen default-DML-grants aan `rout_app`.

Uitbreiding van `scripts/pg18/cutover.sh verify` tot
`infra/postgres-eu/scripts/parity.ts`: read-only op bron (Neon) en doel,
URLs alleen via env, output is een JSON-rapport met uitsluitend aantallen en
hashes (geen PII, geen rij-inhoud), exit ≠ 0 bij elk verschil. Per-tabel
SHA-256 is volgorde-onafhankelijk (gesorteerde per-rij-digests van
`to_jsonb(row)::text`) met gepinde rendering-GUCs (timezone UTC,
datestyle, intervalstyle, bytea_output, extra_float_digits) — zonder
die pinning rendert dezelfde `timestamptz` per sessie anders en is de
hash waardeloos. Controles:

1. `CODE_SCHEMA_LEVEL` = `0337` aan beide kanten; `schema_migrations`
   exact gelijk inclusief checksums tegen de bestanden in `db/`
   (bestaande invariant, `scripts/migration-history-check.ts`).
2. Rij-aantallen per tabel (alle schema's: `public`, `neon_auth`,
   `vault_enclave`, `auth`), plus per-tabel checksum over geordende
   PK + rij-hash in rehearsal volledig, bij cutover minstens op de
   kritieke tabellen (identiteit, sessies, audit, vault).
3. Sequences: `last_value`/`is_called` gelijk of doel ≥ bron, nooit lager.
4. Audit: hash-chain-head gelijk, keten-herberekening slaagt,
   `audit_outbox` pending = 0 aan beide kanten vóór de switch.
5. Structuur: aantal SECURITY DEFINERs (603 op 0337), policies, RLS
   enabled/forced per tabel, grants per rol, extensies + versies,
   rol-attributen (geen superuser/BYPASSRLS waar dat niet hoort).
6. Functionele probes daarna, niet in plaats van: rolprobes
   (`scripts/pg18/probes.ts`), passkey/OIDC/profiel/QR-smoke op staging.

## Migratie en cutover

1. **Meten (read-only):** Neon PG-versie + regio, DB-grootte, grootste
   tabellen, dump-duur in rehearsal. Beslist dump/restore vs logische
   replicatie op bewijs, niet op voorkeur.
2. **Rehearsal op staging:** volledige dump → restore op een wegwerp-node
   met exact de Pad A-config, pariteitsscript groen, restore-drill groen,
   app-smoke groen. Herhalen tot de gemeten downtime in het venster past.
   Logische replicatie alleen als dump/restore het venster aantoonbaar niet
   haalt (extra complexiteit: sequences, DDL-freeze, publicatiebeheer).
3. **Cutover-venster:** writes bevriezen (maintenance), laatste dump of
   replicatie-catch-up, pariteit groen, dan pas `DATABASE_URL` (+ auth/
   system/omni-URLs) omzetten als **eigen v9-generatie** met rollback-pin
   naar de Neon-config. Health 0337 op beide hosts IPv4+IPv6, timers,
   console, functionele smoke (passkey-login, OIDC, profiel, QR, mail).
4. **Geen schema-migraties tijdens het fallback-venster.** Eerst stabiliteit
   bewijzen, dan pas verder bouwen op de nieuwe DB.

## 72u Neon-fallback — eerlijke semantiek

- Neon blijft 72u na cutover **ongemoeid en bereikbaar** met de oude
  configuratie als rollback-pin; er wordt in dat venster niets aan Neon
  veranderd, geroteerd of verwijderd.
- **Rollback is niet verliesvrij zodra er writes op de nieuwe DB staan.**
  Er is in Pad A geen reverse-replicatie. Terugvallen na de eerste echte
  writes betekent: env terug naar Neon + de post-cutover-writes verliezen
  of handmatig delta-exporteren. Daarom: cutover-snapshot/branch op Neon
  bewaren, dagelijkse delta-dump van de nieuwe DB tijdens de 72u, en
  vooraf vastgelegde rollback-criteria (welke fout, binnen welke tijd,
  wie beslist) in plaats van improviseren tijdens een incident.
- Na 72u groen: Neon-rollen intrekken, project verwijderen en
  `DATABASE_URL` nergens meer naar Neon wijzend verifiëren — als aparte
  GO, pas na de custody-/decryptie-proof van de nieuwe backup-keten.

## Advies: Neon-rolrotatie overslaan?

Ja — sla de aparte Neon-loginrotatie (`rout_app_v2`) over als Pad A de
eerstvolgende stap is: de migratie ís de rotatie (nieuwe logins/certificaten
op de doelkant, oude Neon-rollen ingetrokken na de 72u-fallback), en een
tussenrotatie kost een extra env-generatie + risico voor nul eindstand-winst.
Voorwaarde: schuift de cutover meer dan ~2–3 weken op, dan alsnog roteren,
want de ooit-in-Vercel-gezeten owner-credential blijft tot de exit geldig.

## Fasen en gates (elk eigen GO)

| Fase | Inhoud | Bewijs vóór volgende fase |
|---|---|---|
| 0 | Metingen Neon (versie/regio/grootte), sizing | Meetrapport, geen aannames |
| 1 | `infra/postgres-eu/` IaC + CI-proef (inert) | CI groen: replay 0337, rol-/TLS-negatieve tests, drill |
| 2 | Staging-node + rehearsal dump/restore + pariteit | Pariteitsrapport groen, gemeten downtime |
| 3 | Productie-DB-node bouwen, backup-keten + WORM-proef | Restore-drill + delete-weigering bewezen, custody-proof |
| 4 | Cutover-venster + eigen v9-generatie | Health 0337 ×4, smoke, timers, console |
| 5 | 72u fallback bewaken, daarna Neon-exit | Rollback-criteria niet geraakt, aparte GO voor teardown |

## Open metingen en risico's (niet invullen met aannames)

- Neon PG-major, regio en echte DB-grootte/working set: nog te meten (fase 0).
- Privaat netwerk Infomaniak: kan de DB-node echt zonder publiek IP, en wat
  is de gemeten latency app↔DB? Staging-bewijs, geen aanname.
- LUKS-performance op het datavolume onder WAL-load; unlock-drill-tijd.
- Scaleway backup-sleutel: aparte IAM-applicatie, eerst write/read/delete-
  weigering bewijzen op de WORM-bucket (de app-bucket-403 van 2026-12-23
  staat hier los van en mag dit traject niet blokkeren of besmetten).
- kDrive-syncmechanisme (rclone/WebDAV) + download-back-check bewijzen.
- Kosten: DB-node + volume + Scaleway-opslag, zonder credits gerekend,
  vóór fase 3 aan Jona voorleggen.
