# PostgreSQL 18 HA + PITR — Fase 5 (inert, niets gedeployed)

Status: voorbereiding in code. Deze map verandert niets aan Neon, Vercel,
DNS of Infomaniak en wordt door geen enkele bestaande deployment gelezen.
Activering gebeurt pas op staging (`eu-staging.rout.be`) na expliciet
akkoord, met de gates onderaan. Richting volgt de bestaande staging-opzet:
2 datanodes in gescheiden zones, Patroni + etcd met een derde witness-voter,
PgBouncer transaction pooling alleen voor de webapp, WAL via pgBackRest naar
Infomaniak Ceph S3 (`s3.gva2.infomaniak.cloud`) met Object Lock COMPLIANCE
30 dagen, datanet zonder open internetroute.

## Wat hier staat

| Bestand | Inhoud |
|---|---|
| `patroni/patroni.yml.example` | Volledige Patroni-config: synchrone replicatie, etcd3 over mTLS, `hostssl … cert clientcert=verify-full`, TLS 1.3, WAL-archivering, pg_rewind, failsafe |
| `etcd/etcd.yml.example` | Eén etcd-voter (3× uitrollen: data-1, data-2, witness), peer- én client-mTLS, auth aan |
| `pgbackrest/pgbackrest.conf.example` | Versleutelde off-site repo (AES-256-CBC), S3 gva2, retentie, async archivering, standby-backup |
| `postgres/roles.sql` | Clusterbootstrap: `rout_migrator` (DDL), `rout_app`/`rout_auth`/`rout_system` (capability, NOLOGIN), `rout_admin`, per-rol logins, `replicator`/`rout_rewind`; deny-by-default |
| `postgres/synthetic.sql` | Synthetische tenant/audit-tabellen met RLS + hash-chain, alleen voor CI/drill (fail-closed guard) |
| `postgres/probes.sql` | Deny-by-default probes: DDL/UPDATE/DELETE/SELECT die per rol moeten falen met 42501 |
| `postgres/verify-restored.sql` | PITR-bewijs: rij-aantallen, voor/na-rij, hash-chain herberekening, RLS, rolattributen |
| `haproxy/haproxy.cfg.example` | Primary/sync-replica routing op Patroni REST `/primary` en `/synchronous`, health-check met clientcertificaat |
| `ci/run-ha-pitr.sh` + `ci/Dockerfile` | Ephemeral PG18 + pgBackRest in CI: mTLS, sync replicatie, promotie, encrypted backup, PITR |
| `scripts/validate-config.py` | Statische invarianten-gate over alle config in deze map (stdlib-only) |

## Synchrone replicatie: keuze en grens

`synchronous_mode: true`, `synchronous_mode_strict: false`,
`synchronous_commit: on`. Zolang de replica gezond is, commit een transactie
pas als de WAL op de replica is geflusht (`on` = remote flush); failover
verliest dan geen gecommitte transactie. Valt de replica weg, dan degradeert
Patroni naar async in plaats van alle writes te blokkeren — beschikbaarheid
boven strikte nul-verlies-garantie tijdens dat venster. Dat is de bestaande
staging-voorstelkeuze (gate G9) en blijft een expliciete beslissing van Jona:
`strict: true` geeft nul verlies ook bij replica-uitval, maar maakt de
primary read-only zodra de enige replica wegvalt. `remote_apply` is bewust
niet gekozen: het wacht op replay op de replica (latency + blokkade bij
apply-conflicten) en koopt alleen read-your-writes op de replica, die de app
niet gebruikt. `maximum_lag_on_failover: 1MB` begrenst hoeveel een
async-gedegradeerde replica bij failover mag achterlopen; daarboven faalt de
failover liever dan stil data te verliezen.

## mTLS / verify-full

Elke hostverbinding is `hostssl … cert clientcert=verify-full`: het
clientcertificaat moet door de interne CA zijn uitgegeven én de CN moet exact
de DB-rol zijn. Er bestaan geen wachtwoorden voor deze rollen
(`roles.sql` zet `PASSWORD NULL`). Clients verbinden met
`sslmode=verify-full` tegen dezelfde interne CA (app-kant al gebouwd:
`DATABASE_TLS_*`, zie `docs/SELFHOST.md`). Plaintext wordt geweigerd
(`host all all … reject` als laatste regel), TLS onder 1.3 eveneens.
Uitzondering is alleen de lokale socket voor de superuser op de datanode zelf
(`local all postgres peer`), nodig voor pgBackRest/Patroni-beheer; die socket
verlaat de node niet. Certificaten vallen buiten de back-up; heruitgifte via
de interne CA is het herstelpad, met CA-overlap bij rotatie.

## Rolscheiding (deny-by-default)

- `rout_migrator` — enige DDL-rol, eigenaar van schema-objecten, alleen voor
  migraties, nooit in app-env. Default privileges geven nieuwe tabellen
  automatisch DML aan `rout_app` en alleen SELECT/INSERT aan `rout_admin`;
  nieuwe functies krijgen geen EXECUTE voor PUBLIC.
- `rout_app` / `rout_auth` / `rout_system` — bestaande capability-rollen
  (NOLOGIN, db/0309), elk bereikt via een eigen login
  (`rout_runtime_app/auth/system`, `INHERIT FALSE`, lid van exact één rol),
  zodat zijwaarts stappen met `SET ROLE` faalt met 42501 (al bewezen in
  `pg18-integration.yml`). `rout_system` krijgt bewust géén directe
  tabelrechten: alleen SECURITY DEFINER-functies.
- `rout_admin` — eigen login + eigen clientcertificaat voor het
  admin-oppervlak: geen DDL, geen UPDATE/DELETE (audit append-only),
  NOSUPERUSER/NOBYPASSRLS. Bestaande tabellen worden door `roles.sql` niet
  opnieuw gegrant; dat zou bestaande fijne grants (584 definers, Neon op
  0329) juist verbreden. Admin-grants op bestaande tabellen komen als
  aparte, beoordeelde contract-stap.
- `replicator` (REPLICATION, alleen replicatie) en `rout_rewind`
  (alleen de pg_rewind-functies) zijn gescheiden van elkaar en van elke
  applicatierol.

`roles.sql` is clusterbootstrap voor een vers HA-cluster, geen migratie voor
Neon: niet draaien tegen productie. Staat `rout_app` ergens nog als LOGIN,
dan eerst de per-rol login uitrollen en pas daarna NOLOGIN zetten
(contract-stap), anders breekt de runtime.

## pgBackRest: encryptie, retentie en Object Lock

Repo-encryptie is client-side AES-256-CBC; passphrase en S3-sleutels komen
alleen via env uit tmpfs (SOPS/age), nooit uit een bestand in git. Zonder de
passphrase is de repo onleesbaar — dat bewijst CI met een restorepoging met
een foute passphrase die moet falen. Back-ups draaien vanaf de replica
(`backup-standby=y`) zodat de primary geen backup-I/O ziet; WAL-archivering
is async met spool, zodat een trage S3 de primary niet blokkeert, met
`archive-timeout` als bovengrens op het verliesvenster bij een crash vóór
archivering.

Object Lock COMPLIANCE 30 dagen wordt op bucketniveau gezet bij aanmaak;
pgBackRest zet dat niet zelf. Gevolg dat eerlijk benoemd moet worden:
`pgbackrest expire` kan gelockte objecten niet verwijderen en zal daarop
fouten tot de lock verloopt. Retentie in de config is daarom zo gekozen dat
expire pas na het lockvenster hoeft te verwijderen, en expire-fouten zijn
een alarm, geen stilte. Bucket-aanmaak met default-retention, S3-regio/
URI-stijl van Ceph gva2 en de private-endpoint-vraag zijn activatiegates,
geen aannames in deze config.

## Wat CI bewijst — en wat niet

`.github/workflows/pg18-ha-pitr.yml` draait twee jobs op synthetische data,
zonder productiesecret of netwerkdoel:

1. **Statisch**: `validate-config.py` eist de invarianten hierboven in de
   configbestanden (sync aan, verify-full overal, geen trust op host, geen
   wachtwoord-placeholders, encryptie + retentie aanwezig, etcd-mTLS).
2. **Ephemeral PG18**: bouwt `postgres:18.1` + pgBackRest (≥ 2.55, eerste
   versie met PG18-support), genereert een wegwerp-CA en bewijst:
   mTLS verify-full positief én negatief (geen cert, foute CA, foute
   servername, plaintext), rolprobes uit `probes.sql`, synchrone replicatie
   (`sync_state=sync`, rij zichtbaar op replica), promotie van de replica na
   stoppen van de primary met de sync-rij aanwezig, pgBackRest
   stanza + full backup + WAL-archivering naar een versleutelde repo,
   restore met foute passphrase faalt, PITR-restore naar een tijdstip tussen
   een voor- en na-rij (voor aanwezig, na afwezig), en
   `verify-restored.sql` (rij-aantallen, hash-chain, RLS zonder/met
   tenantcontext, rolattributen).

Niet bewezen in CI, bewust: Patroni/etcd-orchestratie zelf (leader election,
automatische failover, pg_rewind in het echt). Het productie-image
`postgres:18.1 + patroni + pgbackrest` bestaat nog niet als digest-gepind,
Cosign-gesigneerd artifact (images.lock: REQUIRED); een wegwerp-pip-image in
CI zou een andere stack bewijzen dan wat er gedeployed wordt. Patroni-failover
is daarom een staging-acceptatiegate hieronder, geen CI-claim. Handmatige
promotie in CI bewijst alleen dat de sync-replica promoveerbaar is met data.

## Activatiegates (staging, vóór enige cutover)

1. Custom image bouwen in CI (PG 18.1 + Patroni + pgBackRest ≥ 2.55),
   digest-pinnen, SBOM + Cosign, deploy-gate weigert unsigned.
2. Interne CA offline genereren, per-node certs splitsen (data/edge/witness),
   SOPS/age naar tmpfs; CA-rotatie met overlap oefenen.
3. etcd-auth bootstrappen (root alleen voor bootstrap, daarna uitzetten),
   3 voters over az-1/az-2/az-3, snapshot-back-up van etcd zelf.
4. Patroni-failover op staging: primary killen, meten dat HAProxy binnen de
   TTL naar de nieuwe primary wijst, pg_rewind van de oude primary bewijzen,
   split-brain-probe (DCS weg + replica weg) faalt gesloten.
5. Beslissing G9 bevestigen: sync non-strict (deze config) of strict.
6. Ceph-bucket met Object Lock COMPLIANCE 30d aanmaken, S3-regio/URI-stijl
   en private endpoint verifiëren, expire-gedrag tegen gelockte objecten
   meten, wekelijkse PITR-drill als systemd-timer met alarm > 5 min.
7. `roles.sql` + bestaande schema-grants op een echte Neon-kopie draaien,
   rolprobes (`scripts/pg18/probes.ts`) + `probes.sql` groen, daarna pas
   `rout_admin`-grants op bestaande tabellen als contract-stap.
8. PgBouncer upstream volgt de primary (callback), advisory-lock pre-flight
   (xact-scope) groen vóór pooling verkeer serveert.

## Risico's

- Sync non-strict verliest bij failover tijdens replica-uitval het
  async-venster; begrensd door `maximum_lag_on_failover`, niet nul.
- Eén replica = één sync-partner; beide datanodes kwijt is restore-werk,
  geen failover. PITR dekt dat, met RTO van de restore-drill.
- pgBackRest-passphrase kwijt = repo onleesbaar. Split custody offline,
  drill met de echte sleutel alleen op de operatorhost.
- Cert-CN = rolnaam koppelt CA-uitgifte aan DB-autorisatie: wie een
  `rout_migrator`-cert kan uitgeven, heeft DDL. CA-sleutel offline, uitgifte
  gelogd, korte leaf-levensduur.
