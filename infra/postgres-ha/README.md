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
| `patroni/patroni.yml.example` | Volledige Patroni-config: strict synchrone replicatie (`remote_apply`), etcd3-quorum over mTLS, watchdog-fencing, `hostssl … cert clientcert=verify-full`, TLS 1.3, WAL-archivering, pg_rewind |
| `etcd/etcd.yml.example` | Eén etcd-voter (3× uitrollen: data-1, data-2, witness), peer- én client-mTLS, auth aan |
| `pgbackrest/pgbackrest.conf.example` | Versleutelde off-site repo (AES-256-CBC), S3 gva2, retentie, async archivering, standby-backup |
| `postgres/roles.sql` | Clusterbootstrap: `rout_migrator` (DDL), `rout_app`/`rout_auth`/`rout_system` (capability, NOLOGIN), `rout_admin`, per-rol logins, `replicator`/`rout_rewind`; deny-by-default |
| `postgres/synthetic.sql` | Synthetische tenant/audit-tabellen met RLS + hash-chain, alleen voor CI/drill (fail-closed guard) |
| `postgres/probes.sql` | Deny-by-default probes: DDL/UPDATE/DELETE/SELECT die per rol moeten falen met 42501 |
| `postgres/verify-restored.sql` | PITR-bewijs: rij-aantallen, voor/na-rij, hash-chain herberekening, RLS, rolattributen |
| `haproxy/haproxy.cfg.example` | Primary/sync-replica routing op Patroni REST `/primary` en `/synchronous`, health-check met clientcertificaat |
| `ci/run-ha-pitr.sh` + `ci/Dockerfile` | Ephemeral PG18 + pgBackRest in CI: mTLS, sync replicatie, promotie, encrypted backup, PITR |
| `scripts/validate-config.py` | Statische invarianten-gate over alle config in deze map (stdlib-only) |

## Synchrone replicatie: gate G9 opgelost, strict (2026-12-14)

Beslissing van Jona, hard-wired in config, OpenTofu-validatie en CI:
**strict synchrone replicatie**. Gecommitte — dat wil zeggen aan de
client geackte — identity/session/audit-data gaat bij failover nooit
verloren. De prijs is bewust beschikbaarheid van writes, nooit stil
dataverlies.

- `synchronous_mode: true` + `synchronous_mode_strict: true` +
  `synchronous_node_count: 1`: Patroni wist
  `synchronous_standby_names` nooit als de enige synchrone standby
  wegvalt. Commits blokkeren dan (en lopen stuk op de client-timeout)
  in plaats van te degraderen naar async. Er is geen automatische
  override; versoepelen is een beoordeelde `patronictl edit-config`
  met expliciete acceptatie van dataverliesrisico, geen runtime-
  fallback en geen OpenTofu-variabelewaarde (de validaties in
  `infra/opentofu/environments/staging/variables.tf` accepteren
  exact één waarde per knop: strict, `remote_apply`,
  `watchdog-required`, 3 etcd-voters).
- `synchronous_commit: remote_apply`: een commit wordt pas geackt
  als de standby de transactie heeft toegepast (replay, zichtbaar),
  niet alleen de WAL heeft geflusht. Een gepromoveerde standby bevat
  dus elke geackte write en serveert die direct. Kosten: commit-
  latency bevat standby-replay, en een apply-conflict op de standby
  blokkeert commits in plaats van data te verliezen.
- Quorum: etcd met 3 voters (data-1, data-2, witness in een derde
  zone), quorum 2. `failsafe_mode: false`: wie het quorum verliest,
  demoteert in plaats van door te serveren op REST-bevestigingen van
  replica's.
- Automatische fencing: `watchdog.mode: required` op
  `/dev/watchdog`. Patroni start niet zonder werkend watchdog-device
  en de watchdog reset de node als de leader-lock niet binnen de TTL
  vernieuwd wordt; een gepartitioneerde ex-primary wordt zo gefenced
  in plaats van naast een nieuwe primary writes te blijven nemen.
  Of de Infomaniak-VM's een bruikbaar watchdog-device leveren
  (softdog of hypervisor-watchdog) is een staging-acceptatiebewijs;
  `required` faalt gesloten als het device ontbreekt, dat is geen
  aanname maar een gate hieronder.
- `max_standby_streaming_delay: 0` + `hot_standby_feedback: off`:
  reads op de standby vertragen apply nooit; een conflicterende
  replica-query wordt geannuleerd (en moet retryen) in plaats van de
  commit-ack tot 30s vast te houden.
- Per login-rol zet `postgres/roles.sql` bovendien
  `synchronous_commit = remote_apply` als sessiedefault, met een
  bootstrap-assertie erop. Eerlijke grens: `synchronous_commit` is
  in PostgreSQL een user-settable GUC en per rol niet te vergrendelen;
  een sessie kán hem zwakker zetten. De garantie geldt voor sessies
  die dat niet doen — app/worker-code zet hem nergens (code-search
  geverifieerd bij deze PR) en dat moet zo blijven.
- `maximum_lag_on_failover: 1MB` begrenst alleen ongecommitte
  WAL-lag van de synchrone standby bij promotie (vacuum, grote
  in-flight transacties). Het is geen verliesvenster voor gecommitte
  data: onder strict is alleen de synchrone standby
  failover-kandidaat en `remote_apply` betekent dat elke geackte
  commit daar al toegepast is. Nul zou promotie blokkeren op
  onschuldige ongecommitte lag zonder de garantie te versterken.

Gevolgen, eerlijk: valt de replica weg, dan stoppen writes (reads op
de primary blijven werken) tot de replica terug is als synchrone
standby. Valt de primary weg, dan promoveert de synchrone standby
met alle geackte data, maar writes blijven geblokkeerd tot de oude
primary gefenced en via pg_rewind als standby heraangesloten is —
twee nodes strict betekent: geen single-node write-modus, ook niet
na een geslaagde failover. Verlies van etcd-quorum (2 van 3 voters)
demoteert/fenced de primary; writes hervatten pas als het quorum
terug is. Wie in een noodgeval toch single-node wil schrijven, doet
dat als expliciete operatorbeslissing met dataverliesrisico, gelogd,
nooit als automatische degradatie.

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
   configbestanden (strict sync + `remote_apply` + watchdog-required +
   failsafe uit, verify-full overal, geen trust op host, geen
   wachtwoord-placeholders, encryptie + retentie aanwezig, etcd-mTLS).
   Daarnaast eist `infra/scripts/policy-check.py` (Infra-workflow)
   dezelfde strict-policy in Patroni-config, OpenTofu-validaties,
   cloud-init en CI-probes tegelijk, met mutatieproeven in
   `infra/tests/test_postgres_ha_strict.py` die bewijzen dat de gate
   bijt als één oppervlak verzwakt wordt, en mock-provider
   OpenTofu-tests die elke zwakkere waarde laten falen op validatie.
2. **Ephemeral PG18**: bouwt `postgres:18.1` + pgBackRest (≥ 2.55, eerste
   versie met PG18-support), genereert een wegwerp-CA en bewijst:
   mTLS verify-full positief én negatief (geen cert, foute CA, foute
   servername, plaintext), rolprobes uit `probes.sql`, strict synchrone
   replicatie (`synchronous_commit=remote_apply`, `sync_state=sync`,
   tenant+audit-rij in één transactie direct zichtbaar op de replica
   zonder polling — polling zou ook onder async slagen), de
   strict-blokkeerprobe (standby gestopt: de commit-ack blokkeert in
   `SyncRep`-wait, bewezen via `pg_stat_activity` — een
   `statement_timeout` begrenst een synchrone-commit-wait niet;
   cancel van de wait commit lokaal zonder ack, precies de onzekere
   uitkomst, en de rij repliceert alsnog bij terugkeer; standby
   terug: resync naar `sync` en commits stromen weer), promotie van
   de replica na stoppen van de primary met alle geackte rijen
   aanwezig, de fencing-probe (gepromoveerde primary met behouden
   `synchronous_standby_names` blokkeert writes zonder peer; pas na
   de gesimuleerde beoordeelde herconfiguratie schrijft hij weer),
   pgBackRest
   stanza + full backup + WAL-archivering naar een versleutelde repo,
   restore met foute passphrase faalt, PITR-restore naar een tijdstip tussen
   een voor- en na-rij (voor aanwezig, na afwezig), en
   `verify-restored.sql` (rij-aantallen, hash-chain, RLS zonder/met
   tenantcontext, rolattributen).

Niet bewezen in CI, bewust: Patroni/etcd-orchestratie zelf (leader election,
automatische failover, pg_rewind in het echt, watchdog-reset van een
gepartitioneerde node, quorumverlies-demotie). CI bewijst het
PostgreSQL-mechanisme waar die controles op steunen — behouden
`synchronous_standby_names` blokkeert commits, `remote_apply` ackt
pas na apply — niet dat Patroni de namen in productie ook echt
behoudt of dat `/dev/watchdog` op de doel-VM's bestaat en reset. Het productie-image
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
4. Patroni-failover op staging onder strict: primary killen, meten dat
   HAProxy binnen de TTL naar de nieuwe primary wijst, alle geackte
   rijen aanwezig, writes geblokkeerd tot de oude primary gefenced en
   via pg_rewind heraangesloten is als synchrone standby, daarna
   writes hervat. Replica killen: writes blokkeren, geen async-
   degradatie, geen enkele geackte rij verloren bij terugkeer.
5. Gate G9 is beslist (strict, 2026-12-14, zie hierboven); resterend
   bewijs: `/dev/watchdog` aanwezig en reset-gedrag gemeten op beide
   datanodes (gepartitioneerde ex-primary wordt gereset, geen
   split-brain), etcd-quorumverlies (2 van 3 voters weg) demoteert/
   fenced de primary, en commit-latency onder `remote_apply` gemeten
   met echte app-load (identity/session/audit-writepad).
6. Ceph-bucket met Object Lock COMPLIANCE 30d aanmaken, S3-regio/URI-stijl
   en private endpoint verifiëren, expire-gedrag tegen gelockte objecten
   meten, wekelijkse PITR-drill als systemd-timer met alarm > 5 min.
7. `roles.sql` + bestaande schema-grants op een echte Neon-kopie draaien,
   rolprobes (`scripts/pg18/probes.ts`) + `probes.sql` groen, daarna pas
   `rout_admin`-grants op bestaande tabellen als contract-stap.
8. PgBouncer upstream volgt de primary (callback), advisory-lock pre-flight
   (xact-scope) groen vóór pooling verkeer serveert.

## Risico's

- Strict sync ruilt write-beschikbaarheid voor nul verlies van
  geackte data: replica- of quorumuitval stopt writes tot herstel of
  een expliciete, gelogde operator-override met dataverliesrisico.
  Client-timeouts en retry-gedrag van de app moeten daarop afgestemd
  zijn; een geblokkeerde commit is geen verloren commit, maar de
  client weet bij timeout niet of hij alsnog landt zodra de standby
  terug is (standaard onzekere uitkomst, idempotentie blijft nodig).
  Een client die tijdens de SyncRep-wait afbreekt of timeout krijgt
  geen ack maar de transactie kan lokaal al gecommit zijn en later
  alsnog repliceren — nooit geackt-en-dan-verloren, wel onzeker.
  Geblokkeerde commits houden PgBouncer-connecties vast; pool-
  uitputting tijdens replica-uitval is het verwachte faalsignaal,
  geen reden om async te degraderen.
- Eén replica = één sync-partner; beide datanodes kwijt is restore-werk,
  geen failover. PITR dekt dat, met RTO van de restore-drill.
- pgBackRest-passphrase kwijt = repo onleesbaar. Split custody offline,
  drill met de echte sleutel alleen op de operatorhost.
- Cert-CN = rolnaam koppelt CA-uitgifte aan DB-autorisatie: wie een
  `rout_migrator`-cert kan uitgeven, heeft DDL. CA-sleutel offline, uitgifte
  gelogd, korte leaf-levensduur.

## 3-node shape (Exit F)

`patroni/patroni-3node.yml.example` and `etcd/etcd-3node.yml.example`
carry the target shape: three data nodes, etcd voter per node, no
separate witness. Strict synchronous replication is unchanged
(`synchronous_mode_strict`, `remote_apply`, watchdog-required
fencing, failsafe off); `synchronous_node_count: 1` now means
FIRST 1 of two standbys, so acknowledged commits keep RPO 0 and
writes survive losing any single node — the two-node shape blocks
writes after a failover until the peer returns, this shape does
not. Dedicated WAL volumes (`cinder_wal_type`) isolate WAL fsync
from data files. The staging pair+witness files remain the proof
path until the 3-node shape is rehearsed on staging.
