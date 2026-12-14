# Vanilla PostgreSQL 18 — integratie, cutover en secret-rotatie (Fase 5, P1a)

Status: voorbereiding. Niets hier raakt Neon, Vercel, DNS of Infomaniak aan.
De bewijslast draait in CI (`.github/workflows/pg18-integration.yml`, echte
PostgreSQL 18.1 met interne CA + mTLS) en offline in
`src/test/pg18-role-split-replay.test.ts` (PGlite-replay van alle migraties
t/m het huidige `CODE_SCHEMA_LEVEL`, gedeelde probes in
`scripts/pg18/probes.ts`).

## Rolmodel met `ROUT_DB_ROLE_SPLIT=1`

Capability-rollen (NOLOGIN): `rout_app`, `rout_auth`, `rout_system` (db/0309).
PostgreSQL toetst `SET ROLE` aan het lidmaatschap van de **session_user**.
Eén login die lid is van alle drie kan daarom vanuit elke batch — ook via
SQL-injectie in een `rout_app`-batch — zijwaarts stappen naar `rout_system`.
Dat is in de PG18-CI expliciet als restrisico vastgelegd
(`sideways_single_login_possible_residual`).

Eindstand self-host: **één login per rol**, elk lid van exact één
capability-rol, `INHERIT FALSE`, geen superuser/BYPASSRLS/CREATEDB/CREATEROLE:

| Login | Lid van | Env |
|---|---|---|
| `rout_runtime_app` | `rout_app` | `DATABASE_URL` |
| `rout_runtime_auth` | `rout_auth` | `DATABASE_AUTH_URL` |
| `rout_runtime_system` | `rout_system` | `DATABASE_SYSTEM_URL` |
| `rout_migrator` | eigenaar, alleen migraties | `MIGRATION_URL` (nooit in app-env) |
| `rout_omni_worker`-login | `rout_omni_worker` | `OMNI_DATABASE_URL` |

`DATABASE_AUTH_URL`/`DATABASE_SYSTEM_URL` zonder `ROUT_DB_ROLE_SPLIT=1`
faalt gesloten (`database_role_url_without_split`). Zolang ze leeg zijn
blijft het huidige single-login gedrag (Neon) ongewijzigd.

Bekende expand-restanten (contract-migratie 0327, apart PR na #61–#66):
`rout_app` houdt nog SELECT op 6 `neon_auth`-tabellen en een DELETE-privilege
op `security_audit_logs` (RLS-purge-policy filtert elke rij; privilege
revoken is de contract-stap).

## TLS

Interne CA, `verify-full` via `DATABASE_TLS_CA_PEM` (+ `DATABASE_TLS_SERVERNAME`
als de verbindingshost niet in het certificaat staat), mTLS via
`DATABASE_TLS_CERT_PEM`/`DATABASE_TLS_KEY_PEM`; PostgreSQL-kant
`hostssl ... scram-sha-256 clientcert=verify-ca`, `ssl_min_protocol_version=TLSv1.3`.
Foutieve CA/servername of ontbrekend clientcertificaat = verbinding geweigerd,
geen terugval (bewezen in CI). Certificaten buiten de back-up; heruitgifte via
de interne CA is het herstelpad.

## Cutover (dump/restore met checksums)

`scripts/pg18/cutover.sh dump|restore|verify <bestand>`:

1. `dump` — `pg_dump` 18 custom-format mét privileges (rollen moeten op het
   doel al bestaan), SHA-256-manifest, rij-aantallen per tabel en de
   audit-hash-chain-head naast de dump. URLs alleen via env, nooit argv.
2. `restore` — checksum eerst, doel moet leeg zijn, `--exit-on-error`.
3. `verify` — rij-aantallen en audit-head moeten exact gelijk zijn.

Daarna: `scripts/pg18/replay-and-probe.ts` tegen de herstelde database
(rolprobes + TLS), `verify-selfhost`, profiel/OIDC/passkey-smoke op staging,
pas dan DNS. Logische replicatie blijft het nul-downtime pad uit het
Fase 5-plan; dump/restore is de gemeten fallback.

## Versleutelde back-up + restore-drill

`scripts/pg18/backup-drill.sh <dump>` versleutelt met `age` naar de offline
recipient, ontsleutelt in een scratch-map, eist bit-identieke bytes +
SHA-256-manifest en herstelt in een wegwerp-database waarvan de naam op
`_drill` moet eindigen. Productie: pgBackRest WAL-archivering naar
Infomaniak Ceph S3 met Object Lock (30 dagen), sleutels gescheiden offline;
wekelijkse PITR-drill zonder productie-KEK's bloot te stellen.

## Secret-rotatie-checklist bij cutover

Alles nieuw genereren op de doelhost, nooit kopiëren uit Vercel/Neon,
levering alleen via SOPS/age naar RAM-tmpfs. Uitzondering: sleutels die
bestaande data openen (`ROUT_VAULT_KEK`, `ROUT_SUBJECT_MASTER_KEY`,
`ROUT_EVIDENCE_KEK`) verhuizen ongewijzigd via de geheime configuratie —
roteren daarvan maakt data onleesbaar en is een apart, gepland traject.

- [ ] DB-logins: `rout_migrator`, `rout_runtime_app/auth/system`, omni-login (nieuwe wachtwoorden; oude Neon-rollen intrekken na cutover)
- [ ] Interne CA + server-/clientcertificaten (mTLS), oude CA pas intrekken na overlap
- [ ] `BETTER_AUTH_SECRET`, `CRON_SECRET`, `OMNI_REALTIME_SECRET`
- [ ] `PROMO_CODES` (al genoteerd bij #19: regenereren bij cutover)
- [ ] Provider-secrets die de app echt gebruikt (mail/S3/betaal/identiteit): nieuwe sleutels bij de provider, oude intrekken; ongebruikte Vercel-envs niet meenemen (inventaris-gap uit PR A)
- [ ] Admin-project (`rout.dlp.li`, oude snapshot) meenemen in rotatie of uitzetten
- [ ] age/SOPS-recipients: split custody offline, drill met nieuwe sleutel bewezen
- [ ] Na cutover: Neon/Vercel-tokens intrekken, `DATABASE_URL` nergens meer naar Neon wijzend, audit-head + rij-aantallen opnieuw verifiëren

## HA + PITR (Patroni/etcd, pgBackRest)

De HA-laag bovenop deze cutover staat inert in `infra/postgres-ha/`:
Patroni + etcd (3 voters) met synchrone replicatie, mTLS verify-full met
cert-CN = rolnaam, clusterrollen `rout_migrator` (DDL) en `rout_admin`
(append-only) naast het bestaande capability-model, en pgBackRest met
versleutelde off-site repo naar Ceph S3 gva2. CI
(`.github/workflows/pg18-ha-pitr.yml`) bewijst op synthetische data de
PostgreSQL-laag: sync replicatie, promotie, encrypted backup en PITR naar
een tijdstip met rij/hash/RLS-verificatie. Patroni-failover zelf is een
staging-acceptatiegate; zie `infra/postgres-ha/README.md` voor keuzes,
risico's en gates. Niets hiervan is gedeployed of raakt Neon aan.
