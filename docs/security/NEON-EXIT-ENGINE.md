# Neon-exit-engine — logische replicatie, Merkle-verificatie, drain (Exit C)

Status: **engine + CI-bewijs gebouwd, niets live uitgevoerd.** Main
`de841026`, Neon-schema `0337`, 603 SECURITY DEFINER-functies. Geen
live Neon-SQL, geen infra-mutatie, geen secret in deze PR. De
overkoepelende volgorde blijft
[`../EXIT-CUTOVER-RUNBOOK.md`](../EXIT-CUTOVER-RUNBOOK.md); dit
document is het deelontwerp voor het datapad Neon → Zwitserse PG18
en vervangt daarin de zwakkere rij-aantal-baseline door een
Merkle-bewijs op rijniveau.

Onderdelen:

- `infra/neon-exit/neon_exit.py` — state machine
  (preflight → replicating → draining → verifying → ready/aborted),
  plan-only entry point, fail-closed abort/rollback (R1).
- `infra/neon-exit/merkle_checksum.py` — Merkle-rijchecksum-verifier.
- `infra/neon-exit/ci_harness.py` + `.github/workflows/neon-exit.yml`
  — bewijs met twee PG18-containers onder schrijflast.
- `infra/neon-exit/pg_hba.conf.template`,
  `openbao-pki-db-role.json`, `openbao-database-dynamic-roles.json`,
  `deploy/openbao/policies/rout-db-lease.hcl` — auth-ontwerp hieronder.
- Vervolgstappen: [`ZK-ACTIVATION-REWRAP.md`](ZK-ACTIVATION-REWRAP.md)
  (0333-activatie na de exit) en
  [`NEON-DECOMMISSION.md`](NEON-DECOMMISSION.md) (decommission +
  crypto-wipe).

## Waarom rij-aantallen niet genoeg zijn

Het runbook eiste tot nu toe gelijke rij-aantallen + audit-head.
Dat ziet geen gemuteerde, verwisselde of stil gedropte rij, en geen
kolom die op het doel anders landt. De engine eist daarom exact
**0 drift** op Merkle-niveau:

- Per rij exporteert PostgreSQL alleen `(pk, row_hash)` waarbij
  `row_hash = sha256(record-tekst)` met gepinde sessie-instellingen
  (`timezone=UTC`, `datestyle=ISO`, `extra_float_digits=3`,
  `bytea_output=hex`). Zelfde PG-major + zelfde schema + zelfde pins
  ⇒ byte-identieke tekst voor identieke rijen. Er verlaat geen
  plaintext-rij de database voor verificatie.
- Leaf = `SHA256(0x00 ‖ lp(schema) ‖ lp(table) ‖ lp(pk) ‖ row_hash)`
  (lengte-geprefixeerd, geen veldgrens-ambiguïteit), interne knoop
  RFC 6962-stijl `SHA256(0x01 ‖ links ‖ rechts)`, oneven leaf wordt
  gepromoveerd en nooit gedupliceerd. Lege tabel heeft een eigen
  benoemde root; de globale root vouwt `(schema, tabel, root,
  rij-aantal)` gesorteerd, zodat een gedropte of hernoemde tabel de
  globale root verandert.
- Verdict is binair: identieke globale root én lege gelokaliseerde
  diff (missing/extra/changed per tabel+pk), anders abort. Er is
  geen tolerantieparameter en geen waarschuwingsniveau.
- Tabellen zonder PK worden door preflight geweigerd, tenzij
  `REPLICA IDENTITY FULL` + expliciete allowlist; dan is de
  vergelijking een multiset-vergelijking (duplicaten tellen) en
  lokalisatie gebeurt op row_hash in plaats van pk.

## Replicatie-harness en preflight

- Publicatie noemt **elke tabel expliciet**; `FOR ALL TABLES` wordt
  geweigerd. De tabelset is een auditeerbare lijst: een tabel die
  tijdens de DDL-freeze ontstaat is een zichtbare fout, geen stille
  meenemer. De lijst wordt op T-72h uit de live catalogus gegenereerd
  en in het beslislog vastgelegd (alle schema's, inclusief
  `vault_enclave` en de 0333-zk-tabellen).
- Preflight weigert: `wal_level != logical`, large objects (logische
  replicatie draagt ze niet), unlogged tabellen (repliceren nooit),
  tabellen zonder PK zonder FULL-identity + allowlist, en DDL-drift
  tussen publisher en subscriber. Rollen/grants repliceren niet mee
  en worden vooraf op het doel aangemaakt
  (`infra/postgres-ha/postgres/roles.sql`).
- Logische replicatie op Neon aanzetten is een bewuste, effectief
  onomkeerbare stap met restart en blijft een eigen akkoord in het
  T-72h-venster — nooit een bijproduct van deze engine. Hetzelfde
  geldt voor de replicatierol op Neon en het openen van de
  netwerkroute naar de Zwitserse subscriber.
- De replicatierol heeft `SELECT` nodig op elke gepubliceerde tabel
  (logische replicatie leest als die rol); dat is een brede leesgrant
  die alleen voor het exit-venster bestaat en bij decommission als
  eerste wordt ingetrokken. Subscription: `copy_data=true`, eigen slot, `streaming=parallel`,
  `disable_on_error=true` (een apply-fout stopt zichtbaar in plaats
  van rijen over te slaan), `password_required=true`. De conninfo
  komt uit de omgeving op executiemoment; het plan en alle logs
  tonen alleen de variabelenaam, geredigeerd.

## Freeze, drain < 5 seconden, abort/rollback

1. Freeze mag pas als de lag-gate groen is: `replay_lag < 1s` in
   3 opeenvolgende samples. De drain start dus ingehaald, niet op hoop.
2. Write-freeze aan (onderhoudsmodus, nette 503 + Retry-After),
   publisher-WAL-positie vastgelegd, drain-klok start.
3. Direct na de freeze schrijft de engine één sentinel-rij in een
   mee-gerepliceerde sentinel-tabel: dat forceert een laatste apply
   zodat `latest_end_lsn` voorbij de freeze-positie schuift in plaats
   van op een keepalive te wachten. Drain-budget is **5 seconden** tot de subscriber
   `latest_end_lsn >=` de freeze-positie heeft toegepast met nul
   apply-lag. Overschrijding — ook als hij daarna alsnog inhaalt —
   is abort R1: freeze opheffen op Neon, subscription/slot/
   publicatie in omgekeerde volgorde droppen (idempotent, herstart
   na partiële abort convergeert), nieuw venster plannen. Het budget
   wordt nooit tijdens de vlucht verlengd; een langere freeze is een
   nieuw akkoord, geen retry-lus. Dit verscherpt het runbook, dat
   10 minuten inhaaltijd toestond: met de lag-gate vooraf is 5
   seconden de eerlijke grens en blijft de totale freeze ver onder
   de 5-minuten-doelstelling.
4. Na de drain: Merkle-verificatie 0 drift, sequence-sync met
   strikte assertie `last_value > max(pk)` per sequence (sequences
   repliceren niet mee; één falende assertie = R1), RLS- en
   rolprobes, pas dan READY en de DNS-switch uit het runbook.
5. READY is het point of no return voor R1; daarna gelden R2/R3
   uit het runbook (na de eerste write op de Zwitserse stack is
   forward-fix de norm).

## Auth op het doel: mTLS + SCRAM-SHA-256-PLUS, 15 minuten, geen statische login

Twee onafhankelijke factoren op elke netwerkverbinding, beide met
een levensduur van **15 minuten**, beide uitgegeven door OpenBao:

1. **Dynamische database-credentials** (database secrets engine,
   `openbao-database-dynamic-roles.json`): elke lease maakt een
   splinternieuwe login (`routdb-<rol>-<random>`,
   `default_ttl = max_ttl = 900s`, `VALID UNTIL` op lease-expiratie,
   NOINHERIT-lid van precies één capability-rol). Revocatie dropt de
   rol onmiddellijk; expiratie doodt de login ook zonder revocatie.
   Er is geen statische login en geen statisch wachtwoord om te
   lekken, uit Vercel/Neon te kopiëren of in een env-bestand te
   vinden. Met `channel_binding=require` op de client (gepind in de
   verbindingsconfiguratie, nooit optioneel) onderhandelt het
   SCRAM-wachtwoord **SCRAM-SHA-256-PLUS**: het bewijs is aan het
   TLS-kanaal gebonden, dus een MITM met een eigen TLS-sessie kan
   het niet doorspelen. Eerlijke grens: PostgreSQL kan channel
   binding niet server-side afdwingen; de afdwinging zit in de
   gepinde clientconfiguratie plus mTLS verify-full.
2. **mTLS-clientcertificaat uit OpenBao PKI** (rol
   `rout-db-client`, `ttl = max_ttl = 900s`, EC P-256, alleen
   clientAuth). De lease-agent leest eerst de dynamische
   credentials en laat daarna het certificaat uitgeven met
   CN = die exacte dynamische gebruikersnaam. `pg_hba` eist
   `clientcert=verify-full`: een geldig certificaat voor een andere
   login faalt vóór SCRAM begint. Dynamische namen kunnen niet
   letterlijk in pg_hba staan, dus het user-veld is `all` en de
   binding wordt gedragen door verify-full + app-net-bronbereik +
   de lease zelf: zonder levende lease bestaat de rol niet.
   Expiratie faalt gesloten (pool draineert, geen fallback naar een
   langer levend certificaat).
3. Capability-rollen (`rout_app`/`rout_auth`/`rout_system`) blijven
   NOLOGIN met `PASSWORD NULL`; alleen dynamische logins dragen een
   SCRAM-verifier, en die sterft met de lease. De replicatierol is
   eveneens een dynamische lease (`REPLICATION BYPASSRLS`, SELECT
   op alle schema's), alleen voor het exit-venster. Plaintext
   `host`-verbindingen worden `reject`, nooit gedowngrade. Lokale
   socket is peer-only; er staat geen `trust`-regel in productie.

De lease-agent zelf (credentials + cert ophalen, pool herladen,
fail-closed bij OpenBao-onbereikbaarheid) is een deploymentcomponent
van Fase 5 en wordt hier niet als gebouwd geclaimd; wat deze PR
levert en bewijst is de PostgreSQL-kant, de OpenBao-configuratie en
de policy (`rout-db-lease`: alleen dynamische credentials lezen,
cert-uitgifte voor die login, lease-renew/revoke, al het andere
deny — inclusief transit en server-certificaten).

## CI-bewijs (echte 0338-schema's + echte OpenBao-container)

`.github/workflows/neon-exit.yml` draait de echte state machine
tegen twee gepinde PG18.1-containers plus een gepinde
OpenBao-container (non-dev: raft-storage, init + unseal, Transit/
PKI/Database-engines, AppRole, repo-policies verbatim geladen):

- beide containers replayen **alle** `db/`-migraties in runner-
  volgorde tot `0338` (definer-guard inbegrepen) over mTLS
  verify-full; de catalogi moeten exact gelijk zijn aan
  `db/schema.snapshot.json` — alle 285 tabellen in alle schema's,
  per-tabel RLS/force-RLS/policy-aantallen, exact **603**
  SECURITY DEFINER-functies (520 public + 83 vault_enclave) aan
  beide kanten, identieke catalogus-fingerprints (geen DDL-drift);
- auth-matrix met echte dynamische leases: geldig
  (DN server-side geassert), geen cert, verkeerde CN, verlopen
  cert, fout wachtwoord, plaintext, gerevokeerde lease (rol
  gedropt), verlopen lease (`VALID UNTIL`), sideways-step naar een
  andere capability-rol geweigerd, plus policy-negatieven
  (zkdb-app kan geen DB-credentials lezen of keys deleten, shred
  kan niet encrypten, ceremonie kan niet decrypten, lease-agent
  kan geen transit of server-certificaten);
- 0333-ZK-provisioning op de publisher via de productie-code
  (`ZkDbService` + `OpenBaoUserKeyTransit` over HTTPS/AppRole):
  per-user Transit-key, wrapped DEK, `zk1.`-sealed veld,
  Argon2id(HMAC-Transit) blind index — de wrapped DEK repliceert
  dus mee met de rest van het schema;
- subscriber-voorbereiding: migratie-seedrijen (229 in 6 tabellen,
  o.a. promo_codes/handle_registry) worden op de subscriber
  verwijderd en leegte exact geassert — initial copy insert en
  sterft anders op unique constraints; publisher onaangeroerd;
- logische replicatie van **alle 285 tabellen** (expliciete
  publicatielijst) als dynamische replicatie-lease, onder 4
  gelijktijdige schrijvers op echte tabellen
  (users/login_codes/profile_visits insert/update/delete) tijdens
  initial sync én streaming; lag-gate, freeze, drain gemeten onder
  het 5-secondenbudget, Merkle **0 drift** over elke rij van elke
  tabel, sequence-assertie over alle sequences, READY-verdict als
  artifact;
- tamper-negatief: één gemuteerde subscriber-rij maakt de verifier
  drift rapporteren en weigeren; herstel brengt hem terug op 0;
- ZK-activatie op de subscriber: gerepliceerde seal opent, blind
  lookup raakt, per-user Transit-key geroteerd en de wrapped DEK
  onder de rewrap-only ceremonie-AppRole naar v2 gerewrapped, seal
  opent nog steeds, crypto-shredding vernietigt de Transit-key
  (404-read-back) en het sealed veld opent niet meer;
- abort-drill op het echte schema: apply uitgeschakeld ⇒ drain kan
  het budget niet halen ⇒ abort R1, rollback dropt
  subscription/slot/publicatie, publisher weer schrijfbaar,
  leases gerevokeerd en rollen weg.

Wat CI bewust **niet** bewijst: Neon als publisher (wal_level,
replicatierol, netwerkroute), productie-datavolumes, OpenBao als
Shamir-5/3-Raft-cluster (CI is single-node raft met 1-of-1
unseal), de least-privilege CREATEROLE-root voor de database-engine
(CI gebruikt de throwaway postgres-superuser), en de lease-agent.
Dat zijn staging-gates in het runbook (`merkle-zero-drift`,
`drain-under-5s`, `mtls-scram-plus-15min`), elk met vers bewijs
vóór T0. Eerlijk gat: `db/0333` heeft geen rewrap-definer, dus de
rewrap-rij-update loopt in CI via een owner-connectie; een
productie-sweep heeft een migrator-write of een toekomstige
definer nodig (dat wijzigt de 603-telling en is een eigen
beslissing, geen stille aanname).

## Wat deze engine bewust niet doet

Geen live stap: geen Neon-SQL, geen DNS, geen Vercel/Infomaniak-
mutatie, geen secret-waarde. Het entry point is plan-only en weigert
`--execute`; executie loopt via de operator-harness na expliciet
akkoord per stap, met dezelfde state machine die CI bewijst.
