# ZK-database: per-user DEK, blind indexes, audit-anchoring (CEILING-4)

Status: fundament live in schema, laag uit. Migratie 0333 is
toegepast op Neon (schema nu 0334, 598 definers waarvan 11
`rout_zk_*`), maar de laag staat uit tot
`ROUT_KEK_PROVIDER=openbao-transit` op de Zwitserse stack na de
Neon-exit. Activatie + rewrap volgen
[`ZK-ACTIVATION-REWRAP.md`](ZK-ACTIVATION-REWRAP.md), elk met eigen
akkoord. Bestaande plaintext-kolommen zijn onaangeraakt; een kolom
hierop migreren is per kolom een vervolgstap met eigen review.

## Waarom per-user Transit-keys

Crypto-shredding die ook backups/WAL dekt, vereist het vernietigen van
sleutelmateriaal dat **niet** in de database-backup zit. Een gedeelde
purpose-KEK (db/0330) kan dat per gebruiker per definitie niet: de
backup bevat de wrapped DEK en de gedeelde KEK overleeft de verwijdering.

Daarom per gebruiker:

- OpenBao Transit-key `rout-user-<uuid>`: `aes256-gcm96`, derived,
  `deletion_allowed=true`, `exportable=false`,
  `allow_plaintext_backup=false`. Provisioning verifieert deze
  eigenschappen via read-back en weigert anders te registreren.
- Per-user DEK (32 bytes random), alleen wrapped opgeslagen
  (`zk_user_keys.wrapped_dek`, context-gebonden aan de user-id).
- Velden lokaal AES-256-GCM onder de DEK, AAD = user+field+versie,
  vorm `zk1.<nonce>.<ct>` (`zk_sealed_fields`).
- Geen DEK-caching: een gecachete DEK overleeft de shred die hem moet
  doden. Elke seal/open is één Transit-unwrap; dat is de eerlijke prijs.

Accountverwijdering = crypto-shredding, twee fasen, retrybaar:

1. `rout_zk_shred_begin` — status `shredding`, nieuwe seals geblokkeerd.
2. Transit-key destroyen + verificatie dat hij weg is (read-back 404).
   Dit is de onomkeerbare stap; vanaf hier openen backup/WAL-kopieën
   van wrapped DEK en ciphertext nooit meer.
3. `rout_zk_shred_complete` — wrapped DEK wissen, sealed/blind rijen
   wissen, tombstone blijft (anti-resurrectie: opnieuw registreren
   onder dezelfde user-id wordt geweigerd, ook na backup-restore).

Crash tussen fasen laat `shredding` achter: seals geblokkeerd, retry
maakt het af, en niemand krijgt te horen dat data weg is terwijl dat
niet zo is. OpenBao onbereikbaar tijdens shred = fout, geen complete.

Rollenscheiding (`deploy/openbao/policies/`): `rout-zkdb-app`
(read-only key-metadata plus encrypt/decrypt/hmac; key-creatie
hoort bij de provision/shred-worker, want het Transit-create-
endpoint vereist update en een update-grant op
`transit/keys/rout-user-*` matcht via glob-prefix ook `/config`
en `/rotate` — tegen een echte OpenBao bewezen in de neon-exit-CI) versus
`rout-zkdb-shred` (create/read/update/delete + config, géén
encrypt/decrypt). Alleen de purge-worker houdt de shred-rol;
rout-admin houdt geen van beide en de code weigert in admin-mode.

## Blind indexes

Lookup zonder plaintext PII (bv. e-mail → account):

```
index = Argon2id(HMAC-Transit(rout-blind-index, "rout-blind-index-v1|field|genormaliseerd"),
                 salt = SHA256("rout-blind-index-salt-v1|field|versie")[0..16],
                 m=64 MiB, t=3, p=1)
```

- DB-lek alleen: geen dictionary-aanval mogelijk, de HMAC-sleutel
  verlaat OpenBao nooit.
- HMAC-sleutel lekt mee: Argon2id maakt elke gok ~64 MiB/3 passes.
- Prijs: één Transit-call + één Argon2id per lookup/write.
- Equality-lekkage is inherent (zelfde waarde → zelfde index,
  frequentie zichtbaar). Truncatie is afgewezen: collisions geven
  verkeerde-account-lookups.
- Normalisatie per veld expliciet (`email`, `handle`, `phone`);
  onbekend veld weigert. Plus-adressering/dots worden niet gevouwen.
- Lookup alleen in systeemcontext (definer weigert ingelogde caller):
  geen enumeratie door leden.

## Audit-anchoring naar het tlog

Out-of-band worker (`scripts/audit-anchor-worker.ts`, periodiek via
systemd-timer/cron, nooit in het request-pad) ankert:

- de globale audit-head (db/0127-keten, db/0308 hash v2): last id,
  head-hash, row count;
- een Merkle-root (RFC 6962) over alle per-user disclosure-heads
  (db/0150), alleen hashes gesorteerd op hash — geen user-ids.

Als canonieke `audit-chain-head`-entry (`rout-anchor/v1`-vorm) naar het
C2SP tlog-tiles log. Daarna matcht een herschreven keten in Postgres —
inclusief een herstelde, bewerkte backup — niet meer met het publieke
log. Append eerst, registreren daarna; zelfde head opnieuw = no-op;
head die achteruit beweegt = weigeren.

De entry is het allowlisted `audit-chain-head`-type van de tlog-engine zelf; encodering en Merkle-root komen uit `src/lib/transparency/tlog.ts`, geen duplicatie.

## Fail-closed / legacy

- `ROUT_KEK_PROVIDER` unset of onbekend = legacy: elke ZK-operatie
  weigert. Geen env-KEK-fallback — die zou de shredding-belofte stil
  breken voor alles wat erdoorheen geseald wordt.
- OpenBao onbereikbaar/sealed/policy-denied/wrong-context/vernietigde
  sleutel: éénzelfde `zkdb_unavailable`, geen oracle.
- Admin-mode weigert altijd.
- Tabellen dicht (RLS aan, geen policies, revoke public/rout_app);
  toegang alleen via de 0333-definers met caller-checks (0309
  deny-by-default blijft staan).

## Eerlijke grenzen

- Dit is het fundament, geen kolom-migratie: zolang PII nog in
  plaintext-kolommen staat, shredt dit alleen wat via deze laag
  geseald is. Per-kolom-migratie + plaintext-kolom droppen is vereist
  vóór enige publieke claim.
- De tombstone bewaart de user-uuid (pseudoniem) om resurrectie te
  blokkeren; dat is een bewuste, gedocumenteerde rest.
- Blind-index-frequentie en sealed-veld-lengte lekken metadata.
- OpenBao zelf wordt vertrouwd voor key-custody; Shamir-unseal/HSM en
  witness-quorum zijn de pinnacle-vervolgstappen, geen onderdeel hiervan.

## Doelarchitectuur-gates (deployment)

- OpenBao- en anchor-worker-images alleen op digest gepind (nooit tag),
  gespiegeld naar de eigen registry, met Cosign-handtekening en SBOM als
  harde CI-gate: unsigned of digest-mismatch = deploy geweigerd.
- OpenBao-policies/rollen en de worker-timer worden via OpenTofu
  uitgerold; `tofu validate` + schema-/lint-check is een verplichte
  pre-apply gate in CI, apply alleen na akkoord met het exacte plan.
