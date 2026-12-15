# ZK-activatie + rewrap-runbook (0333, na de Neon-exit)

Status: **runbook, niets uitgevoerd.** Migratie
`0333_zk_user_keys_blind_index_anchor.sql` is live op Neon
(schema `0334` na `0334_zero_ip`, 598 definers, waarvan 11
`rout_zk_*`), maar de laag staat uit: zolang
`ROUT_KEK_PROVIDER` niet `openbao-transit` is, weigert elke
ZK-operatie (legacy-modus, geen env-KEK-fallback — zie
[`ZK-DATABASE.md`](ZK-DATABASE.md)). Activatie gebeurt bewust pas
**na** de Neon-exit ([`NEON-EXIT-ENGINE.md`](NEON-EXIT-ENGINE.md)):
per-user Transit-keys provisioneren terwijl de database nog bij
Neon staat zou crypto-shredding beloven over back-ups die wij niet
beheersen. Eerst eigen stack, dan activatie, dan pas claims.

Elke stap hieronder is een eigen akkoord; een akkoord dekt alleen
de genoemde stap en condities. Niets in dit runbook draait
automatisch.

## Voorwaarden (allemaal, vóór stap 1)

- [ ] Cutover READY + post-cutover gates groen (runbook), Neon in
  de T+7d-hold of al gedecommissioned volgens
  [`NEON-DECOMMISSION.md`](NEON-DECOMMISSION.md).
- [ ] OpenBao-cluster op de Zwitserse stack, Shamir 5/3-ceremonie
  gedaan, policies uit `deploy/openbao/policies/` toegepast
  (`rout-zkdb-app` zonder delete/config, `rout-zkdb-shred` alleen
  bij de purge-worker, rout-admin geen van beide).
- [ ] Transit-flip van de bestaande KEK's klaar of gedaan
  (`openbao-rewrap-zero`: legacy-tellingen 0, tweede sweep 0
  wijzigingen; `scripts/kek-rewrap.ts`). ZK-activatie bovenop een
  halve transit-flip is verboden: twee key-ceremonies tegelijk
  maakt elke fout onherleidbaar.
- [ ] Blind-index-key `rout-blind-index` bestaat met de eigenschappen
  uit `ZK-DATABASE.md` (niet-exporteerbaar, geen plaintext-backup),
  read-back geverifieerd.
- [ ] Anchor-worker draait en heeft minstens één `audit-chain-head`
  geankerd, zodat de activatie zelf in de geankerde keten valt.

## Stap 1 — activatieflip (eigen akkoord)

1. `ROUT_KEK_PROVIDER=openbao-transit` op de app-nodes (nooit op
   rout-admin; admin-modus weigert ZK altijd), statische KEK's
   afwezig in de omgeving (env-inventaris bewezen).
2. Smoke op staging-naam: één testgebruiker provisioneren
   (per-user key `rout-user-<uuid>`: aes256-gcm96, derived,
   deletion_allowed, niet-exporteerbaar, geen plaintext-backup —
   provisioning verifieert via read-back en weigert anders),
   seal/open één veld, blind-index lookup in systeemcontext,
   shred de testgebruiker volledig (begin → key destroy +
   read-back 404 → complete) en bewijs dat het veld daarna
   onopenbaar is, ook uit een verse PITR-restore van vóór de shred.
3. Pas als de smoke inclusief shred-bewijs groen is: flip op
   productie. Falen = flip terug (legacy-modus weigert weer alles;
   er is nog geen productiedata onder per-user keys, dus terug is
   verliesvrij — dat is precies waarom activatie vóór backfill komt).

## Stap 2 — provisioning-backfill (eigen akkoord)

- Per bestaande gebruiker: per-user key provisioneren door de
  provision/shred-worker (de app-rol is read-only op keys; een
  update-grant zou via glob-prefix ook `/config` en `/rotate`
  raken) inclusief `deletion_allowed` via het config-endpoint,
  daarna wrapped DEK registreren via de 0333-definers. Idempotent en hervatbaar:
  opnieuw draaien slaat bestaande registraties over en rapporteert
  tellingen (geprovisioned / overgeslagen / gefaald); één falende
  gebruiker stopt de batch zichtbaar, geen stille skip.
- Snelheid begrensd (Transit-call per gebruiker, geen DEK-caching);
  voortgang en tellingen in het beslislog. Tombstones
  (`shredding`/geshred) worden nooit opnieuw geprovisioned.
- Verificatie: telling `zk_user_keys` == aantal actieve gebruikers
  minus tombstones, steekproef seal/open per cohort, 0 registraties
  zonder bijbehorende Transit-key (read-back steekproef + volledige
  key-lijst-diff tegen OpenBao).

## Stap 3 — blind-index-backfill (eigen akkoord, per veld)

- Per veld (eerst e-mail): normalisatie volgens `ZK-DATABASE.md`
  (geen plus/dot-vouwing), index = Argon2id(HMAC-Transit(...)) met
  de gepinde parameters; lookup blijft systeemcontext-only.
- Dubbele indexen vóór de flip van het lookup-pad rapporteren als
  datakwaliteitsfout, nooit automatisch samenvoegen.
- Het lookup-pad schakelt pas om als de backfill 100% is en een
  schaduwperiode (beide paden, alleen loggen bij verschil) nul
  verschillen toont. Plaintext-kolom blijft tot stap 5 staan.

## Stap 4 — rewrap van bestaande wraps (eigen akkoord)

- Bestaande `ob2.`-wraps (vault-seed, profile-field, psp, support)
  via `scripts/kek-rewrap.ts --rotate` onder de
  `rout-kek-rewrap`-ceremonierol (rewrap-only, geen decrypt):
  dry-run inventaris eerst, dan apply, tweede sweep moet 0
  wijzigingen geven. Per-user DEK-wraps worden niet gerewraped
  onder een andere key — dat zou de shredding-grens verleggen;
  rotatie van een per-user key gebeurt alleen via de key-versie
  van diezelfde Transit-key.
- Pas na een bewezen complete sweep én het verlopen van het
  Object-Lock-venster van pre-activatie back-ups mag
  `min_decryption_version` omhoog (zie decommission-protocol:
  dit is tevens de crypto-wipe van Neon-era kopieën).

## Stap 5 — per-kolom contract (eigen akkoord per kolom)

- Een plaintext-kolom verdwijnt pas als: alle rijen geseald zijn
  onder per-user DEK's, alle lezers via de ZK-laag gaan, de
  Merkle-verifier (exit-engine) op de nieuwe vorm 0 drift toont
  tegen een schaduwkopie, en de contract-migratie als genummerde
  `db/`-migratie met replay-test is gereviewd. Tot dan geldt de
  eerlijke grens uit `ZK-DATABASE.md`: shredding dekt alleen wat
  via de laag geseald is, en er wordt publiek niets anders beweerd.

## Rollback

- Vóór stap 2: flip terug, verliesvrij (stap 1).
- Na stap 2/3: stoppen met provisioneren/backfillen; bestaande
  per-user keys en indexen blijven geldig en nodig voor wat er al
  onder geseald is. Keys vernietigen als "rollback" is verboden —
  dat is crypto-shredding van productiedata, geen rollback.
- Na stap 5 per kolom: forward-fix; de plaintext-kolom terughalen
  vereist een nieuwe migratie en her-sealing, met eigen akkoord en
  expliciet verliesvenster als dat er is.
