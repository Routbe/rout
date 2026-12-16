# Neon-decommission + crypto-wipe-protocol (Exit C, slotstuk)

Status: **protocol, niets uitgevoerd.** Dit is het laatste stuk van
de exit: Neon pas verwijderen als de Zwitserse stack bewezen draait,
en de kopieën die wij niet kunnen verwijderen (Neon-back-ups, PITR,
WAL-archieven bij de provider) cryptografisch onopenbaar maken.
Elke stap is een eigen akkoord van Jona; decommission is
onomkeerbaar en wordt nooit als bijproduct van de cutover gedaan.

## Eerlijke grens vooraf

Wij kunnen Neon vragen alles te verwijderen en dat via hun API en
support bevestigd krijgen, maar wij kunnen niet bewijzen dat een
provider elke back-upbit heeft gewist. Daarom is de echte garantie
crypto-wipe: alles wat ooit in Neon stond is óf plaintext van vóór
de exit (profielen, publieke data — aanvaardbaar restrisico, hier
benoemd), óf ciphertext onder sleutels die na de rewrap alleen nog
in OpenBao bestaan in een versie die Neon-kopieën niet opent.
Crypto-shredding per gebruiker (0333) dekt daarna ook onze eigen
back-ups; zie [`ZK-ACTIVATION-REWRAP.md`](ZK-ACTIVATION-REWRAP.md).

## Fase 0 — hold (T0 tot T+7d)

- Neon blijft read-only vangnet: replicatie gestopt na READY,
  schrijfrechten ingetrokken, alleen de operator-leesrol blijft.
- Geen decommission-besluit vóór T+7d en vóór 7 dagen aaneengesloten
  groene gates (pinnacle + admin + rout-verify) plus een geslaagde
  PITR-drill op de productiestack (exit-criteria in het runbook).
- In de hold-periode: eindmanifest vastleggen — project/branch/
  database/rol-inventaris, laatste schema (`0334` of het dan-live
  niveau), Merkle-globale-root van de cutover-verificatie,
  audit-head, rij-aantallen. Dit manifest is het bewijs waartegen
  latere vragen ("stond X in Neon?") worden beantwoord zonder Neon.

## Fase 1 — crypto-wipe voorbereiden (eigen akkoord)

1. Rewrap-sweep compleet bewezen: legacy-tellingen 0 in alle
   tabellen, tweede sweep 0 wijzigingen
   (`scripts/kek-rewrap.ts`, gate `openbao-rewrap-zero`), inclusief
   de bekende sweep-blockers. Eén niet-nul blokkeert de wipe.
2. Transit-keys roteren naar een nieuwe versie en alle wraps naar
   die versie rewrapen; daarna `min_decryption_version` verhogen
   tot de nieuwe versie, zodat de oude versie — de enige die
   Neon-era ciphertext opent — door OpenBao geweigerd wordt.
   Timing: pas als het Object-Lock-venster (30d) van pre-cutover
   back-ups verlopen is of die back-ups expliciet als onopenbaar
   worden aanvaard in het beslislog; eerder verhogen maakt onze
   eigen noodrestore onopenbaar.
3. Statische KEK's (env-era) vernietigen volgens split-custody:
   shares ophalen, vernietiging loggen met getuige, env-inventaris
   bewijst dat ze nergens meer staan. De oude waarden zijn dan dood
   omdat er geen v1-wrap meer bestaat die ze opent.
4. Databasewachtwoorden van het Neon-tijdperk zijn per definitie
   statisch geweest: alle rollen op Neon krijgen `PASSWORD NULL`
   of worden gedropt in fase 2; geen enkele waarde wordt hergebruikt
   op de Zwitserse stack (daar zijn logins dynamische 15-minuten-leases van OpenBao, zie
   [`NEON-EXIT-ENGINE.md`](NEON-EXIT-ENGINE.md)).

## Fase 2 — Neon verwijderen (eigen akkoord, onomkeerbaar)

Volgorde, elk met verificatie-read-back en beslislog-regel:

1. Alle branches behalve main verwijderen (inclusief temp-branches
   van dry-runs; inventaris uit fase 0 als checklist, 0 over).
2. Rollen intrekken: eerst login uitschakelen, dan droppen;
   API-keys en connection-strings in de Neon-console intrekken.
3. Project verwijderen via console/API. Daarna bewijzen: project
   niet meer zichtbaar voor het account, geen `DATABASE_URL` of
   andere env wijst nog naar Neon (env-inventaris + code-search op
   `neon.tech` in repo en deploymentconfiguratie, 0 treffers buiten
   historische documentatie).
4. Schriftelijke verwijderbevestiging aan Neon support vragen:
   project, branches, back-ups/PITR-retentie en de termijn waarop
   provider-kopieën volgens hun beleid verdwijnen. Antwoord wordt
   gearchiveerd bij het eindmanifest. Geen antwoord of een vaag
   antwoord verandert niets aan de crypto-wipe-garantie, maar wordt
   wel als open restpunt gelogd, niet weggemoffeld.
5. DNS/env/code-restanten: deletie-PR die Neon-specifieke code en
   configuratie verwijdert (eigen review, volledige CI), zodat
   "terug naar Neon" ook in code geen pad meer is.

## Fase 3 — afsluiting

- Beslislog + eindmanifest + verwijderbevestiging + rewrap-bewijs
  (tellingen, key-versies, `min_decryption_version`) als één
  exit-dossier archiveren; Merkle-root en audit-head uit fase 0
  blijven de ankers waartegen de Zwitserse database historisch
  verklaarbaar is.
- Exit-criteria in het runbook afvinken met bewijs per regel.
  Pas dan is de Neon-exit klaar; Vercel/Brevo/Scaleway-decommission
  volgen hun eigen deelrunbooks en worden hier niet meegenomen.

## Wat dit protocol bewust niet doet

Geen enkele live stap wordt hier uitgevoerd of geautomatiseerd:
geen Neon-API-call, geen key-rotatie, geen env-wijziging. Het
protocol wordt pas uitgevoerd na de cutover, in de hold-periode,
met akkoord per fase.
