# Vercel-exit audit — complete stand 2026-12-24 (avond)

Status: **audit compleet, read-only.** Nul mutaties, nul secret-waarden
gelezen of vastgelegd; alleen namen, aantallen en statussen. Bewijs
(names-only export, 150-namen-matrix als CSV, owner click-sheet) ligt
in de operator-workspace, bewust niet in dit publieke repo. Dit
document is de afgeronde audit inclusief de avondstand; eerdere
deelrapporten (fase 1–5) zijn hierin verwerkt en waar nodig
gecorrigeerd.

## Fase-scorebord

| Fase | Stand | Bewijs / restant |
|---|---|---|
| 1 Names-only export | Klaar 2026-12-22 | rout 165 entries/149 namen, rout-admin 23/23, 0 onbekende namen vs inventaris |
| 2 u/r naar eigen edge | Live gen35 | health 0337 beide hosts, 17 timers |
| 3 DNS: wildcard weg, delegaties weg | Klaar 2026-12-23 | u/r A+AAAA TTL300 naar v9, `*.rout.be` verwijderd, id/sign/random NXDOMAIN, mail ongemoeid |
| 4 Git-disconnect | Klaar 2026-12-23 | beide projecten `link: null`, geen webhooks, laatste deployments 2026-12-15; GitHub App-installatie verwijderen is een owner-klik, nog onbevestigd |
| 5 Secret-rotatie | **Loopt** | Batch 1 bridging live (gen42, Scaleway-paar gecorrigeerd gen47–49), Track 1 dual-verify code live gen50–53; Batch 2/3 wachten op owner one-sitting; oude keys nog actief, niets gerevoked |
| 6 Teardown | **Niet gestart** | Pas na 72u-gate (~2026-12-26 08:03 CET) én aparte GO: cron uit, domeinen los, projecten/teams/integraties/certs verwijderen |

Cutover is dus geen exit: zolang fase 5/6 open staan, bestaat er een
kopie van de env-namen én waarden in Vercel en één actieve runtime
(hieronder). Exit is pas bewezen als fase 6 klaar is én elke tainted
naam geroteerd + oud gerevoked + negatief getest is.

## Live stand (read-only geverifieerd 2026-12-24)

- Twee teams. Productieteam: projecten `rout` + `rout-admin`, beide
  Git-los, 0 integraties, 0 shared env. Env onveranderd sinds fase 1:
  rout 165 entries/149 namen (production/preview/development-targets),
  rout-admin 23 namen alleen production. Preview+development-targets
  betekenen dat preview-deployments dezelfde secret-namen kregen;
  rotatie behandelt alle targets als tainted, niet alleen production.
- Tweede team: 0 projecten, maar integraties `supabase` + `resend`
  (read-write scopes, geen projecten), een externe `rout.be`-zone en
  5 auto-renew certificaten (apex, www, u, `*.u`, `*.r`) staan er nog.
  Onderliggende Supabase/Resend-resources zijn niet uitgelezen (gat,
  owner-check in fase 6).
- Laatste deployments 2026-12-15; geen nieuwe sinds Git-disconnect.

## Bevindingen die actie vragen (geen mutatie gedaan)

1. **P1 — Vercel-cron `rout` staat nog ENABLED**: pad
   `/api/public/cron/cleanup-assets`, schema `0 3 * * *`, op een oude
   deployment met de oude (tainted) env. Dit is de enige nog actieve
   runtime op Vercel en kan dagelijks tegen Neon/Scaleway draaien.
   rout-admin-cron is wél disabled. Actie: disablen bij teardown, of
   eerder op expliciete GO; verifieer daarna dat er geen 03:00-run
   meer plaatsvindt.
2. **Domeinen nog aan projecten gekoppeld** (DNS wijst al naar v9,
   dus geen verkeer, wel rollback-/kapingsoppervlak): rout heeft
   apex, www, u, `*.rout.be`, `*.u`, `*.r` plus het platform-subdomein;
   rout-admin heeft het admin-domein plus platform-subdomein.
   Losmaken is fase 6, na de gate, op GO.
3. **Aliases**: rout-admin 3; rout ≥100 branch-aliases — oude
   preview-deployments blijven bereikbaar zolang het project bestaat.
   Deployment-protection-stand is niet uitgelezen (gat).
4. **Code-zero bevestigd**: geen productieverwijzing naar
   `*.vercel.app` of `VERCEL_URL` (alleen host-rejectie + tests).
   Auth-origin en e-maillinks komen uit config met `rout.be` als
   fallback. Gat: werkelijke env-waarden op v9 zijn bewust niet
   gelezen; bij elke batch positief testen dat links/redirects
   `rout.be` tonen, nooit een platform-domein.
5. **Webhook- en redirect-oppervlak** (provider-side te verifiëren in
   de one-sitting): Stripe, Didit, bunq, banking, Telegram
   (setWebhook opnieuw na tokenrotatie), weather (token in URL —
   check wie hem kent), kChat uitgaand. OAuth-redirects bij
   Google/GitHub/GitLab/Apple/Snapchat/Spotify/Infomaniak/bunq
   opschonen tot alleen `rout.be` (+ eventueel admin-host); een
   achtergebleven platform-redirect plus tainted client-secret is
   een account-takeover-pad zolang de oude deployment leeft.

## De 150 namen, eerlijk geteld

Correctie op eerdere samenvattingen: niet alle 150 namen zijn
tainted secrets. De matrix telt **73 secret-vormige namen met
tainted=YES** en **77 config-namen** (recreate/remove, geen secret).
Statussen van de 73: 36 TAINTED-OPEN, 16 never-blind (data-openende
sleutels, dual-verify/re-wrap per stuk), 13 revoke-only, 3
bridged-old-active (Brevo/Scaleway, oude keys nog actief), 2
open-admin (oude Brevo + SMTP-wachtwoorden in rout-admin), 2
remove-only, 1 verify-provider. Klassen: 27 provider-rotate, 16
split-custody never-blind, 13 generate-new, 4 force-relogin,
rest config/remove.

Regel per rij, zonder uitzondering: nieuw aanmaken (oude blijft
werken) → secure card → één v9-generatie per batch → positieve
flowtest → oude revoken → negatieve test (oude waarde faalt) →
custody-export bijwerken. Rollback tot het revoke-moment is de
vorige generatie. Nooit een waarde in chat/log/git. Additive-first
klikken; instant-kill (Telegram) alleen stand-by met v9 groen.

## Wat er sinds de ochtendaudit veranderde (avondstand)

- **Gen49–53 wijzigden geen env** (`secrets: null` in alle vijf
  deploy-PR's): geen verse custody-export nodig voor die generaties;
  de gedateerde export van 2026-12-24 blijft actueel. De blind
  custody/decryptie-proof van de owner staat nog open en blokkeert
  elke revoke/teardown.
- **Track 1 dual-verify code live** gen50–53 (wallet, go-link,
  booking, audit-Ed25519), deploy-before-provision: geen V2/rotatie/
  REQUIRE geprovisioned, oude secrets behouden. Live feature-proofs
  (#287 issued-pass, #286 live signer, magic-link redeem, gen53
  console/timers) staan nog open; nieuwe live wijzigingen zijn
  gepauzeerd tot die gates runtime-bewezen zijn.
- **ImprovMX: purge, geen rotatie.** Beslissing 2026-12-24:
  definitief verwijderen (key/code/default), Draft-PR klaar,
  account pas na dlp.li-check. Owner-sheet item "nieuwe ImprovMX-key"
  is daarmee **vervallen — niet klikken**.
- **Neon-rolrotatie: overslaan als Pad A volgt.** De EU-PostgreSQL
  migratie ís de rotatie (nieuwe logins/certificaten aan de doelkant,
  oude Neon-rollen intrekken na 72u-fallback). Schuift cutover meer
  dan ~2–3 weken, dan alsnog roteren. Owner-sheet Neon-item is
  voorwaardelijk, geen standaardklik.
- **Brevo List-Unsubscribe/tracking uit** blijft owner-klik #1
  (injectie bewezen provider-zijdig; rout-code verbiedt de header).
  Verificatie op de eerstvolgende transactionele mail plus
  magic-link redeem in dezelfde ronde. Nooit "Afmelden" klikken op
  testmail (suppression-risico).

## Eerlijke gaten

Deployment-protection, werkelijke env-waarden (bewust niet gelezen),
provider-side redirect/webhook-URL's, gekoppelde-account-tellingen
per OAuth-provider, actieve SMS-provider, Supabase/Resend
onderliggende resources, GitHub App-installatie-verwijdering:
allemaal owner-checks in de one-sitting of fase 6, nergens als
bewezen gepresenteerd. Fase 6 start niet vóór ~2026-12-26 08:03 CET
en alleen op aparte GO; fase 5-revokes niet vóór de custody-proof en
groene batchtests.

## Update 2026-12-27 — gen55–59, custody-proof, cron uit, gitleaks-triage

Status: **refresh van de stand, nog steeds nul teardown.** Fase 6 is
niet gestart en vraagt een aparte GO; niets hieronder is een
uitvoering. Namen/aantallen/statussen alleen, geen waarden.

- **Gen55–59 live, productie gen59.** Gen55 ImprovMX-purge (account
  en dlp.li-MX ongemoeid), gen56 scanner-proof magic-link + schema
  0338, gen57–58 audit-Ed25519-signer live (checkpoint-proof PASS
  2026-12-26; die sleutel is op v9 gegenereerd, nooit in Vercel
  geweest en blijft buiten de rotatie-scope), gen59 verwijderde de
  TempURL-overlay-slot (`secrets: null`, geen codewijziging live;
  health 200/0338 op beide hosts, IPv4+IPv6). Wallet dual-verify
  (#287) blijft **UNVERIFIED**, niet FAIL: 0 productie-passes om te
  verifiëren, route antwoordt 401, geen 500.
- **Custody-proof PASS (owner, 2026-12-27).** Dual-recipient
  age-bundle id17 (165 namen: rout 138 / admin 25 / cron 2, incl. de
  3 live audit-namen; SHA-256 exact, 0 plaintext, temp opgeruimd).
  Daarmee is de blind-decryptie-gate die elke revoke/teardown
  blokkeerde gesloten. Bundle is een bundel van twee ciphertexts,
  geen verse single-file export — zo benoemd, niet mooier gemaakt.
- **P1-cron gesloten.** De Vercel-cron `cleanup-assets` (`0 3 * * *`)
  is door de owner op 2026-12-27 in het dashboard **Disabled**
  gezet; de v9-tegenhanger draait op hetzelfde tijdstip. Daarmee is
  de laatste actieve Vercel-runtime uit. Projecten, domeinen,
  aliassen, Hobby-integraties (supabase/resend/zone/certs) en de
  GitHub App-installatie bestaan nog: verwijderen is fase 6, en de
  App-verwijdering blijft owner-klik, onbevestigd.
- **72u-gate gepasseerd** (~2026-12-26 08:03 CET). Dat opent niets
  automatisch: fase 6 start pas op aparte GO, na de laatste
  custody-export en nadat fase-5-rotaties klaar zijn of per naam
  expliciet door de owner zijn vrijgegeven. Teardown vóór rotatie
  laat tainted waarden elders geldig.
- **Fase 5 stand:** rotatie-split vastgesteld (58 config + 32 remove
  + 60 secrets − 2 Neon = 58 actief: 11 interne zero-touch/remove,
  20 keyring/stateful, 26 externe vars per provider gegroepeerd,
  additive-first, instant-kill stand-by). Interne batch is
  fail-closed geblokkeerd: live code kent alleen de bestaande
  overlay-slots; voorbereid is gen60 slot-code → gen61
  overlay-install → gen62 URL-verwijdering + verse custody, wachtend
  op een nieuwe scoped SwiftOperator-token (geen Access Rules,
  Unrestricted uit, TTL ≤24u) plus owner-akkoord. Nul revokes tot nu
  toe; oude keys blijven actief tot live proof + custody per klasse.
- **Klasse A dual-verify, exacte namen (names-only, code op main
  geverifieerd 2026-12-27):** `PUBLIC_REF_SECRET` →
  `PUBLIC_REF_SECRET_V2` en `WALLET_ID_SECRET` →
  `WALLET_ID_SECRET_V2` bestaan als V2-slot in code/inventaris
  (V2 nog niet geprovisioned; wallet UNVERIFIED hierboven).
  `GO_LINK_SECRET` heeft **geen** `_V2`-slot: rotatie is verse
  waarde in `GO_LINK_SECRET` + oude waarde naar
  `GO_LINK_SECRET_PREVIOUS` (verify-only legacy, sunset
  2027-12-23). Booking-token: geen `_V2`; vers in canoniek
  `BOOKING_SIGNING_SECRET`, oud blijft verifiëren via
  `BOOKING_TOKEN_SECRET` (dedicatedCandidates, TTL 14 dagen).
  `BOOKING_HMAC_KEY` heeft **geen** dual-verify-slot in code
  (busy-hash v2 is domein-separatie, geen sleutelversie): rotatie
  vraagt eerst code of een expliciet geaccepteerde resync-rebuild.
  Wie een `_V2`-naam provisioned die de code niet leest, roteert
  theater — eerst slot in code, dan pas waarde.
- **Gitleaks full-history triage klaar (2026-12-27):** 117/117
  bevindingen geclassificeerd, suspect-real **0**, geen urgente
  rotatiepost. Alleen owner-confirm op het voorbeeld-
  `dashboard_token` in de publieke endpoint-catalogus en de CI
  audit-fixture-sleutel (nooit productie); een smalle reviewed
  baseline is een owner-beslissing, geen stilzwijgende allowlist.
  De gitleaks required-check blijft een settings-beslissing.

### Scorebord-delta t.o.v. 24 december

| Fase | Stand 27 dec | Restant |
|---|---|---|
| 5 Secret-rotatie | Loopt, split + custody-proof klaar | Interne batch gen60–62 (token + akkoord), klasse A/B/C per stuk op GO, nul revokes tot proof per klasse |
| 6 Teardown | Niet gestart; cron uit, 72u-gate gepasseerd | Aparte GO na laatste custody-export; domeinen/aliassen/projecten/teams/integraties/certs + GitHub App-verwijdering (owner-klik, onbevestigd) |

Eerlijke gaten ongewijzigd tenzij hierboven gesloten:
deployment-protection, provider-side redirect/webhook-URL's,
actieve SMS-provider, Supabase/Resend-resources en
App-installatie-verwijdering blijven owner-checks in fase 6.
