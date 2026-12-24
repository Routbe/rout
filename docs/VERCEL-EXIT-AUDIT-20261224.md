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
