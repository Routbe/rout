# Adversariële self-audit — 2026-12-14

Basis: main `0b79cfad` (0332 live, 589 definers). Scope: egress/SSRF
(TOCTOU-pin uit #85), timing-side-channels op auth/lookup,
token/nonce-hergebruik (sudo-jti, DPoP, sessie-binding/DBSC-aanloop,
refresh-family) en de volledige SECURITY DEFINER-inventaris.
Elke bevinding hieronder is eerst rood gereproduceerd met een
regressietest en in dezelfde PR gesloten; geen bevinding = bewezen
met bestaande tests, niet verzonnen.

## Gesloten in deze PR

1. **Sessie-binding anchor-poisoning (hoog).** Bij de eerste
   hard-drift van een sessie zonder binding-rij schreef
   `enforceSessionBinding` de *huidige* (aanvallers)context als anchor
   weg; de definer (db/0331) insert dat anchor bij een eerste write.
   Een gestolen cookie werd zo bij de eerste replay geweigerd én
   tegelijk ge-herankerd, waarna de tweede replay binnenkwam. Nu wordt
   het originele creatie-anchor vastgelegd
   (`session-binding.server.test.ts`).
2. **Egress: niet-globale IPv6.** `ipBlocked` liet IPv4-compatible
   `::127.0.0.1` / `::169.254.169.254`, gereserveerde blokken buiten
   `2000::/3` (bv. `4000::1`) en documentatie `3fff::/20` door. Alleen
   global unicast (plus de expliciet ingebedde mapped/NAT64/6to4-vormen
   met publiek ingebed adres) passeert nog.
3. **Egress: redirect-lek.** Een cross-origin 307/308 speelde de body
   opnieuw af naar een host die de caller nooit koos, en alleen
   `Authorization`/`Cookie` werden gestript — `x-api-key`,
   signatures e.d. reisden mee. Body-replay is nu same-origin-only en
   elke credential-achtige header wordt cross-origin verwijderd.
4. **DPoP htu case-folding.** `normalizeHtu` (protocol-ledger)
   lowercasete het hele URL-pad, dus een proof voor `/Ledger` gold
   voor `/ledger`. Host blijft case-insensitive, pad is dat niet meer;
   credentials in de htu worden geweigerd (ook in de EUDI-verifier).
5. **Timing: magic-link mail.** `sendMagicLink` wachtte op
   eligibility-check + code-issue + mailprovider, waardoor op het
   admin-portaal meetbaar was of een adres inlogmail mag ontvangen.
   Het werk loopt nu via `runDeferred` achter de response
   (waitUntil), met await-fallback zonder lifetime-support. Gevolg:
   een mailfout op het admin-portaal verschijnt niet meer in het
   inlogscherm; de gebruiker vraagt opnieuw aan.

## Geauditeerd, geen gat gevonden (bewijs)

- **Pinned egress (#85):** elke user-influenced fetch loopt via
  `pinnedOutboundFetch` (wiring gepind in
  `public-abuse-boundary.test.ts`); rauwe `fetch` in servercode gaat
  alleen naar vaste/env-hosts. DoH-validatie faalt gesloten als één
  familie niet te checken is en één privé antwoord vergiftigt de set;
  de socket is gepind op de gevalideerde set, SNI/Host/certificaat
  blijven de originele host.
- **Timing auth/lookup:** cron-secret, client-secret, sudo-HMAC,
  ALTCHA en webhook-signatures vergelijken constant-time (digests);
  OPAQUE draait het fake-record-pad voor onbekende adressen;
  handle-beschikbaarheid is bewust publiek antwoord, geen geheim.
- **Sudo-jti:** de passkey-proof wordt atomair één keer gespendeerd
  (mint óf single-use actie, nooit beide, nooit in een tweede
  sessie); het sudo-token zelf is bewust stateless-herbruikbaar
  binnen 300 s, gebonden aan lid + sessie. Restrisico hieronder.
- **DPoP-jti:** EUDI/sandbox/OAuth-agent claimen de jti in de gedeelde
  ledger (db/0295, databaseklok, fail-closed bij store-falen);
  protocol-ledger spendt via `rout_protocol_dpop_spend`. htm/htu/iat
  (60 s)/ath worden vóór de claim gecontroleerd, dus junk vult de
  replay-cache niet.
- **Refresh-family (0332):** DPoP-binding en resource worden vóór elke
  mutatie gecheckt; grace (30 s) alleen zelfde client + zelfde sleutel
  + successor ongebruikt; hergebruik daarbuiten trekt de hele family
  en access tokens in dezelfde transactie in.
- **SECURITY DEFINER (589):** exact 506 public + 83 vault_enclave,
  klassen A–N tellen op tot 589, alles pint
  `search_path = pg_catalog, pg_temp`, geen dynamische SQL of temp-DDL
  in een body, en elke schrijvende definer heeft een caller-guard,
  een token-argument, of staat op de gereviewde allowlist in
  `definer-adversarial-audit.test.ts`. PUBLIC-EXECUTE = 0 en
  rout_app-grants worden op een volledige replay bewezen door
  `definer-public-revoke-0312.test.ts` (totaal daar gepind op 589).

## Restrisico / wachtend

- **Sudo-DELETE trekt niet in.** Een gekopieerd sudo-token blijft
  geldig tot de 300 s om zijn (vereist ook de sessiecookie zelf).
  Echte intrekking vraagt een denylist-check per gebruik; dat raakt
  `sudo.server.ts`, waar PR #109 (DBSC) al in zit — bewust niet
  gestapeld.
- **DBSC** bestaat nog niet op main; sessie-binding (IP-prefix +
  UA-familie + rotatie) is de huidige laag, #109 brengt DBSC.
- **Definer guard-semantiek** "geen context = systeem" vertrouwt de
  app-rol om `rout.current_user_id` eerlijk te zetten. Sluit pas met
  de `rout_system`-rolsplitsing (zie `definer-caller-checks.md`).
- **Refresh-grace voor ongebonden grants** geeft binnen 30 s de
  successor aan wie het oude token heeft; FAPI-clients zijn altijd
  DPoP-gebonden, dus daar geldt de sleutelcheck.
- Hardware-gebonden bewijs (passkey-attestatie, kaart-tap) is hier
  niet opnieuw gemeten; dudect-cijfers blijven statistisch bewijs,
  geen garantie.
