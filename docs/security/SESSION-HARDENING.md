# Sessie-hardening S1/S2 — binding, rotatie, token-hash

Status: PR bijgewerkt op main `3e3e17f4`, 2026-12-14. Migratie
`db/0331_session_binding_token_hash.sql` is **voorbereid, niet toegepast**
op Neon; toepassen alleen na expliciete akkoord met de exacte SQL vooraf.
0330 (OpenBao, #95) is inmiddels gemerged en live op Neon; 0331 is de
eerstvolgende migratie. De FAPI-migratie uit #108 is hernummerd naar
0332 (collision-resolutie 2026-12-14): merge/apply-volgorde 0331 vóór
0332; wie als tweede merget regenereert snapshot/inventory-tellingen
(586 + 3 = 589 definers) op de dan-actuele main. Vervolg op
`SESSION-BINDING-AUDIT.md` (S1 t/m S4).

## Wat er verandert

### S2 — geen bruikbare tokens in de database
- **Sessietoken**: Better Auth levert het ruwe token aan zijn adapter en
  zoekt op exacte gelijkheid; de Kysely-gateway (`neon-kysely.server.ts`)
  herschrijft daarom elke query op `neon_auth.session`
  (`session-token-adapter.ts`) zodat alleen
  `sha256:<base64url-digest>` de database bereikt. Teruggegeven rijen
  mappen alleen terug naar het ruwe token als diezelfde query het ruwe
  token aanbood (insert/refresh → cookie), dus `listSessions` toont
  uitsluitend hashes en revoke-met-gelijste-token blijft werken via de
  prefix-passthrough. Een queryvorm die de laag niet herkent wordt
  geweigerd (fail closed): een Better Auth-upgrade die zijn SQL wijzigt
  breekt luid in tests, lekt nooit stil een ruw token.
- **Provider-tokens**: `account.encryptOAuthTokens: true` — access-,
  refresh- en id-tokens van sociale/OIDC-providers staan versleuteld in
  `neon_auth.account`; 0331 nullt de rijen van vóór deze wijziging
  (heruitgifte bij volgende aanmelding; er zijn 0 actieve gebruikers).
- **Verificatie-identifiers**: `verification.storeIdentifier: "hashed"` —
  magic-link/state-tokens staan alleen als digest in
  `neon_auth.verification`; 0331 leegt de tabel (alle rijen zijn per
  ontwerp kortlevend en overleven de deploy sowieso niet).
- Eigen OAuth access/refresh-tokens waren al `token_hash`
  (`oauth_access_tokens`/`oauth_refresh_tokens`), ongewijzigd.
- Eerlijke nuance: de sessiecookie is HMAC-gesigneerd, dus een databaselek
  alleen was nooit direct een sessie; S2 dekt het geval database + secret,
  `listSessions`-blootstelling en revoke-endpoints.

### S1 — binding, rotatie, kortere levensduur
- **Levensduur**: idle-venster 7 dagen (was 90), sliding refresh na 1 uur
  (was 24 uur), absolute cap 30 dagen (was 90; trigger in 0331 + check in
  de bridge). Dit vervangt de eigenaarsbeslissing van 2026-11-17 voor het
  rollende venster en vraagt bij merge expliciete bevestiging.
- **Token-rotatie**: bij elke refresh roteert het sessietoken in dezelfde
  UPDATE; de vorige hash blijft 5 minuten geldig als `prev_token_hash`
  voor in-flight requests. Komt het geroteerde token daarna terug, dan is
  dat hergebruik: de hele sessie wordt ingetrokken en geauditeerd
  (`session.token_reuse`). Een gestolen cookie sterft dus bij de eerstvolgende
  refresh van het slachtoffer, en parallel gebruik door dief en slachtoffer
  triggert de detector in plaats van weken mee te glijden.
- **Context-binding**: elke gebridgde request wordt vergeleken met het
  anker van de sessie (IP-prefix /24 of /48 als keyed hash + user-agent-
  familie, `session_bindings` achter twee caller-gebonden definers).
  Alleen netwerk verplaatst = zacht: toegestaan, gemarkeerd, één melding
  per episode. Browser/OS-familie veranderd of context onverifieerbaar =
  hard: geweigerd tenzij een verse step-up-proof (120 s) de sessie
  her-ankert; anders meldt het lid zich opnieuw aan in de nieuwe context
  en blijft de oude sessie aan de oude context gebonden. IP/UA zijn
  aanvaller-beïnvloedbaar, dus dit is detectie en frictie; het
  cryptografische deel is rotatie + hergebruikdetectie + passkey-step-up.
  Een per-request device-proof (service-worker-sleutel) blijft bewust
  afgewezen zoals in de audit.
- **S3/S4**: `trustDeviceMaxAge` expliciet 30 dagen, `session.freshAge`
  expliciet 1 uur; geen plugin-defaults meer.

## Rollout (expand → contract, fail closed)
1. **Code deployen** (deze PR na merge): hash-laag, kortere levensduur,
   versleutelde provider-tokens en gehashte identifiers werken zonder
   migratie. Bestaande sessies vragen één verse aanmelding (hun ruwe
   token matcht de hash-lookup niet; bewust geen dual-read die ruw blijft
   accepteren), in-flight magic links vervallen.
2. **`db/0331` toepassen** na akkoord: hasht bestaande sessietokens in
   plaats, pint de opgeslagen vorm met een check-constraint, verkort de
   cap-trigger naar 30 dagen, nullt provider-tokens, leegt verification,
   maakt `session_bindings` + 2 definers (inventaris 584 → 586, klasse M).
   De cap-backfill draait met de db/0306-trigger uitgeschakeld, uitsluitend
   binnen de migratietransactie: ingeschakeld herstelt die trigger
   `OLD.absolute_expires_at` bij elke UPDATE en draaide hij de herankering
   stilzwijgend terug (dry-run 2026-12-14: alle 41 sessies bleven op
   90 dagen; productie is toen niet aangeraakt). Direct na de backfill
   bewijst een fail-closed assertie dat geen rij voorbij creatie + 30 dagen
   zit en wordt de 30-dagen-trigger opnieuw aangemaakt en als enabled
   (`tgenabled = 'O'`) geasserteerd, vóór de transactie kan committen.
   Regressiebewijs: `src/test/session-binding-0331.test.ts` zet de echte
   90-dagen-trigger in de fixture en bewijst daarna dat normale UPDATEs de
   cap niet meer kunnen verplaatsen.
3. **`ROUT_SESSION_HARDENING=1` zetten**: rotatie + context-binding aan.
   Met de vlag aan en zonder schema falen sessiechecks gesloten.
4. Verifiëren: aanmelden, `listSessions` toont hashes, refresh roteert,
   drift-melding, gates (`--profile current`/`admin`) groen.

Terugdraaien: vlag uit stopt rotatie/binding direct; hash-laag terugdraaien
betekent opnieuw aanmelden voor iedereen (tokens zijn gehasht opgeslagen).

## Restrisico's / bewust niet in deze PR
- Better Auth-native endpoints (`/api/auth/*`: get-session, list-sessions,
  revoke, update-user) lopen niet door de bridge-binding; gevoelige acties
  daar vallen onder `freshAge` en de eigen step-up-laag. Binding ook op
  die route afdwingen is een vervolgstap.
- Sudo-tokens zijn gebonden aan een HMAC van het sessietoken en vervallen
  dus bij rotatie (max. 300 s oud; fail closed, opnieuw tikken).
- Andere ruwe token-kolommen buiten sessie/refresh-scope blijven bestaan
  (o.a. `bunq_oauth_tokens.access_token`, badge/booking/dashboard-tokens);
  apart traject, hier alleen benoemd.
- `neon_auth.twoFactor.secret` (TOTP-seed) blijft zoals Better Auth het
  opslaat; versleuteling daarvan is een eigen beslissing.
- `neon_auth.verification.value` kan nog geheimen bevatten (bv. de
  PKCE-verifier in OAuth-state); alleen de identifier is gehasht. Rijen
  zijn kortlevend (minuten) en worden bij gebruik verwijderd.
