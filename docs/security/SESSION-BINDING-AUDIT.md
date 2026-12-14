# Sessie-binding audit — anti-cookie-theft / device-bound hardening

Status: audit op `main` 0834ec5c, 2026-12-14 (nachtshift track 6). S1 t/m S4 zijn uitgewerkt in de sessie-hardening-PR op main `00bb6481` (db/0331 voorbereid, niet toegepast); zie `SESSION-HARDENING.md` voor ontwerp, rollout en restrisico's.
Scope: de Better Auth-sessiecookie (System A) en wat een gestolen cookie
waard is. Geen gedragswijziging in deze PR: de gaten hieronder vragen
eigen PR's met eigen akkoord, omdat ze inloggedrag raken.

## Wat al sterk is (bewijs)

| Eigenschap | Stand | Bewijs |
|---|---|---|
| Cookie-prefix | `__Host-` op sessie/CSRF/2FA-cookies: Secure + Path=/ + geen Domain, dus een gebruikerssubdomein kan ze niet planten of overschrijven | `src/lib/better-auth.server.ts:435` |
| Cookie-attributen | HttpOnly + Secure + SameSite=Lax + Path=/, centraal afgedwongen | `src/lib/auth-origin.ts:18`, `src/lib/better-auth.server.ts:441` |
| Levensduur | 90 dagen sliding, refresh pas na 24 uur, absolute cap van 90 dagen in de database (immutable `absolute_expires_at` + clamp-trigger, db/0306) | `src/lib/auth/session-policy.ts:11`, `src/lib/better-auth.server.ts:368` |
| Geen cookie-cache | `cookieCache` staat nergens aan; elke request leest de sessie uit de database, dus intrekken werkt direct | `src/lib/auth/bridge.server.ts:31` (getSession per request), geen `cookieCache` in `src/lib/better-auth.server.ts` |
| Step-up los van sessie | Gevoelige acties eisen een HMAC-getekende HttpOnly step-up-cookie van max. 120 s, SameSite=Strict; een verse wachtwoord/e-mailsessie telt nooit als biometrie-bewijs | `src/lib/auth/step-up.server.ts:171` |
| Nieuwe-inlog-melding | Bij sessie-creatie gaat er een melding uit met user-agent | `src/lib/better-auth.server.ts:402` |
| Logout-CSRF | `/oauth/end-session` beëindigt alleen same-origin/typed requests; cross-site krijgt een bevestigingspagina (de Lax-cookie rijdt mee op cross-site GETs) | `src/lib/oauth/AGENTS.md` (end-session-regel) |

## Gaten

### S1 — Geen device/IP/UA-binding bij sessiegebruik (grootste gat)
De sessie wordt bij creatie vastgelegd met IP/user-agent
(`ipAddressHeaders`, `src/lib/better-auth.server.ts` advanced-blok), maar
bij gebruik vergelijkt niets het verzoek met die waarden:
`getAuthIdentity()` accepteert elke request met een geldige cookie
(`src/lib/auth/bridge.server.ts:31`). Een gestolen cookie werkt dus
vanaf elk netwerk en elke browser, tot 90 dagen, en de sliding refresh
houdt hem in leven zolang de dief hem minstens dagelijks gebruikt. De
nieuwe-inlog-melding vuurt alleen bij creatie, niet bij hergebruik vanaf
een vreemd netwerk.
Aanpak (eigen PR): zachte binding eerst — UA-familie + IP-/24 (v4) of
/48 (v6) mismatch loggen en melden, niet blokkeren (mobiele netwerken
wisselen legitiem van IP); daarna mismatch = step-up eisen voor
gevoelige acties en sessie markeren in het sessie-overzicht. Harde
IP-binding afwijzen: breekt mobiel gebruik en is omzeilbaar via
dezelfde NAT/VPN-exit als het slachtoffer.

### S2 — Sessietoken bruikbaar in de database
Eigen code hasht opaque tokens vóór opslag (`src/lib/auth/token-hash.server.ts`),
maar voor de Better Auth-sessie is er geen hash-laag in de adapter
(`src/lib/neon-kysely.server.ts` bevat geen token-transformatie): wat
Better Auth aanlevert, staat in `neon_auth.session`. Wie alleen de
database leest (backup, replica, SQL-injectie elders), heeft daarmee
vermoedelijk direct bruikbare sessies. Te verifiëren tegen de
Better Auth-versie in de lockfile vóór de fix; aanpak is een
adapter-wrapper die alleen SHA-256(token) opslaat en opzoekt, met
migratie van bestaande sessies (of geforceerd opnieuw inloggen — er
zijn nog 0 actieve gebruikers, dus dat is nu goedkoop en later duur).
Eigen PR + akkoord; raakt inlogpad.

### S3 — `trust_device`-cookie zonder zichtbare levensduur-keuze
De 2FA-plugin krijgt een `__Host-...trust_device`-cookie
(`src/lib/better-auth.server.ts:445`), maar er staat geen expliciete
`trustDeviceMaxAge` in de configuratie: de plugin-default bepaalt hoe
lang een apparaat 2FA mag overslaan. Aanpak (klein, kan met S1 mee):
expliciet zetten (bv. 30 dagen), documenteren, en in het
sessie-overzicht tonen welke apparaten vertrouwd zijn.

### S4 — Geen expliciete `freshAge`
Better Auth kent `session.freshAge` voor gevoelige operaties; die staat
niet expliciet in `src/lib/better-auth.server.ts:368`. De eigen
step-up-laag (120 s) dekt de gevoelige ROUT-acties al, dus dit is
defense-in-depth, geen open gat: expliciet zetten zodat een
plugin-default-wijziging bij een upgrade niets stilletjes verruimt.

## Bewust niet voorgesteld
- **WebAuthn-gebonden sessies / DPoP voor browsercookies**: de browser
  heeft geen standaard sender-constraining voor cookies; een
  service-worker-sleutel is omzeilbaar en breekt meerdere tabbladen.
  De passkey-step-up is hier het eerlijke equivalent.
- **Kortere sessieduur als enige maatregel**: 90 dagen is een
  eigenaarsbeslissing (2026-11-17); binding + melding (S1) verkleint
  het risico zonder dagelijks opnieuw inloggen.
- **TLS client certificates / Token Binding**: geen browsersteun meer.

## Volgorde
1. S2 verifiëren en fixen zolang er 0 gebruikers zijn (goedkoopste moment).
2. S1 zachte binding + melding, daarna step-up bij mismatch.
3. S3+S4 expliciete configuratie, mee met S1.
