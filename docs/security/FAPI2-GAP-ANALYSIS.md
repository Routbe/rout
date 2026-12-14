# FAPI 2.0 + OIDC Conformance Suite — gap-analyse

Status: analyse + eerste kleine fix (RFC 9207 op fout-redirects), 2026-12-13.
Update 2026-12-13 (per-client enforcement): G1-G5 zijn gesloten voor
clients met het operator-toegewezen `fapi2`-profiel (db/0328,
`src/lib/oauth/fapi-profile.ts`). Zo'n client bereikt consent alleen
via een signed JAR-object in een client-geauthenticeerde PAR-push
(plain, ongetekende PAR en JAR-via-browser worden geweigerd vóór
consent/code), met PKCE S256, alleen `private_key_jwt` met
assertion-`aud` exact de issuer, en alleen DPoP-gebonden tokens
(geen Bearer, ook niet via refresh; device/client_credentials
geweigerd). Het profiel is nooit self-service: console/CIMD/DCR
kunnen het niet zetten of wissen en db/0328 blokkeert de app-rollen.
Standaardclients blijven ongewijzigd; de globale discovery-waarden
(`require_pushed_authorization_requests: false`,
`require_signed_request_object: false`) blijven daarom eerlijk.
Dit profiel is strenger dan FAPI 2.0 Security Profile `plain_fapi`
(dat ongetekende PAR accepteert) en is geen volledige Message
Signing (JARM via PAR en signed introspection ontbreken nog).
Update 2026-12-14 (G6/G7/G8-PR): G6, G7 en G8 zijn in code +
db/0332 gesloten (migratie voorbereid, NIET toegepast op Neon —
apart eigenaar-akkoord; expand-veilig: vóór toepassing faalt
gebonden code-uitgifte gesloten, refresh valt terug op v3 zonder
grace, ongebonden flows ongewijzigd). G6: `dpop_jkt` in unsigned
PAR, signed JAR én plain authorize, verzegeld in de PAR-payload,
op de code-rij (`oauth_auth_codes.dpop_jkt`, issue/consume v3;
consume_v2 weigert gebonden codes zodat een rollende oude instance
nooit ongecontroleerd inwissel), /token eist proof van exact die
sleutel, refresh erft de binding. G7: `response_type` server-side
exact `code` in `checkRequest` voor elke carrier (PAR/JAR-waarde
vervangt de browserwaarde), ontbrekend/token/id_token/hybrid =
`unsupported_response_type` error-redirect met `iss`. G8:
`rotate_oauth_refresh_v4` atomair, DPoP/resource-check vóór mutatie,
30 s idempotente retry-grace met AES-GCM-verzegelde successor
(geen plaintext in DB), zelfde client+sleutel+successor-ongebruikt
geeft dezelfde successor terug; hergebruik na grace of na
successor-gebruik revoket onmiddellijk de hele familie;
verkeerde sleutel binnen grace wordt geweigerd zónder revoke.
Formeel bewijs:
`formal/fapi2/` (`no_plain_downgrade` + `client_auth` verified,
`MUTANT_PLAIN_DOWNGRADE` falsifieert beide).
Basis: `main` op `a9601c2` (#49 fase 2, #51 fase 3 gemerged; #62 PAT en
#61–#67 nog open op het moment van schrijven — rebase nodig als die landen
vóór deze PR). Geen merge, geen cloud/DNS/Neon-wijziging in deze PR.

## Welk profiel precies

- **FAPI 2.0 Security Profile (Final, februari 2025)** is het basisprofiel:
  PAR (RFC 9126) verplicht bij de authorization-code flow, PKCE S256,
  `iss` in de authorization response (RFC 9207), alleen
  sender-constrained access tokens (DPoP RFC 9449 **of** mTLS RFC 8705),
  client-authenticatie alleen via `private_key_jwt` of mTLS, alleen
  vertrouwelijke clients, geen implicit/hybrid/ROPC.
- **JAR (RFC 9101) en JARM zijn géén eis van het basisprofiel.** Ze horen
  bij het aparte **FAPI 2.0 Message Signing**-profiel (signed request
  objects op het PAR-endpoint, JARM-responses, signed introspection
  RFC 9701). Wie "FAPI 2.0" zegt en JAR/JARM eist, bedoelt Message
  Signing; dat is een tweede, latere certificering.
- Conformance-plannen (OIDF-suite): `fapi2-security-profile-final-test-plan`
  (varianten: `private_key_jwt` + DPoP + OIDC is de variant die bij ROUT
  past) en later `fapi2-message-signing-final-test-plan`. Daarnaast
  `oidcc-basic-certification-test-plan` + `oidcc-config-certification-test-plan`
  als goedkopere eerste trede.

Belangrijke architectuurkeuze vóór alles hieronder: ROUT bedient vandaag
ook publieke PKCE-clients (CIMD/DCR, agent-lane) en `client_secret`-apps.
Die zijn per definitie niet-FAPI. FAPI-conformiteit kan dus alleen als
**per-client profiel** (bv. `fapi2` vlag op de client) worden afgedwongen,
niet globaal — globaal afdwingen breekt de agent-lane en bestaande apps.
Elke gap hieronder is daarom "voor FAPI-clients afdwingen", tenzij anders
vermeld. De discovery-metadata blijft globaal en moet eerlijk blijven over
wat het endpoint als geheel doet.

## Wat al klopt (bewijs)

| Eis | Stand | Bewijs |
|---|---|---|
| Discovery via RFC 8414 + OIDC | ✅ identiek document op beide well-knowns | `src/lib/oauth/as-metadata.server.ts:7` |
| Alleen `response_type=code`, geen implicit/hybrid/ROPC | ✅ metadata alleen `code`; UI weigert ander type. Kanttekening: server-functies kennen `response_type` niet — een ontbrekend type wordt niet geweigerd (gap G7) | `as-metadata.server.ts:20`, `src/routes/oauth.authorize.tsx:234` |
| Exacte redirect-URI-matching, geen wildcards | ✅ string-exact na validatie; https, http alleen localhost/127.0.0.1 | `src/lib/oauth/redirect-match.ts:56` |
| Code max. 60 s, eenmalig | ✅ TTL 60 s; atomair verbruik in DB | `src/lib/oauth/provider.server.ts:43`, `:582` |
| PKCE S256 als het wordt meegestuurd | ✅ `plain`/kortere challenge geweigerd | `src/lib/oauth/console.functions.ts:409` |
| DPoP-binding `cnf.jkt` + proof-check op userinfo/agent-API | ✅ als de client een proof stuurt | `provider.server.ts:760`, `src/lib/oauth/userinfo-handler.ts:62`, `src/lib/agent/agent-auth.server.ts:69` |
| `private_key_jwt` (ES256/EdDSA, jti-replay-claim) | ✅ | `provider.server.ts:1257`, `src/lib/oauth/device-flow.ts:118` |
| ID-token ES256 | ✅ | `as-metadata.server.ts:38` |
| RFC 8707 audience-binding, RFC 9728 PRM, CIMD/DCR | ✅ fase 2 (#49) | zie #49 |
| `iss` op succes-redirect | ✅ was al zo; nu ook op fouten (deze PR) | `src/lib/oauth/authorize-redirect.ts` |

## Gaps, op volgorde van aanpak

### G1 — PAR ontbreekt volledig (blokkerend, grootste werk)
FAPI 2.0: AS **shall** client-authenticated PAR ondersteunen, authorization
requests zonder PAR **weigeren**, PAR zonder client-auth weigeren,
`redirect_uri` in PAR eisen, `request_uri` `expires_in` < 600 s.
Stand: geen PAR-endpoint als server (alleen als client in
`src/lib/bluesky-auth.server.ts:386`); metadata zegt nu expliciet
`require_pushed_authorization_requests: false` (`as-metadata.server.ts:35`).
Aanpak: nieuwe tabel (gehashte `request_uri`, client, volledige
parameter-set, expiry ≤ 60–120 s, eenmalig verbruik), endpoint
`POST /api/public/oauth/par` met dezelfde client-auth als het
token-endpoint, authorize-pagina accepteert `client_id` + `request_uri`
en haalt de parameters server-side op. Voor FAPI-clients: kale
authorize-requests weigeren. Dit raakt DB-migratie + consent-UI en hoort
in een eigen PR met eigen akkoord; niet stiekem in deze PR.

### G2 — Sender-constraining is optioneel (blokkerend)
FAPI 2.0: AS **shall only issue sender-constrained access tokens**.
Stand: DPoP-proof is optioneel; zonder proof komt er een Bearer-token
(`src/routes/api_.public.oauth.token.ts:42`, `provider.server.ts:778`).
Aanpak: voor FAPI-clients proof verplicht op token-endpoint (en refresh),
anders `invalid_dpop_proof`/weigering. mTLS als alternatief is er niet en
is ook niet nodig als DPoP de gekozen binding is — maar zeg dat dan in de
conformance-variantkeuze (DPoP, geen mTLS-plan draaien).

### G3 — Client-authenticatie te breed voor FAPI (blokkerend)
FAPI 2.0: alleen `private_key_jwt` of mTLS; alleen vertrouwelijke clients.
Stand: `client_secret_post`, `client_secret_basic` en `none` staan in
metadata (`as-metadata.server.ts:42`) en in het type
(`provider.server.ts:82`). Aanpak: FAPI-clientregistratie eist
`private_key_jwt` met inline JWKS (bestaat al voor dynamische clients,
`src/lib/oauth/agent-lane.ts:205`); console-apps met secret blijven
niet-FAPI en dat is prima, zolang niemand ze als FAPI verkoopt.

### G4 — `private_key_jwt` `aud`-regel te soepel (klein, na G3)
FAPI 2.0 Final: `aud` in de client-assertion is **alleen** de issuer
identifier, als string. Stand: issuer óf token-endpoint, ook als array
(`device-flow.ts:156`). Ook: `iat` tot 60 s in de toekomst wordt
geaccepteerd (`device-flow.ts:166`); FAPI Final eist accepteren tot
10 s en weigeren boven 60 s — dat deel klopt dus al aan de bovenkant.
Aanpak: voor FAPI-clients strikt issuer-string; globaal aanscherpen kan
bestaande CIMD-clients breken die het token-endpoint als `aud` sturen.

### G5 — PKCE niet altijd verplicht (klein, per-client)
FAPI 2.0: PKCE S256 **shall require**, zonder uitzondering.
Stand: vertrouwelijke app mag PKCE uitzetten (`require_pkce=false` met
secret, `provider.server.ts:369`, `console.functions.ts:412`).
Aanpak: FAPI-vlag forceert `require_pkce=true` en weigert uitzetten.

### G6 — DPoP code-binding `dpop_jkt` ontbreekt (middel)
FAPI 2.0 met DPoP: AS **shall support** Authorization Code Binding to
DPoP Key (RFC 9449 §10.1): client stuurt `dpop_jkt` in de (PAR-)request,
code wordt aan die sleutel gebonden, token-endpoint eist proof van
dezelfde sleutel. Stand: geen `dpop_jkt`-parameter in authorize
(zoekbewijs: geen treffer in `console.functions.ts`/`oauth.authorize.tsx`);
binding ontstaat pas bij het token-endpoint. Aanpak: kolom op de
code-tabel + parameter in PAR (G1) + check bij inwisseling. Logisch om
met G1 mee te nemen.

### G7 — `response_type` server-side niet afgedwongen (klein)
Alleen de UI weigert `response_type != code` en alleen als het veld
aanwezig is (`oauth.authorize.tsx:234`); de server-functies ontvangen het
veld niet eens. Een directe aanroep zonder `response_type` krijgt gewoon
een code. OIDC eist het veld; de conformance-suite test dit. Aanpak:
veld doorgeven aan `checkRequest` en exact `code` eisen, fout als
redirect-error met `iss` (nu mogelijk door deze PR). Bewust niet in deze
PR: raakt de payload van consent-UI + silent flow en verdient eigen tests.

### G8 — Refresh-rotatie zonder retry-grace (middel, DB)
FAPI 2.0: geen rotatie, tenzij een retry met het oude token slaagt als
het antwoord verloren ging. Stand: rotatie met hergebruik = hele familie
ingetrokken, geen grace (`db/0320_agent_lane_phase3.sql`,
`rotate_oauth_refresh_v3`: `used_at is not null` → `reuse` + revoke).
Dat is strenger dan FAPI maar breekt de conformance-verwachting én echte
clients met een verloren antwoord. Aanpak: korte grace (bv. 30 s, alleen
zelfde client + zelfde DPoP-sleutel, geeft hetzelfde nieuwe token terug
i.p.v. opnieuw te roteren) of rotatie uit voor FAPI-clients. DB-migratie,
eigen PR + akkoord.

### G9 — JAR/JARM (Message Signing, later)
Stand: `request_parameter_supported: false`,
`request_uri_parameter_supported: false`, alleen `response_modes: ["query"]`
(`as-metadata.server.ts:21`). Eerlijk, en correct voor het basisprofiel.
Message Signing vraagt: JAR op PAR-endpoint (`request` JWT, ES256),
JARM (`response_mode=jwt`/`query.jwt`, `authorization_signing_alg_values_supported`),
signed introspection (RFC 9701). Pas na G1–G6 zinvol.

### G10 — Metadata-aanvullingen bij G1/G9
Bij PAR: `pushed_authorization_request_endpoint`,
`require_pushed_authorization_requests: true` (alleen eerlijk als het
voor álle clients geldt — anders blijft `false` en dwingt de per-client
vlag het af; de suite leest dit veld). Bij Message Signing:
`request_object_signing_alg_values_supported`,
`authorization_signing_alg_values_supported`, `response_modes_supported`
uitbreiden. mTLS-metadata (`mtls_endpoint_aliases`,
`tls_client_certificate_bound_access_tokens`) alleen als mTLS ooit komt.

### Overig geverifieerd / niet geverifieerd
- Geen open redirector gevonden: elke authorization-redirect gaat door
  `redirectWith`/`errorRedirect` met vooraf gevalideerde URI
  (`console.functions.ts:384` e.v.); onbekende client/foute redirect
  geeft géén redirect terug.
- TLS/HSTS/DNSSEC/CAA zijn infrastructuur (Phase 5), niet in deze
  code-audit geverifieerd. FAPI verwijst voor TLS naar BCP 195.
- EC-sleutellengte AS ≥ 224 bit: ES256 voldoet.
- Device flow (RFC 8628) en client-credentials vallen buiten het
  FAPI-profiel; ze mogen bestaan, maar zijn geen FAPI-grants.

## Deze PR (kleinste hoogwaardige gap)

RFC 9207 was half af: `iss` stond op succes-redirects, maar ontbrak op
álle fout-redirects (access_denied, invalid_scope, login_required, …),
terwijl metadata `authorization_response_iss_parameter_supported: true`
claimde. Mix-up-bescherming die alleen op succes werkt, werkt niet.
Fix: `redirectWith` is nu het enige choke point en forceert `iss`
(overschrijft een meegegeven waarde), tests in
`src/lib/oauth/authorize-redirect.test.ts`. Plus expliciete
`require_pushed_authorization_requests: false` in metadata en dit
document + conformance-template. Geen gedragswijziging voor clients die
`iss` al lazen; clients die extra query-params weigeren op fout-redirects
zouden breken, maar dat is precies wat RFC 9207 voorschrijft.

## Conformance-suite: configuratie

Template: `docs/security/conformance/fapi2-security-profile.template.json`
(placeholders, geen secrets). Kernpunten uit de OIDF-instructies:

1. Twee aparte test-clients registreren (verschillende sleutels), beide
   `private_key_jwt`, redirect-URI's exact:
   `https://www.certification.openid.net/test/a/<alias>/callback` én
   dezelfde met `?dummy1=lorem&dummy2=ipsum`.
2. Plan `fapi2-security-profile-final-test-plan`, variant
   `private_key_jwt` + DPoP + OpenID Connect, `fapi_profile=plain_fapi`.
3. Testgebruiker met passkey; consent-scherm moet door de suite (of
   handmatig bij review-modules) te doorlopen zijn — reken op
   handmatige stappen, de suite automatiseert de consent niet volledig.
4. Pas draaien tegen staging (`eu-staging.rout.be`) zodra G1+G2+G3+G5
   staan; tegen productie draaien vervuilt echte consent/auditdata.
5. Eerste trede kan eerder: `oidcc-config-...` (alleen discovery) en
   `oidcc-basic-...` zodra G7 staat.

## Voorgestelde volgorde

1. Deze PR: RFC 9207 compleet + eerlijke metadata + dit doc.
2. G7 `response_type` server-side (klein).
3. Per-client `fapi2`-vlag + G5 (PKCE) + G3 (alleen private_key_jwt) +
   G4 (aud strikt) — één registratie-PR.
4. G1 PAR + G6 `dpop_jkt` code-binding (DB-migratie, eigen akkoord).
5. G2 DPoP verplicht voor FAPI-clients.
6. G8 refresh-grace (DB-migratie, eigen akkoord).
7. Conformance-run op staging, bevindingen als issues.
8. Daarna pas Message Signing (G9) overwegen.
