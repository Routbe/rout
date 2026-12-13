# PAR (RFC 9126) — implementatiekeuzes

Endpoint: `POST /api/public/oauth/par`, discovery:
`pushed_authorization_request_endpoint`. `require_pushed_authorization_requests`
blijft globaal `false`: publieke CIMD/agent-clients kunnen niet pushen;
afdwingen gebeurt later per FAPI-clientprofiel, niet globaal.

- Alleen vertrouwelijke clients (client-auth verplicht, `none` geweigerd),
  `response_type=code`, exacte `redirect_uri`, PKCE S256 verplicht,
  scope/resource gevalideerd zoals in de authorize-flow.
- `request_uri` is een verzegelde URN (AES-256-GCM, HKDF uit het
  server-secret), 90 s geldig, client-gebonden. Geen migratie nodig;
  eenmalig gebruik wordt atomair geclaimd via de bestaande
  jti-claim-functie op het beslis-moment (consent ja/nee of silent).
  Peek voor het consent-scherm consumeert niet.
- Browser draagt alleen `client_id` + `request_uri`; overige
  browser-parameters worden genegeerd, de gepushte set wint
  (RFC 9126 §2.2), ook `prompt=none`.
- `dpop_jkt` (RFC 9449 §10.1 code-binding) wordt geweigerd tot de
  code-tabel de binding kan dragen — accepteren-en-negeren zou een
  sender-constraining-belofte stil breken.
- Bekende grens: geen vroege intrekking van een request_uri (90 s TTL
  begrenst dit); een tabel-opslag kan dit later vervangen zonder
  wire-formaatwijziging voor clients.
