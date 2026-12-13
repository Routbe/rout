# JAR (RFC 9101) — implementatiekeuzes

`request` parameter (by value) op `/oauth/authorize`, discovery:
`request_parameter_supported: true`,
`request_object_signing_alg_values_supported: ["ES256", "EdDSA"]`,
`require_signed_request_object: false` (alleen clients met
geregistreerde sleutels kunnen het; afdwingen = per FAPI-profiel).

- Alleen clients met geregistreerde JWKS (`private_key_jwt`); de
  geregistreerde sleutel beslist, geen `jwk`/`x5c`/`jku`/`x5u` in het
  object. `typ` exact `oauth-authz-req+jwt`, `iss` = client_id,
  `aud` = issuer als string, `exp` verplicht en max. 10 minuten vooruit.
- Claims vervangen browser-parameters volledig; verificatie gebeurt
  opnieuw bij describe, decide én silent. `response_type=code`, exacte
  redirect (bestaande check), PKCE S256 verplicht in het object.
- By-reference (`request_uri` ophalen) wordt niet aangeboden
  (`request_uri_parameter_supported: false`); PAR-URNs zijn geen
  JAR-by-reference. Message Signing (JAR op het PAR-endpoint) is de
  vervolgstap zodra PAR + JAR beide gemerged zijn.
- Replay: `jti` (8-128) en `iat` zijn verplicht, levensduur max.
  10 minuten. Op het beslismoment (decide/silent) wordt de jti atomair
  geclaimd in PostgreSQL (`oauth_jar_jti`, uniek (client_id, jti_hash),
  `expires_at` = exp + skew, opportunistische cleanup; db/0327,
  `jar.server.ts`) — persistent over nodes/herstarts, nooit in-memory.
  Resolve/describe peeken alleen en verbranden het object niet.
  Alg-allowlist is strikt asymmetrisch: alleen ES256 (EC P-256) en
  EdDSA (OKP Ed25519), gecontroleerd vóór verificatie; `none`, HS256
  en elke andere alg worden geweigerd, net als `crit`.
