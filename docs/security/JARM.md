# JARM — implementatiekeuzes

`response_mode=jwt` / `query.jwt` op `/oauth/authorize`, discovery:
`response_modes_supported: ["query", "jwt", "query.jwt"]`,
`authorization_signing_alg_values_supported: ["ES256"]`.

- Succes én fout gaan als gesigneerde JWT in `response=`; claims:
  `iss`, `aud` (client_id), `exp` (10 min), `iat`, `code` of
  `error`/`error_description`, `state` als die er was. `typ` is
  `oauth-authz-resp+jwt`, sleutel = bestaande ES256 ID-token-sleutel
  (JWKS-verifieerbaar).
- Onbekende `response_mode` geeft een gewone fout-redirect: tekenen in
  een modus die we niet spreken kan niet.
- Geen encryptie (`authorization_encryption_*` niet aangeboden) en geen
  `form_post.jwt`/`fragment.jwt` — alleen query-varianten, passend bij
  code-flow. JARM hoort bij FAPI 2.0 Message Signing, niet het
  basisprofiel.
