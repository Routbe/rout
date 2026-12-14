# FAPI 2.0 — formal model (Tamarin / Dolev-Yao)

`RoutFapi2.spthy` models the authorization-code flow of a client with
the operator-assigned `fapi2` profile (db/0328,
`src/lib/oauth/fapi-profile.ts`): a signed JAR request object
(RFC 9101) pushed inside a client-authenticated PAR request
(RFC 9126), PKCE S256 (RFC 7636), `private_key_jwt` client
authentication (RFC 7523), DPoP sender-constraining (RFC 9449),
`iss` in the authorization response (RFC 9207).
`RoutFapi2Refresh.spthy` models DPoP-bound refresh rotation starting
from the bound grant the first theory proves. The attacker is the
Dolev-Yao network attacker: full control of the frontchannel
(browser redirects, request URIs, codes, access-token presentations)
and of every message not protected by cryptography or by the TLS
backchannel.

This is pillar 4's second formal layer (Tamarin/ProVerif Dolev-Yao
proofs for FAPI 2.0 flows) next to the TLA+ state machines in
`formal/recovery-v4` and `formal/mail-6a`. CI
(`.github/workflows/tamarin-fapi2.yml`) re-checks every lemma on
every PR and push to `main`, with pinned Tamarin 1.12.0 + Maude
3.5.1 (SHA-256 verified, same discipline as tla2tools).

## What is proved (default build = enforced per-client FAPI profile)

| Lemma | Property |
|---|---|
| `executable_par_jar`, `executable_par_jar_and_resource`, `executable_refresh_twice` | Honest PAR+JAR and refresh flows complete (passes are not vacuous) |
| `secrecy_verifier`, `secrecy_par_nonce`, `secrecy_refresh` | PKCE verifier, PAR nonce and refresh token never reach the attacker |
| `par_replay_free`, `jar_replay_free`, `code_single_redemption`, `dpop_proof_single_use`, `assertion_single_use`, `refresh_single_use` | One consumption per request_uri, request object, code, DPoP proof, client assertion and refresh token |
| `no_plain_downgrade` | Every code for this client was issued via the PAR+JAR carrier — plain, unsigned-PAR and browser-JAR carriers have no rule in this build |
| `par_integrity`, `jar_integrity` | Consumed parameters are exactly the pushed/signed parameters |
| `pkce_binding` | Redemption verifier hashes to the challenge stored with the code |
| `token_traces_to_code` | Every token grant traces to a code issued via PAR+JAR with same nonce/user |
| `client_auth` | A completed client session belongs to the consenting victim, with the session nonce |
| `token_binding` | Resource server accepts a `cnf.jkt` token only with a fresh proof from the bound key for that token (`ath`) |
| `refresh_traces_to_issue`, `refresh_keeps_binding` | Refresh only by the bound key, new token stays bound to it |
| `code_binding`, `executable_code_bound` | G6: tokens minted only for the DPoP key named by `dpop_jkt` at authorize time (RFC 9449 §10.1) |
| `response_type_code_only` | G7: every issued code passed an exact `response_type='code'` check; no implicit/hybrid issuance |
| `executable_grace_retry`, `grace_returns_same_successor`, `grace_same_key` | G8: lost-response retry inside grace returns the same successor, to the bound key, while it is unused; no second rotation |
| `executable_reuse_revokes`, `reuse_revokes_family`, `no_token_after_revoke` | G8: reuse after grace or after successor use revokes the family in the same step; nothing minted afterwards |

The access token itself is **not** secret (it is presented to the
resource server); its protection is `token_binding`.

## Mutants (witness discipline)

`run-tamarin.sh` also builds variants with one protection switched
off; each must falsify its named lemma, or CI fails:

| Build | Lemma that must break |
|---|---|
| `MUTANT_NO_REPLAY_CLAIM` | `jar_replay_free` |
| `VARIANT_NO_JAR_SIG` | `jar_integrity` |
| `VARIANT_PAR_UNSEALED` | `par_integrity` |
| `MUTANT_NO_DPOP_BINDING` | `token_binding` |
| `MUTANT_PLAIN_DOWNGRADE` + `MUTANT_NO_PKCE` | `pkce_binding` (holds under `MUTANT_PLAIN_DOWNGRADE` alone, isolating the S256 check) |
| `MUTANT_PLAIN_DOWNGRADE` | `no_plain_downgrade` and `client_auth` |
| `MUTANT_NO_CODE_BINDING` | `code_binding` (wrong-key proof redeems) |
| `MUTANT_RESPONSE_TYPE` | `response_type_code_only` (hybrid mints a code) |
| `MUTANT_NO_GRACE` | `executable_grace_retry` (lost-response retry impossible) |
| `MUTANT_GRACE_ANY_KEY` | `grace_same_key` (grace honoured for a foreign key) |
| `MUTANT_NO_REUSE_REVOKE` | `reuse_revokes_family` (reuse hands successor back) |

`MUTANT_PLAIN_DOWNGRADE` is the regression witness for the gap this
profile closed. Before per-client enforcement, plain authorize
accepted browser parameters for any client
(`require_pushed_authorization_requests: false` globally, still the
honest global value because standard clients exist), so an attacker
who knew the honest session's challenge/nonce/state could start a
flow for the FAPI client, consent with their own account, and inject
the resulting code into the honest client callback: state, PKCE and
nonce all match, and the client completes a session for the
attacker's account. That rule no longer exists for a `fapi2` client
— `checkRequest` refuses every carrier except PAR+JAR before consent
or code issuance — so in the default build the downgrade path is
absent from the rule set itself, and the mutant proves the lemmas
still guard it if it ever comes back.

Two mutant builds model the layer each protection guards.
`VARIANT_NO_JAR_SIG` includes push-channel injection
(`AsParPushInjected`, present in the signed build too): an attacker
who can submit push messages but cannot forge signatures. With the
signature check on, forged parameters are refused; with it off, they
are consumed and `jar_integrity` breaks. `MUTANT_PLAIN_DOWNGRADE`
includes a session-parameter leak, as when a JAR object travelled
through the browser.

Tamarin's preprocessor has no nested `#ifdef` and no `#ifndef`, so
the carrier variant is selected by exactly one `-D` define from
`run-tamarin.sh` (`VARIANT_SEALED_SIGNED` is the enforced profile).
Running the `.spthy` file without a variant define has no push rule
and proves nothing; always go through the script.

## Code mapping (2026-12-13)

| Model | Code |
|---|---|
| Profile gate: PAR+JAR carrier + PKCE S256 or refusal, before consent/code | `src/lib/oauth/fapi-profile.ts`, `src/lib/oauth/console.functions.ts:425` |
| Signed PAR shape: only `client_id` + `request` + client auth, no merged parameters | `src/lib/oauth/par.ts:106`, `src/lib/oauth/par.server.ts:43` |
| PAR push, confidential clients only; FAPI push must be signed | `src/lib/oauth/par.server.ts:97` |
| JAR typ/alg allowlist, registered key only, PKCE mandatory | `src/lib/oauth/jar.ts:57`, `:59`, `:97` |
| JAR jti atomic claim at push time (db/0327) | `src/lib/oauth/par.server.ts:128`, `src/lib/oauth/jar.server.ts:20` |
| Signed-carrier flag sealed inside the request_uri payload | `src/lib/oauth/par.ts:34`, `src/lib/oauth/console.functions.ts:599` |
| Opaque `request_uri`, one-time claim at decision time, 90 s TTL abstracted | `src/lib/oauth/par.ts:15`, `src/lib/oauth/par.server.ts` (`consumePushedParams`) |
| Code 60 s, hashed, atomic consume checks client/redirect/PKCE | `src/lib/oauth/provider.server.ts:43`, `:614`, `db/0319_agent_lane_phase2.sql:67` |
| DPoP proof mandatory before code consumption / refresh rotation | `src/lib/oauth/provider.server.ts:680`, `src/lib/oauth/tokens.server.ts:9` |
| `cnf.jkt` minted from the token-endpoint DPoP proof | `src/lib/oauth/provider.server.ts:774` |
| Bound token refused as plain Bearer at userinfo | `src/lib/oauth/userinfo-handler.ts:62` |
| DPoP proof check htm/htu/iat/ath, one-time (jkt, jti) | `src/lib/eudi/dpop.ts:105`, `:140` |
| Refresh bound to same DPoP key | `src/lib/oauth/tokens.server.ts` (`boundJkt` check) |
| G6 `dpop_jkt` PAR/JAR/plain → code row → /token proof key | `src/lib/oauth/code-binding.ts`, `par.ts`, `jar.ts`, `console.functions.ts`, `provider.server.ts`, `db/0331` issue/consume v3 |
| G7 `response_type` exact `code`, server-side, all carriers | `src/lib/oauth/code-binding.ts` (`responseTypeDecision`), `console.functions.ts` `checkRequest` |
| G8 atomic rotation + 30 s sealed-successor grace + family revoke | `db/0331` `rotate_oauth_refresh_v4`, `src/lib/oauth/tokens.server.ts`, `code-binding.ts` seal/open |

## Assumptions and deliberate abstractions

- **Backchannel = TLS + client authentication.** PAR push/response
  and token/refresh request/response are direct facts between client
  and AS. TLS confidentiality, server authentication and the
  assertion signature check are abstracted into the channel; the
  assertion `jti` one-time claim stays explicit. This is the FAPI
  assumption (TLS per BCP 195); a TLS break is out of scope, except
  for the push-injection rule above, which models integrity loss
  without key compromise.
- **Atomic claims are restrictions.** PostgreSQL one-time claims
  (single INSERT on a primary key: db/0327 JAR jti, assertion-jti
  claim, DPoP jti claim db/0295) are uniqueness restrictions on the
  claim action. The proof shows exactly which properties rest on
  that atomicity; `MUTANT_NO_REPLAY_CLAIM` removes it.
- **PAR URI is opaque + server record.** ROUT seals the parameters
  into the URI (AES-256-GCM, client_id as AAD); the model uses a
  fresh opaque URI with a server-side record, attacker-equivalent
  and the table-backed design `par.ts` already names as replacement.
- **Consent is always present** for the victim and this client
  (conservative: anyone presenting a carrier can trigger issuance;
  the code must still survive PKCE + client authentication).
  Passkey login, step-up, scope consent UI and account status are
  not modelled.
- **Time is abstracted.** PAR 90 s, code 60 s, JAR exp/iat, DPoP iat
  60 s windows and claim retention are not proved; freshness is the
  one-time claim. Clock skew and expiry enforcement stay code/test
  responsibilities.
- **No key compromise.** No reveal rules: secrecy is conditional on
  client/DPoP key secrecy. Alg confusion (`none`/HS256), embedded
  key material and `crit` are abstracted by the signature check
  against the registered key; the allowlist itself is unit-tested
  in `jar.test.ts` / `par.test.ts`, not proved here.
- **Code binding (G6, db/0331).** `dpop_jkt` in the signed object
  (or unsigned PAR / plain authorize for standard clients) is stored
  on the code row; /token demands a proof from exactly that key.
  The model carries the bound thumbprint from the JAR tuple through
  ParRecord/CodeRecord into the redemption pattern. Codes issued
  without `dpop_jkt` keep binding-at-redemption behaviour for
  standard clients; the model is the FAPI profile, where the client
  names its key up front. db/0331 is prepared, not yet applied to
  Neon (separate owner akkoord); pre-migration, bound issuance fails
  closed and refresh falls back to the no-grace v3 path.
- **Grace window is abstracted (G8).** The 30 s window is
  GraceWindow/GraceClosed; the AES-GCM sealed successor is the
  server-side UsedRecord. Wrong-key presentation inside the window
  has no rule (refused without revocation in db/0331), which is
  what keeps the legitimate retry alive.
- **DPoP is required, Bearer does not exist for this client.** The
  token and refresh gates refuse a missing proof before consuming
  the grant (`fapi-profile.ts`); the model proves the bound-token
  properties and claims nothing about Bearer tokens, which standard
  clients may still receive.
- Access/id tokens are opaque values with a server record
  (signature verification / introspection abstracted); JARM, device
  flow, client-credentials, CIMD/DCR public clients and mTLS are
  out of scope — device and client-credentials grants are refused
  for `fapi2` clients in code, not modelled. One client, one user,
  one DPoP key; multi-client mix-up (RFC 9207 `iss` is modelled as
  a constant the client checks) is only covered through
  `client_auth`'s nonce/session binding.

## Running locally

```sh
# Tamarin 1.12.0 + Maude 3.5.1, URLs and SHA-256 pins in
# .github/workflows/tamarin-fapi2.yml
TAMARIN=/path/tamarin-prover MAUDE_LIB=/path/maude-files \
  PATH=/path/maude-bin:$PATH formal/fapi2/run-tamarin.sh
```

Signature checks are `Eq(verify(...), true)` actions, never
`sign(...)` patterns in premises, and the refresh loop lives in its
own theory: both choices keep proof search terminating; keep them
when editing.
