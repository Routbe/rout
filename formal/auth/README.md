# Authentication — formal models (Tamarin / Dolev-Yao)

Two theories model ROUT's authentication chain against an active
Dolev-Yao network attacker with explicit partial-compromise rules
(cookie theft, key compromise), machine-checked in CI on every PR and
push to main (`.github/workflows/tamarin-auth.yml`, Tamarin 1.12.0 +
Maude 3.5.1, SHA-256-pinned, same discipline as `formal/fapi2`):

- `RoutPasskeySudo.spthy` — WebAuthn passkey assertion → step-up proof
  → Sudo Mode mint/use and passkey-only single-use actions.
- `RoutStepUp.spthy` — weaker-factor (TOTP/card/e-mail) step-up grants
  and general/card/passkey-only step-up actions (split from the first
  theory because the combined theory makes precomputation explode,
  as with the `formal/fapi2` refresh theory).
- `RoutOpaqueLogin.spthy` — OPAQUE password login (KE1/KE2/KE3),
  one-time PoW and handshake claims, unknown-account fake KE2.
- `RoutOpaqueRegister.spthy` — passkey-gated OPAQUE registration
  replacement (composes with the login theory: replacement only under
  the passkey proof, grant traces to the stored record's client).
- `RoutPrf.spthy` — WebAuthn PRF per-purpose separation (incl. the
  guest-vault signature fallback).

`run-tamarin.sh` requires every lemma to verify in the default build
and every mutant (one protection removed, modelled as an added bypass
rule) to falsify its named lemma.

## The gap this found, and the fix in the same PR

`mintSudoToken` (`src/lib/auth/sudo.server.ts`) exchanged a general
passkey step-up proof for a sudo token **without spending the proof
id**. The same proof could therefore mint sudo repeatedly — including
in a second sign-in session, defeating the sudo token's session
binding for anyone holding a copied proof cookie plus any session of
the member — and could still be spent afterwards on a single-use
passkey-only action (`password_set`, `vault_token_read`,
`oauth_device_approve`), or mint after being spent there. One passkey
tap yielded more than one high-value exchange.

Fix: minting now spends the proof id atomically through the same
one-time claim (`useTokenNonce` / `rout_card_token_use`, db/0201) that
`ensureStepUpProof` uses for single-use actions, fail-closed.
`MUTANT_NO_SPEND_ON_MINT` reproduces the pre-fix behaviour and must
falsify `proof_single_exchange`; regression tests are in
`src/lib/auth/sudo.test.ts` ("one passkey proof, one exchange").

Residual, honestly: the step-up proof is a bearer cookie and is **not**
bound to a sign-in session (it is granted in the Better Auth WebAuthn
hook, before the new session it accompanies is known there). Whoever
holds a copied proof plus a session of the member can still make the
*first* exchange; after that the proof is dead for minting and for
single-use actions. Binding the proof to the session at grant time is
the follow-up if the hook gains the new session identity. General
(non-single-use) step-up actions remain reusable inside the proof's
120 s window, as in code.

## What is proved

### RoutPasskeySudo.spthy + RoutStepUp.spthy

| Lemma | Property |
|---|---|
| `executable_sudo_chain`, `executable_single_use`, `executable_single_use_and_general`, `executable_card_scoped` | Honest passkey→sudo, single-use, general and card-scoped flows complete (not vacuous) |
| `secrecy_passkey`, `secrecy_server_keys`, `secrecy_session`, `secrecy_proof` | Passkey secret, server HMAC keys, session tokens and proof cookies reach the attacker only via their named compromise rule |
| `challenge_single_use` | One verification per server challenge (assertion replay refused) |
| `assertion_origin_binding`, `assertion_uv_required` | A passkey proof is granted only for a user-verifying assertion for the ROUT origin |
| `proof_grant_traces`, `passkey_only_action_traces` | Accepted actions trace to a granted proof of that method/scope, or server-key compromise |
| `no_email_downgrade` | With a strong factor enrolled, no e-mail proof opens a general action (anti-downgrade) |
| `general_scope_only` | Action-scoped proofs never open general actions |
| `sudo_passkey_only` | Sudo mints only from a general passkey proof — never TOTP/card/e-mail, never action-scoped |
| `proof_single_exchange` | One proof id, at most one of {sudo mint, passkey-only single-use action, card action} |
| `sudo_session_binding` | A sudo token is accepted only in the session it was minted for |
| `attacker_mint_needs_proof`, `attacker_action_needs_proof` | KCI: a stolen session alone never mints sudo or opens a step-up action; attacker-channel success needs the proof cookie or the server keys |

### RoutOpaqueLogin.spthy + RoutOpaqueRegister.spthy + RoutPrf.spthy

| Lemma | Property |
|---|---|
| `executable_opaque_login`, `executable_register`, `executable_fake_ke2`, `executable_prf` | Honest login, registration replacement, fake-record KE2 and PRF derivation complete |
| `secrecy_password`, `secrecy_client_static`, `secrecy_prf_cred` | Password, OPAQUE client static secret and PRF credential secret stay secret absent named compromise |
| `pow_single_use`, `handshake_single_grant` | PoW challenge and KE3 handshake each work once (anti-replay) |
| `grant_traces_to_client` | Client authentication + KCI: a session grant traces to a client that opened the envelope and verified KE2, password compromise — setup/record compromise alone cannot impersonate the client (record replacement is gated separately, below) |
| `client_accept_traces_to_server` | Server authentication: client acceptance traces to a real server KE2, unless setup+record both leaked or the password leaked |
| `record_replacement_gate` | OPAQUE record replacement only with the passkey `password_set` proof (or its compromise) |
| `prf_purpose_separation` | A PRF purpose output is known only if that purpose or the credential was compromised |
| `guest_method_separation` | Guest-vault PRF secret never equals the signature-fallback secret (method-bound derivation) |

## Mutants (witness discipline)

| Build | Lemma that must break |
|---|---|
| `MUTANT_NO_SPEND_ON_MINT` (pre-fix code) | `proof_single_exchange` |
| `MUTANT_NO_ORIGIN` | `assertion_origin_binding` |
| `MUTANT_NO_UV` | `assertion_uv_required` |
| `MUTANT_CHALLENGE_REPLAY` | `challenge_single_use` |
| `MUTANT_EMAIL_DOWNGRADE` | `no_email_downgrade` |
| `MUTANT_SUDO_WEAK_METHOD` | `sudo_passkey_only` |
| `MUTANT_NO_SESSION_BINDING` | `sudo_session_binding` |
| `MUTANT_KE3_REPLAY` | `handshake_single_grant` |
| `MUTANT_NO_REGISTRATION_GATE` | `record_replacement_gate` |
| `MUTANT_NO_KE2_MAC` | `client_accept_traces_to_server` |
| `MUTANT_PRF_SAME_SALT` | `prf_purpose_separation` |
| `MUTANT_POW_REPLAY` | `pow_single_use` |

## Code mapping (main 0834ec5c, verified file:line)

| Model element | Code |
|---|---|
| Passkey config: RP/origin, resident key, UV required | `src/lib/better-auth.server.ts:322-328` |
| Assertion hook: UV check, credential→member, general passkey proof grant | `src/lib/better-auth.server.ts:342-353` |
| Step-up proof payload/scope/methods, 120 s, proof-id | `src/lib/auth/step-up-rules.ts:11-16,29-38,86-134` |
| Proof verify, single-use atomic spend, grant policy check | `src/lib/auth/step-up.server.ts:49-56,106-122,158-164` |
| Factor grants (TOTP/e-mail/SMS/backup/password), card-only factors | `src/lib/auth/step-up.functions.ts:64-128` |
| Card tap grant, scope from stored intent | `src/lib/auth/card-step-up.server.ts:19-42` |
| Sudo mint (proof check + spend, this PR), verify, session binding | `src/lib/auth/sudo.server.ts:35-57,63-89` |
| Sudo rules: 300 s hard window, passkey+`*` only, cookie | `src/lib/auth/sudo-rules.ts:8-14,41-72` |
| Sudo endpoint: same-origin POST exchange, DELETE clears cookie | `src/routes/api_.v1.auth.sudo.ts:63-102` |
| Sign-in policy: passkey / OPAQUE / magic link, 2FA second step | `src/lib/auth/sign-in-policy.ts:4-15,76-84` |
| OPAQUE server: PoW spend, KE1→KE2 fake record, KE3 claim+grant | `src/lib/auth/opaque-server.server.ts:207-276` |
| OPAQUE endpoints: session or 2FA challenge after KE3 | `src/lib/auth/opaque-password-plugin.ts:100-122` |
| OPAQUE registration store gated by passkey `password_set` proof | `src/lib/auth/opaque-member.functions.ts:104-132` |
| PRF per purpose: guest / ledger / ceremony+pairwise salts | `src/lib/crypto-enclave/guest-passkey.ts:29-52`, `src/lib/ledger/prf.ts:11-24`, `src/lib/recovery/passkey-prf.ts:60-96` |
| Guest derivation: method+credential-bound HKDF, PRF vs signature | `src/lib/crypto-enclave/guest-vault.ts:100-125` |

## Abstractions and limits (no fictional claims)

- **Time is not modelled.** The 120 s proof window, 300 s sudo window
  counted from the passkey verification, challenge/PoW/handshake
  expiries and TOTP windows are code-checked arithmetic
  (`parseStepUpPayload`, `parseSudoPayload`); the model proves the
  exchange/binding structure, not the clock. Enrollment changes inside
  a proof's 120 s window (e.g. enrolling a passkey after an e-mail
  proof was granted) are likewise outside the model; the proof dies
  with its window.
- **HMACs are modelled as signatures** under unpublished verification
  keys (`sign`/`verify` with `pk(kStep)` never output): unforgeable
  without the key, which is the property used. Domain labels
  (`stepup:`/`sudo:`) are distinct keys in the model.
- **Policy checks are policy facts** (`!PolicyOrigin`, `!PolicyUv`,
  `!PolicySudoMethod`, `!NoStrong`, `!SudoBinding`): only the matching
  value satisfies the premise, exactly as the code check refuses
  everything else. Mutants add a rule letting the attacker satisfy the
  premise — the check removed. The sudo binding record stands for the
  stateless recomputation in `verifySudoToken`; no server state is
  claimed.
- **Cookies travel over TLS** to browser facts; the attacker gets a
  cookie only through its `Reveal*` rule. Assertion/session/proof
  delivery to the submitting browser is abstracted into browser facts;
  a relayed assertion is measured by the grant trace.
- **WebAuthn internals** (attestation, counter, credential backup
  flags, Better Auth challenge storage) are abstracted to: registered
  credential key, signed `<origin, challenge, credential, uv>`,
  one-time challenge. The authenticator oracle signing a ROUT-origin
  challenge with UV is the member tapping — intent for a specific
  action is not in the assertion in code either; sudo relies on fresh
  UV + same-origin exchange.
- **OPAQUE is modelled at envelope/authentication level**, not
  re-proved from RFC 9807: envelope key = password-derived (Argon2id +
  OPRF in code), and the DH AKE is abstracted to transcript signatures
  (server signature in KE2, client-static signature in KE3) because
  ROUT discards the OPAQUE session key after KE3
  (`opaque-server.server.ts:266-268`) and issues its own session
  cookie — mutual authentication + one-time handshake claim is what
  the code relies on. AKE forward secrecy/session-key secrecy, offline
  dictionary resistance, OPRF blinding, fake-record timing/shape and
  the sealed setup/KE2-state envelopes are not claimed. The 2FA second
  step after KE3 is abstracted away.
- **No PRF↔OPAQUE binding exists in code and none is claimed.** PRF
  outputs unlock client-side vaults (guest/ledger/ceremony/e2ee) and
  never reach the server; OPAQUE registration is bound to a passkey
  *assertion* proof, not to PRF output. SMS/backup/password step-up
  methods (card-scoped only in code) are represented by the TOTP/card
  factor rules; the method equality in `proofOpensSudo` is what the
  sudo lemma rests on.
- One member, one passkey, one OPAQUE record. Account recovery,
  magic-link/social sign-in, passkey enrollment and admin 2FA gating
  are outside these theories.
