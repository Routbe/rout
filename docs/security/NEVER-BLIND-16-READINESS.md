# Never-blind-rotate 16 — kid v1→v2 readiness audit

Status: **Draft prep only.** No secret read, generated, rotated or
revoked; no merge/deploy implied. Base audited: `main` fe47a7b.
Builds on Draft #250 (rotation spec + synthetic model, not wired) and
the dual-secret convention (#324, `src/lib/dual-secret.ts`): current
signs/seals, `_PREVIOUS` verifies/opens only.

Scope note: the fase-1 names-only export lists 16 never-blind names
live in the rout bundle. `docs/env-inventory.json` marks 19
split-custody names; the delta is `APPLE_WALLET_KEY_PEM` +
`GOOGLE_WALLET_PRIVATE_KEY` (provider-issued, rotate at provider) and
`ROUT_EVIDENCE_KEK_PREVIOUS` (a previous-key slot, already dual-read).
This table audits the fase-1 sixteen.

Classes: **A** ciphertext exists → rewrap possible. **B** derivation
master → rotation is re-issuance under a new version namespace, never
rewrap. **C** one-way peppered hash → dual-verify/dual-lookup window,
re-creation at next presentation; values cannot be rewrapped.

| # | Name | Class | Readiness | Evidence / exact gap |
|---|------|-------|-----------|----------------------|
| 1 | `BUNQ_PRIVATE_KEY` | provider key | READY (provider route) | RSA installation key (`src/lib/bunq.server.ts`); rotates by new bunq installation + public-key registration, not rewrap. No code change needed; ceremony + negative test at rotation time. |
| 2 | `CONTACT_HASH_SALT` | C | NOT READY | Visitor/contact/booking hashes (`visits.server.ts`, `contact.server.ts`, booking recompute fallback). No version tag, no dual-lookup. Needs pv1/pv2 tags + dual-lookup, or accept hash-population reset (analytics continuity break) as an explicit decision. |
| 3 | `IDENTITY_HASH_PEPPER` | C uniqueness | NOT READY | Nullifier pepper (`kyc/pepper.server.ts`); alias rule with `PEPPER_SECRET` exists, rotation does not. Needs second index + dual-lookup so one person cannot become two identities mid-window (#250 §3). Highest-risk pepper. |
| 4 | `OAUTH_CLIENT_SECRET_PEPPER` | C verify | PARTIAL | `oauth_clients.secret_hash` verify path (`oauth/provider.server.ts`) can dual-verify with [CURRENT, PREVIOUS] + rehash-on-present; code not yet wired. Small, mechanical. |
| 5 | `PEPPER_SECRET` | C alias | NOT READY | Same material as #3 (both set + different = not configured). Rotates only together with `IDENTITY_HASH_PEPPER`; never independently. |
| 6 | `PHONE_ENCRYPTION_KEY` | A data key | PARTIAL | Phone ciphertext + OTP/telegram derivation share one secret (`second-factor.server.ts`, `phone-otp.server.ts`, `telegram-bot.server.ts`). Keyring fits the ciphertext half; OTP/telegram derivations need versioned labels first, or rotation breaks in-flight codes. Split purposes before rotating. |
| 7 | `PSP_ENCRYPTION_KEY` | A envelope | PARTIAL | Env-mode secretbox v1 untagged (`crypto/secretbox.server.ts`); OpenBao transit mode (ob2.) already versions. Gap: env-mode dual-open/rewrap, or migrate to transit first and rotate there. Legacy rows open only in env mode by design. |
| 8 | `QA_HMAC_SECRET` | C ephemeral | READY (window) | Rate-limit/agent-network purpose keys, no durable column found (`qa/privacy-keys.server.ts`). Dual-verify window or accept counter reset; lowest risk of the sixteen. |
| 9 | `ROUT_EVIDENCE_KEK` | A envelope | READY | Template implementation: REV2 kid in blob + `ROUT_EVIDENCE_KEK_PREVIOUS` dual-read (`org-attestation/evidence-vault.server.ts`). Remaining: batch rewrap sweep + backup-aging before v1 destruction. |
| 10 | `ROUT_PROVIDER_PAIRWISE_SECRET` | C identifier | NOT READY | Pairwise subjects + email-relay aliases derive from it (`oauth/email-forwarding.server.ts`). Rotation changes aliases/subjects; needs versioned derivation + alias dual-lookup, else external identifiers break. |
| 11 | `ROUT_PROVIDER_SIGNING_KEK` | A envelope | READY (this PR) | Fingerprint-tagged rows already; this PR adds `_PREVIOUS` dual-open, idempotent `rewrapPrivateJwk`, and a rotation-window rule so fingerprint change no longer forces signing-key rotation. Remaining: batch sweep + window close. |
| 12 | `ROUT_RECOVERY_FACTOR_SECRET` | B derivation | NOT READY | Per-member server recovery shard derives from it (`recovery/server-factor.server.ts`). Rotation = re-issuance with member participation; no version namespace yet. Losing it without custody copy = re-enrollment. |
| 13 | `ROUT_SUBJECT_MASTER_KEY` | B derivation | PARTIAL | HKDF master for ECVRF/EUDI/hybrid-signer (`oauth/identity-os.server.ts`, `eudi/keys.server.ts`); `oidc_subjects.version` exists. Needs dual-derive + new-version issuance per purpose; each derived purpose is its own migration. |
| 14 | `ROUT_SYBIL_PEPPER` | C uniqueness | NOT READY | Per-app human nullifiers + disclosure IP hashes (`auth/oidc-identifiers.server.ts`). Same second-index/dual-lookup requirement as #3. |
| 15 | `ROUT_VAULT_KEK` | A envelope | PARTIAL | RVK1/RFK1 env wraps untagged; OpenBao transit (RVK2/RFK2, `vault:vN:`) versions + ceremony rewrap exists (`kek/kek-provider.server.ts`, OPENBAO-TRANSIT). Gap: env-mode dual-open, or transit migration first. Strictly out of admin — keep it that way. |
| 16 | `SUBSCRIBER_ENCRYPTION_KEY` | A + C | READY (this PR, ciphertext) | This PR: keyring seal/open/rewrap, legacy rows byte-identical, `kr2.v2` new seals, hash candidates [v2, v1]. Remaining gap: dedup dual-lookup inside `rout_subscriber_join` DB function (takes one hash today) — migration needed before the hash window can close. |

## What this PR adds

- `src/lib/crypto/keyring.ts` — runtime keyring (not a synthetic
  model): kid-tagged AEAD seal, dual-open with unknown-kid
  fail-closed, idempotent verify-by-open rewrap, pepper hash
  candidates. Legacy derivation/AAD preserved byte-identically.
- Subscriber crypto wired onto the keyring (row 16).
- Provider signing KEK dual-open + rewrap + rotation window (row 11).
- Tests with synthetic material only: legacy byte-compat, transplant
  and claimed-kid downgrade refusal, replay of rewrap idempotence,
  pepper candidate equality with the pre-keyring hash.

## Env gate: 100% no-op until activation

Kr2 sealing starts only when `ROUT_KEYRING_KR2_SEALING` is exactly
`"1"`. Gate unset or any other value: subscriber seals stay legacy
untagged ciphertext under the v1 material (legacy derivation +
original AAD, byte-format-identical to pre-keyring code), the dedup
write-hash stays the legacy v1 hash, subscriber and provider-KEK
rewrap are verified no-ops, and the provider rotation-window rule
does not apply. Deploying this code alone therefore writes nothing
a rollback to pre-keyring code cannot open — the kr2
seal/rollback incompatibility is closed by construction, not by
operator discipline. The read path is never gated (dual-open,
dual-lookup), so switching the gate back off after activation still
opens kr2 rows. Activation is one deliberate generation per key:
gate `"1"` together with current=<new> + `_PREVIOUS`=<old>, on that
key's own GO; rollback after real kr2 rows exist is forward-fix
(dual-open generation), never pre-keyring code. Negative tests:
gate-off legacy seal opened by a v1-only ring, gate-off rewrap
byte-identical, unopenable row still refused, non-`"1"` gate values
stay off.

## Rotation order (each its own Draft + GO, never bulk)

1. Rows already READY: evidence sweep, provider-signing window,
   subscriber ciphertext rewrap, QA window, bunq ceremony.
2. Mechanical PARTIAL: OAuth client-secret pepper dual-verify,
   phone purpose split, PSP/vault via transit migration decision.
3. Uniqueness peppers (#3/#5/#14) only with second-index dual-lookup
   proven; pairwise (#10) and contact salt (#2) with explicit
   identifier-reset decision or dual-lookup.
4. Class B (#12/#13) as re-issuance programmes, member-facing where
   required. V1 destruction always last, after backup aging, as its
   own point-of-no-return akkoord.
