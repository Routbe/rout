# KEK / pepper rewrap rotation spec

Status: **spec + synthetic proof only**. No real secret was read, generated for
production, or rotated by this change. Nothing here is wired into a production
code path, no migration is applied, and no merge or deploy is implied. The
executable part is a reference model (`src/lib/kek/rotation-model.ts`) with
synthetic keys in `src/lib/kek/rotation-model.test.ts`; it proves the
invariants below in CI and is deliberately not imported by runtime code.

Base audited: `main` at gen19 (`fefc7ca`), `docs/env-inventory.json`,
`docs/ENV-INVENTORY.md`, `docs/security/OPENBAO-TRANSIT.md`.

## 1. Audit: the 16 split-custody names

`docs/env-inventory.json` marks 19 names
`split-custody-transfer-never-blind-rotate`. Three are provider-issued private
keys (`APPLE_WALLET_KEY_PEM`, `BUNQ_PRIVATE_KEY`, `GOOGLE_WALLET_PRIVATE_KEY`):
they rotate at the provider, not by rewrap, and are out of scope here. The
remaining **16 names** are in scope. Two of the 16 are not distinct key
material: `PEPPER_SECRET` is an alias of `IDENTITY_HASH_PEPPER` (both set and
different means "not configured", `src/lib/kyc/pepper.server.ts`), and
`ROUT_EVIDENCE_KEK_PREVIOUS` is the previous-key slot of
`ROUT_EVIDENCE_KEK`. So: 16 names, 14 distinct materials.

| # | Name | Class | Stored value it protects (table.column) | Codepath |
|---|------|-------|------------------------------------------|----------|
| 1 | `ROUT_VAULT_KEK` | A envelope KEK | `vault_enclave.server_keys.wrapped_key` (RVK1), `vault_enclave.profile_field_keys.wrapped_key` (RFK1); sealed legal name `profiles.first_sealed/last_sealed` | `src/lib/kek/kek-provider.server.ts`, `src/lib/profile-private/field-keys.server.ts`, `src/lib/kyc/legal-name-vault.server.ts` |
| 2 | `PSP_ENCRYPTION_KEY` | A envelope KEK | secretbox ciphertext/iv columns for BYOK PSP keys, OAuth tokens, webhook/calendar credentials (incl. `user_integrations`, `user_presence_connections`) | `src/lib/crypto/secretbox.server.ts` |
| 3 | `ROUT_EVIDENCE_KEK` (+`_PREVIOUS` slot) | A envelope KEK, kid-tagged REV2, dual-read already | org evidence sealed blob (AAD `rout:org_evidence:v1:<ws>:<review>`) | `src/lib/org-attestation/evidence-vault.server.ts` |
| 4 | `ROUT_PROVIDER_SIGNING_KEK` | A envelope KEK | `public.oauth_signing_keys` sealed private JWK (db/0112) | `src/lib/oauth/key-seal.server.ts`, `src/lib/oauth/keys.server.ts` |
| 5 | `PHONE_ENCRYPTION_KEY` | A data key | `public.user_phone_numbers.phone_number_enc` | `src/lib/auth/second-factor.server.ts`, `src/lib/phone/phone-otp.server.ts` |
| 6 | `SUBSCRIBER_ENCRYPTION_KEY` | A data key + C hash | subscriber `email_ciphertext/email_iv` and dedup email HMAC | `src/lib/subscribers/subscriber-crypto.server.ts`, `src/lib/newsletter.server.ts` |
| 7 | `ROUT_SUBJECT_MASTER_KEY` | B derivation master | HKDF-derived ECVRF/EUDI/hybrid-signer/badge keys; outputs land in `public.oidc_subjects.subject` (versioned) | `src/lib/oauth/identity-os.server.ts`, `src/lib/oauth/subject-vault.server.ts`, `src/lib/crypto/hybrid-signer.server.ts`, `src/lib/eudi/keys.server.ts` |
| 8 | `ROUT_RECOVERY_FACTOR_SECRET` | B derivation master | per-member server recovery shard (sealed to derived factor key) | `src/lib/recovery/server-factor.server.ts`, `src/lib/crypto-enclave/recovery-mpc.ts` |
| 9 | `IDENTITY_HASH_PEPPER` (= `PEPPER_SECRET`) | C uniqueness pepper | `identity_verifications.unique_human_id` (UNIQUE), universal nullifier rows (db/0288) | `src/lib/kyc/pepper.server.ts`, `src/lib/kyc/kyc-engine.server.ts`, `src/lib/identity/identity.server.ts` |
| 10 | `ROUT_SYBIL_PEPPER` | C uniqueness pepper | per-app human nullifiers, disclosure IP hashes | `src/lib/auth/oidc-identifiers.server.ts`, `src/lib/auth/oidc-identifiers.ts` |
| 11 | `ROUT_PROVIDER_PAIRWISE_SECRET` | C identifier secret | pairwise subject / email-relay alias derivation | `src/lib/oauth/email-forwarding.server.ts` (`oauth_email_forwarding_rules.alias_local`) |
| 12 | `OAUTH_CLIENT_SECRET_PEPPER` | C verify pepper | `public.oauth_clients.secret_hash` | `src/lib/oauth/provider.server.ts` |
| 13 | `CONTACT_HASH_SALT` | C hash salt | `public.profile_visits.visitor_hash`, contact/booking hashes | `src/lib/visits.server.ts`, `src/lib/contact.server.ts` |
| 14 | `QA_HMAC_SECRET` | C purpose HMAC master | rate-limit / agent-network keys (ephemeral, no durable column found) | `src/lib/qa/privacy-keys.server.ts`, `src/lib/rate-limit-sketch.server.ts` |

Classes: **A** = ciphertext exists, rewrap/re-encrypt is possible.
**B** = master from which live keys are derived; rotating changes every
derived key, so rotation means re-issuance, not rewrap.
**C** = one-way peppered hash; the preimage is not stored, so values cannot
be rewrapped at all — only dual-verify / dual-lookup during a window, then
re-creation at next presentation.

Existing state that this spec builds on, not replaces:

- OpenBao Transit mode already versions wraps (`vault:vN:`, RVK2/RFK2,
  `ob2.` DEK envelopes) for four purposes (`vault-seed`, `profile-field`,
  `psp`, `support-credential`) with a ceremony rewrap
  (`scripts/kek-rewrap.ts --rotate`, `docs/security/OPENBAO-TRANSIT.md`).
  Known gap there: `ob2.` rows in PSP/support tables are not swept yet, so
  raising `min_decryption_version` for those keys stays blocked.
- `ROUT_EVIDENCE_KEK` is the one env-era KEK that already has a kid in the
  blob (REV2, 8-byte kid) and a current+previous dual-read. It is the
  template for section 2.
- The other env-era formats (RVK1/RFK1 80-byte wraps, secretbox v1,
  key-seal, phone, subscriber) carry **no kid**. Dual-read for them cannot
  dispatch on a tag; it must try-current-then-previous and rely on AEAD
  authentication to reject the wrong key. That is acceptable only as a
  transition: every new write during the window must carry a kid (section 2)
  so the untagged population only shrinks.

## 2. KEK rotation: kid v1 -> v2, dual-read, idempotent batch

Applies to class A. One purpose at a time; never two purposes in one batch.

### 2.1 Format

- Every sealed/wrapped value written after this spec carries an explicit
  kid: `kid` is a short non-secret version tag (`v1`, `v2`, ...), bound into
  the AEAD AAD together with purpose and row identity
  (`rout.kek.<purpose>.<kid>:<row-id>`), so a blob cannot be transplanted to
  another row, purpose, or claimed version. This mirrors the REV2 kid and
  the RVK2/RFK2 header (`magic || kekId || keyVersion`, header version must
  agree with the version inside the ciphertext string).
- Legacy untagged values are implicitly `v1`. They are never rewritten in
  place without gaining the tag.

### 2.2 Dual-read window

1. Deploy reader that holds both keys: writes always use `v2`, reads
   dispatch on the kid tag (untagged = `v1`). Unknown kid fails closed —
   never try-all-keys on a tagged blob, that would erase the tag's meaning.
2. Only then introduce the `v2` material (split custody, ceremony role;
   the app role can seal/open, never rewrap or export — same separation as
   `rout-kek-rewrap` in OPENBAO-TRANSIT.md).
3. Dual-read is a window with an end date, not a steady state. The window
   closes when the batch (2.3) proves zero `v1` values remain **and** backup
   rotation has aged out restores that still contain `v1` values. Only then
   is `v1` destroyed, in ceremony, with the split-custody record updated.
   Destroying `v1` earlier makes old backups unreadable; that is the point
   of no return and needs its own explicit akkoord.

### 2.3 Batch rewrap

- Inventory first, dry-run: count per (purpose, kid), print counts only —
  never values, never row contents.
- Per row, in one transaction: read row, if already `v2` skip (this is what
  makes the batch **idempotent** and resumable), open with `v1`, re-seal the
  same DEK/plaintext under `v2`, **verify by opening the new value and
  comparing a SHA-256 of the plaintext** against the hash taken before
  rewrap, then update with a guard that the row still holds the exact old
  value (compare-and-swap on old ciphertext + kid). A row changed
  concurrently fails the CAS and is retried next sweep, never overwritten.
- The DEK/plaintext itself does not change in a KEK rewrap; only its wrap
  does. Where the format seals data directly under the KEK (phone,
  subscriber), re-encryption uses a fresh IV and the same verify-by-open
  integrity check.
- Progress is a journal of (row id, old kid, new kid, plaintext hash) —
  hashes and ids only, no key material, no plaintext. The journal is the
  rollback input and the audit record.
- Failure of any row aborts the batch; already-rewrapped rows stay readable
  because dual-read is still active. There is no state in which a row is
  readable by neither key.

### 2.4 Rollback

- Before `v1` destruction, rollback is: stop the batch, keep dual-read,
  optionally rewrap `v2` rows back to `v1` from the journal (same
  verify-by-open + CAS rules, direction reversed, ceremony role only).
  Readers never need a downgrade deploy because they already read both.
- After `v1` destruction there is no rollback. That asymmetry is why
  destruction is a separate, later, explicitly approved step (2.2.3).
- Downgrade guard: outside a journalled rollback, code refuses to write a
  lower kid than the row already holds (same rule as the db/0330 guard
  triggers: rewrap forward only, identity immutable).

### 2.5 Class B (derivation masters)

`ROUT_SUBJECT_MASTER_KEY` and `ROUT_RECOVERY_FACTOR_SECRET` cannot be
rewrapped; derived keys change. Rotation = new version namespace
(`oidc_subjects.version` already exists), dual-derive during the window
(verify/lookup under both, issue under new), re-issue recovery shards with
member participation, retire old version only when zero live derivations
remain. Losing a class B master without a split-custody copy means
re-issuance from scratch (new subjects, new recovery enrollment) — state
that plainly in the ceremony record before any rotation starts.

## 3. Peppers: version-tagged, dual-verify, uniqueness, recovery

Applies to class C. A peppered hash cannot be rewrapped: the preimage
(document anchor, client secret, email) is not stored.

### 3.1 Format and dual-verify

- New hashes are version-tagged: `pv2:<hex>` (legacy untagged = `pv1`).
  Verify dispatches on the tag; unknown tag fails closed.
- Where the preimage is presented again (client secret at token endpoint,
  email at subscribe/confirm), verify accepts `pv1` and `pv2` during the
  window and **upgrades the stored hash to `pv2` on successful verify**
  (rehash-on-present). Population of `pv1` shrinks with use; rows never
  presented again are force-rotated by their owner (client secret reset)
  at window end.
- `OAUTH_CLIENT_SECRET_PEPPER` additionally falls back to the auth secret
  today; that fallback must die before rotation, or "which pepper" is
  ambiguous. Same for any alias (`PEPPER_SECRET`): one canonical name
  before the window opens.

### 3.2 Uniqueness peppers are different

`IDENTITY_HASH_PEPPER`, `ROUT_SYBIL_PEPPER` and
`ROUT_PROVIDER_PAIRWISE_SECRET` do not verify a presented secret; they
*define* identifiers (`unique_human_id`, nullifiers, pairwise subjects).
Rotating one changes every identifier, so:

- Never rotate in place. Introduce `pv2` as a **second index**: new
  verifications write both `pv1` and `pv2` identifiers, uniqueness is
  checked against **both** (dual-lookup: a person already registered under
  `pv1` must collide when re-presenting under `pv2`, or one person gets
  two identities — the exact failure the pepper exists to prevent).
- The `pv1` column/index stays until every live identity has a `pv2`
  value, proven by count, and external consumers of pairwise subjects
  have migrated. Dropping `pv1` is the point of no return, separate
  akkoord, after backup aging (same rule as 2.2.3).
- README's current "never rotate" warning stays true for the naive
  operation; this section is the only reviewed exception path.

### 3.3 Recovery

- Pepper loss is not recoverable from stored hashes. Recovery means
  re-presentation: re-verify identity (new KYC), reset client secrets,
  re-subscribe. For uniqueness peppers, loss without a split-custody copy
  breaks the one-person rule for everyone already registered; therefore
  peppers get the same split-custody record and restore drill as KEKs,
  and a restore drill with synthetic material is part of closing any
  rotation window.
- `CONTACT_HASH_SALT` and `QA_HMAC_SECRET` protect only ephemeral/analytics
  hashes: rotation may simply reset the hash space (visitor counts restart,
  rate-limit keys roll), with the discontinuity noted. They are the only
  two where blind rotation is acceptable, and even there it is a deliberate
  noted reset, not a silent one.

## 4. Synthetic CI proof

`src/lib/kek/rotation-model.ts` is a dependency-free reference model of
sections 2–3 (WebCrypto AES-256-GCM + HMAC-SHA-256, synthetic keys derived
from fixed test strings, no env, no DB, no network). Its tests prove:

1. kid-tagged seal/open; dual-read opens `v1` and `v2`; writes are `v2`;
   unknown kid and transplanted-row AAD fail closed.
2. Batch rewrap `v1 -> v2` over synthetic rows: integrity verified by
   open-and-hash per row, second run is a no-op (idempotent), a row
   mutated mid-batch fails CAS and is left readable, abort leaves every
   row readable under dual-read.
3. Journal rollback restores `v1` wraps; downgrade outside rollback is
   refused.
4. Pepper `pv1`/`pv2` dual-verify with rehash-on-present; dual-lookup
   uniqueness catches the same person across versions; unknown pepper
   version fails closed.

Honest limits: the model proves the *protocol invariants*, not production
wiring. Real rotation still needs, per purpose: kid columns/tags in the
actual tables, ceremony tooling extending `scripts/kek-rewrap.ts`, the
`ob2.` sweep gap closed, and a staging drill — each its own reviewed
change with its own akkoord. Nothing in this PR rotates, rewraps, or
touches a real secret or a production row.
