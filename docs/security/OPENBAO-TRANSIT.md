# OpenBao Transit envelope encryption (Phase 5 key custody)

Status: **app + infra integration built, nothing deployed.** No OpenBao
cluster exists yet, no key has been created, migration 0330 is prepared and
not applied, and the live Vercel deployments keep today's env-KEK behaviour
byte-identical. Activation is Phase 5 work under the owner's akkoord per
action (ceremony, migration, rewrap sweep, provider flip), in that order.

## The decision this implements

`ROUT_VAULT_KEK` stays strictly out of the admin deployment (rout-admin
holds no vault KEK and passkey sign-in there needs none). The Phase 5 answer
for the public deployment is OpenBao Transit with separated role policies:
the vault KEK and `PSP_ENCRYPTION_KEY` stop being static environment
secrets and become non-exportable transit keys the app can only *use*.

This supersedes the staging design note that KEKs decrypting user data stay
out of OpenBao "until a separate decision" — this is that decision, scoped
to exactly two static secrets: `ROUT_VAULT_KEK` and `PSP_ENCRYPTION_KEY`.
`ROUT_EVIDENCE_KEK`, `ROUT_SUBJECT_MASTER_KEY` and
`ROUT_PROVIDER_SIGNING_KEK` remain static env secrets until their own
separate decision; this document does not pretend otherwise.

## One fail-closed provider switch

`src/lib/kek/kek-provider.server.ts` is the only place that decides which
custody world a deployment is in:

| `ROUT_KEK_PROVIDER` | World | Behaviour |
|---|---|---|
| unset / `env` | Vercel bridge | `ROUT_VAULT_KEK` / `PSP_ENCRYPTION_KEY` from the environment; stored formats RVK1/RFK1/secretbox-v1/support-v1, byte-identical to before |
| `openbao-transit` | Phase 5 | Envelope encryption via OpenBao Transit; the static KEK variables must be **absent** |
| anything else | — | Every KEK operation refuses |

Fail-closed rules, enforced before any key material moves:

- Transit mode with a static KEK still in the environment refuses. A
  half-finished migration never silently falls back to the env key.
- Env mode with `OPENBAO_ADDR` set refuses (split-brain configuration).
- **Admin mode refuses every KEK purpose in both modes**, even if a KEK is
  planted in its environment. The Vercel build gate
  (`scripts/release-config.ts`) additionally refuses an admin build that
  carries `ROUT_VAULT_KEK`/`PSP_ENCRYPTION_KEY`, and any Vercel build that
  sets the transit provider or `OPENBAO_ADDR` (OpenBao lives on the Phase 5
  app-net and is unreachable from Vercel by construction).
- Legacy wraps open only in env mode, transit wraps only in transit mode.
  Neither deployment can be downgraded by planting the other format in the
  database.

## What is wrapped, and how

Four derived, non-exportable transit keys, fixed in code so policy paths
stay predictable (never env-configurable):

| Purpose | Transit key | Call sites | Stored format |
|---|---|---|---|
| `vault-seed` | `rout-vault-seed` | server-vault RVE1 seed (`vault_enclave.server_keys`) | RVK2 |
| `profile-field` | `rout-profile-field` | A1 profile field keys (`vault_enclave.profile_field_keys`) | RFK2 |
| `psp` | `rout-psp` | PSP/BYOK secrets, OAuth tokens, webhook + calendar credentials (`crypto/secretbox.server.ts`) | `ob2.` DEK envelope |
| `support-credential` | `rout-support-credential` | supporter credentials (`support/credential-seal.server.ts`) | `ob2.` DEK envelope |

Derived keys bind every ciphertext to a context: the server seed to its
`kid`, a field key to `version || kid`, a DEK to the caller's AAD. A wrapped
blob copied to another row, purpose or deployment does not open.

RVK2/RFK2 stored form (db/0330):
`magic(4) || kekId(16) || keyVersion u32be || utf8("vault:vN:...")`, where
`kekId` is a non-secret SHA-256 identifier of mount + key name. The header
version must agree with the version inside the ciphertext, in code and in
the database constraint.

The `ob2.` envelope keeps data encryption local: a fresh 32-byte DEK
encrypts the value with AES-256-GCM under the caller's AAD exactly as the
legacy path does; only the DEK travels to Transit. Plaintext user secrets
never leave the app process.

Authentication is AppRole with `role_id`/`secret_id` read from tmpfs files
(`OPENBAO_ROLE_ID_FILE`, `OPENBAO_SECRET_ID_FILE`) at login; no OpenBao
credential lives in an environment variable, and the client token exists
only in process memory until its lease expires. Transport is HTTPS only
(internal CA via `OPENBAO_CA_FILE`, TLS 1.3), 5 s timeout, 64 KiB response
cap, no redirects. Every failure is the same `kek_provider_unavailable` —
no oracle distinguishing wrong context, denied policy or sealed cluster.

Audit: one JSON event per transit operation with purpose, key name, key
version and outcome (`ok`/`denied`/`error`) only. Plaintext, ciphertext,
context and token material are never logged; a test asserts the serialized
events contain none of them. OpenBao's own audit device remains the
server-side record.

## Role policies (deploy/openbao/policies/)

- `rout-app` (public deployment): `update` on
  `transit/encrypt/<key>` + `transit/decrypt/<key>` for the four named keys
  only. Explicit denies on rewrap, key admin, export, backup, `sys/*`,
  `auth/*`. A compromised app host can use the keys while it holds a token,
  but can never export, rotate or delete them, and loses access when the
  lease is revoked.
- `rout-admin` (admin deployment): **no grants at all**, explicit deny on
  the whole `transit/*` mount. The admin role cannot reach the vault-KEK
  path even if a future broad grant is added by mistake.
- `rout-kek-rewrap` (rotation ceremony, human-held, short-lived secret_id):
  `transit/rewrap/<key>` + read-only key metadata. Deliberately **no
  decrypt**: a stolen ceremony credential cannot open stored material.
  Key creation/rotation stay with the break-glass admin ceremony.

A test parses these HCL files and asserts the grant sets exactly, and the
fake Transit in tests enforces the same model (admin denied, app cannot
rewrap, ceremony cannot decrypt).

Key creation at activation (ceremony, per key): `type=aes256-gcm96`,
`derived=true`, `exportable=false`, `allow_plaintext_backup=false`,
`min_decryption_version=1`, auto-rotate period set deliberately (see
rotation below). AppRole roles bind each policy to its deployment with
short token TTLs; secret_ids are delivered to tmpfs by the host boot path
(SOPS/age), never through env files or chat.

## Rotation and rewrap

Transit key rotation creates a new key version; new wraps use it
immediately, old wraps keep opening until `min_decryption_version` is
raised. The rewrap ceremony (`scripts/kek-rewrap.ts --rotate`, ceremony
role) calls the Transit `rewrap` endpoint per stored wrap — OpenBao
re-wraps under the latest version without plaintext ever existing in the
ceremony process — and updates the row through the narrow guard transition
db/0330 allows (v2 → v2 with strictly higher version, identity unchanged).
Only after a full sweep proves zero wraps below the new version may
`min_decryption_version` be raised, which is the point of no return for
old-version ciphertexts (including backups: a restore older than the sweep
needs the old version still decryptable, so raising the floor waits for
backup rotation too).

Honest gap: `--rotate` currently sweeps the two key-ring tables. The `ob2.`
DEK wraps in PSP/support rows rotate through the same rewrap endpoint per
row; that sweep is a follow-up and is printed as such by the script. Until
it exists, raising `min_decryption_version` for `rout-psp` /
`rout-support-credential` is blocked.

## Migration path from the Vercel bridge

1. Phase 5 staging OpenBao up (Shamir 5/3, app-net only), keys + policies +
   AppRoles created in ceremony, drills green.
2. db/0330 applied on the target database with the owner's akkoord and the
   exact SQL shown first. Code deployed before 0330 keeps working (v1
   wraps unchanged); transit mode must not be enabled before 0330.
3. Maintenance window, writes frozen: `scripts/kek-rewrap.ts` dry-run
   inventory, then `--apply-env-to-transit`. This is the one moment both
   custody worlds exist in one process: legacy env KEKs open
   RVK1/RFK1/secretbox-v1/support-v1 values, Transit wraps them as
   RVK2/RFK2/`ob2.`, every new value is verified by opening it before its
   row updates, and the script is idempotent so a second sweep catches
   stragglers. The app runtime can never do this — the provider refuses
   static KEKs in transit mode; the script builds its provider from a
   scrubbed env copy.
4. Flip `ROUT_KEK_PROVIDER=openbao-transit`, remove `ROUT_VAULT_KEK` and
   `PSP_ENCRYPTION_KEY` from the deployment, verify seal/open paths live,
   then rotate/revoke the old static values wherever copies existed
   (split-custody records updated; the values themselves are dead once no
   v1 wrap remains).
5. Rollback before step 4 is "keep env mode". After step 4 there is no
   env fallback by design; rollback means re-running the ceremony in
   reverse under a new reviewed change, not flipping a variable.

Known sweep blockers the inventory prints: secretbox values in
`user_integrations` / `user_presence_connections` (Spotify/YouTube/
broadcast tokens) and webhook/calendar credential rows are not rewrapped by
the script yet. A non-zero legacy count there blocks the flip until their
sweep exists — they would fail closed in transit mode, visibly, never
silently. Extending the script's table registry is the follow-up; the
value-level rewrap function it uses is already tested.

## Failure modes, honestly

- OpenBao sealed or unreachable: KEK operations fail closed
  (`kek_provider_unavailable` / `VaultDeniedError` at the vault boundary).
  Passkey sign-in on rout-admin is unaffected (no KEK there); public
  passkey sign-in does not need the vault KEK either — OPAQUE password
  setup, vtk_/sdm_ opening, sealed profile fields and PSP decryption do.
  This is the sovereignty/availability trade of Shamir unseal, mitigated by
  custodian reachability, never by auto-unseal or an env fallback.
- Compromised app host: attacker can call encrypt/decrypt while the token
  lives (that is what the app does), but cannot export keys, rewrap,
  rotate or reach admin/signer paths; revoking the lease ends it. Context
  binding still stops cross-row ciphertext transplant.
- Database dump alone: RVK2/RFK2/`ob2.` wraps are useless without Transit.
  Transit access alone: no ciphertexts. Same two-halves property as the
  env KEK, with the env half replaced by a policy-bound, audited,
  revocable lease.
- Wrong-context or forged wraps fail identically to a sealed cluster. The
  audit log distinguishes outcome for operators; callers cannot.

## What this PR does not do

No OpenBao deployment, no key ceremony, no migration applied, no env change
on Vercel/Neon/DNS/Infomaniak, no staging-file edits (the staging
`openbao/policies/app-dynamic-db.hcl` "no transit" note is superseded for
the rout-app role by this design and must be synced at activation). Tests
run against an in-memory fake Transit that models derived-key context
binding, versioned ciphertexts, rotation/rewrap and per-role policy denial;
a real-cluster integration test belongs to the staging activation gates.
