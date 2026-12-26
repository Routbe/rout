# Taint ledger — secret exposure that must rotate out

Status: **living ledger, names only. No values, ever.**
Companion to `ADR-12-ZERO-TRUST-ROTATION.md`. Opened 2026-12-24 from
the gen40–gen49 overlay sequence.

A secret is *tainted* when its value has been somewhere the end-state
architecture forbids, or when the installed value no longer matches
any live credential. Taint is not an incident claim — it is a debt
with an exit condition. An entry leaves this ledger only when the exit
condition is proven, not when it is planned. Revocation of anything
below additionally waits for the Owner Custody proof (dual-recipient
decrypt by the operator, outside the host) where that gate applies.

## Taint classes

| Class | Meaning | End-state rule it violates |
|---|---|---|
| `agent_context` | Value passed through an AI agent's context (scoped exemption or accident) | Definitive keys never enter agent context |
| `provider_residence` | Value lived in a provider being exited (Vercel) | Provider exit means rotate, not just disconnect |
| `orphan` | Installed value matches no live credential; or a dead value still sits under a live patch | Installed state must be provably live, rollback must not resurrect a broken value |
| `shared_plane` | One credential spans trust planes that must separate (rout/rout-admin, daily key = root custody) | One credential, one plane (ADR-4, Mail Fabric ADR) |
| `code_default` | Code silently selects the legacy provider when unconfigured | Fail-closed: explicit opt-in or nothing |

## Ledger

### T-01 — `BREVO_API_KEY` in rout (bridging key, gen41 → live)
- Class: `agent_context`. The bridging key
  `rout-prod-transactional-mail-20261223` was created under the
  operator's scoped, temporary plaintext exemption (2026-12-23) and
  installed by the gen41 overlay; gen48 preserved it by construction
  (patch could not touch it). It is still the live rout mail key.
- Scope today: Brevo Restricted, Transactional-All, rout only,
  expiry 2027-12-23. The taint deadline is **earlier** than expiry.
- Exit: mail-relay holds a new upstream credential created outside
  agent context; rout bundle validator proves zero mail credentials
  in rout/rout-admin; this key revoked with a negative test
  (old key refused). Until then it is a bridging key, never definitive.

### T-02 — gen41 Scaleway pair in the installed overlay (orphan)
- Class: `agent_context` + `orphan`. The gen41 overlay
  `SCALEWAY_ACCESS_KEY`/`SCALEWAY_SECRET_KEY` pair was mismatched:
  object operations failed `SignatureDoesNotMatch` on all three
  buckets (gen44–gen46 proof) while the legacy-named pair still
  passed. Live storage was broken from gen41 until gen48.
- Gen48 stacked a corrected pair as an overlay *patch* (dual-recipient
  age, blind pair-test PASS on all three buckets before install).
  The orphan pair still sits **under** the patch in the installed
  overlay: removing the patch, or any rollback that drops it,
  resurrects the broken pair. That is the remaining debt.
- Exit: a full overlay or bundle re-issue that contains no orphan
  pair (patch folded in, names-only proof), then old Scaleway keys
  revoked after custody proof. Rollback plans must name this entry
  until then.

### T-03 — corrected Scaleway pair (gen48 patch) — clean bridging, coarse scope
- Not tainted by exposure: dual-recipient age, blind install,
  pre-install pair-test. Recorded here so the distinction survives.
- Remaining weakness is scope, not taint: IAM policy is project-wide
  (`rout-production`), not per-bucket/trust-class.
- Exit: storage trust-class split (client/internal, envelope for
  internal) with per-class credentials; this pair revoked then.

### T-04 — shared old Brevo key in rout-admin
- Class: `shared_plane`. Rout-admin still carries the pre-rotation
  shared Brevo key (ADR-4 keeps admin otherwise empty); the old key
  therefore cannot be revoked while admin sends with it.
- Exit: admin mail via relay with zero mail credentials in admin;
  old key revoked with negative test. No admin-scoped Brevo key as
  an intermediate (that would re-share the plane).

### T-05 — legacy-named Scaleway pair in rout runtime (`S3_ACCESS_KEY`/`S3_SECRET_KEY`)
- Class: `shared_plane` (residue). Names still present in the rout
  runtime env (gen44 names-only proof); the resolver ignores them,
  which is exactly why they are dangerous: a future resolver change
  could silently re-activate an old credential.
- Exit: names removed from the bundle in the same re-issue as T-02;
  old key revoked after custody proof. Code must never learn to read
  these names again.

### T-06 — every secret that lived in Vercel
- Class: `provider_residence`. Git disconnected (fase 4); projects,
  domains and the production secret set remain until teardown
  (72h gate from 2026-12-23, separate GO). Disconnect is not exit:
  each ever-in-Vercel secret rotates per its fase-5 class
  (blind-safe / dual-verify / remove-not-rotate), in that order,
  before or with teardown — never "the project is deleted so the
  values are safe".
- Exit: per-secret rotation proof + project teardown + custody
  proof before any definitive deletion of old KEK/pepper/audit keys.

### T-07 — `IMPROVMX_API_KEY` + code default
- Class: `provider_residence` + `code_default`. ImprovMX is out of
  DNS (MX/SPF Infomaniak only), but the key remains in the runtime
  env and, on main before PR #313, unset `MAIL_ALIAS_PROVIDER`
  silently selected ImprovMX in two code paths.
- Exit: PR #313 merged/deployed (explicit opt-in only) after a
  names-only bundle check decides `improvmx` explicit vs disabled;
  then key rotated actively with forwarding untouched, or removed
  with the provider account closed. Order matters: code first,
  key second, account last.

### T-08 — daily GitHub SSH key as custody recipient
- Class: `shared_plane`. The second age recipient for custody
  bundles/backups is the operator's daily GitHub SSH key. Root
  custody coupled to a daily dev key is a plane violation, accepted
  only as the bridge that made dual-recipient custody real.
- Exit: dedicated recovery identities (YubiKey/PIV via
  age-plugin-yubikey + offline fallback, 2-of-3 Shamir/SLIP-39),
  re-encryption of retained capsules/backups, decrypt proof with
  only the new identity, then the GitHub key leaves the recipient
  set. Never open a custody gap to close this entry.

### T-09 — `SMTP_PASS_*` residue (verify, names only)
- Removed from rout by the gen41 overlay. Whether any `SMTP_PASS_*`
  name remains in rout-admin or elsewhere is **unproven** in this
  ledger; do not assume.
- Exit: names-only inventory across bundles; any remaining name is
  either justified by a live SMTP route (none is planned — relay
  replaces it) or removed + the Infomaniak device password revoked.
  No devices on `hallo@rout.be`, mailbox quota stays 1/1.

### T-10 — OpenStack operator credential for Batch 2/3 window (pre-written)
- Written **before** creation (ADR-12 §3 rule), 2026-12-24. Scope:
  one restricted application credential, 48h expiry, roles
  `member` + `reader` + `SwiftOperator` only, Unrestricted **off**,
  access rules pinned to the Nova console-output action for the v9
  server and the Swift `rout-secrets-*` container path plus the
  account Temp-URL-Key POST (exact route:
  `ATTACK-SURFACE-PRUNING-BATCH2-3.md` §1). It replaces the expired
  short-lived Keystone token for console proof and Batch 2/3
  secret delivery; it is not a standing automation credential and
  must not be renewed into one.
- Class depends on the delivery route actually used, recorded at
  close-out: secret or minted token passing through agent context
  = `agent_context` (scoped, 48h, rotation-out = expiry + delete);
  token minted and held outside agent context with only verdicts
  reported = no exposure taint, entry closes as scope debt only.
  The known blocker stands until disproven: the vault cannot
  inject an application-credential secret into the Keystone JSON
  body, so a secret-only secure card does **not** by itself make
  this credential usable by the agent.
- Blast radius while alive: console output of one server (may
  contain operational detail), write/delete of one Swift container
  family, and account-wide Temp-URL-Key rotation (invalidates
  outstanding TempURLs — schedule it, never surprise it). No
  server lifecycle, network, volume or identity mutation is in
  scope; access rules, not role names, are the boundary.
- Exit: Batch 2/3 install + console proof done or 48h expiry
  reached, whichever first; credential deleted in Horizon (not
  merely expired), TempURL container/object deleted, negative
  test that the credential/token is refused, close-out line here
  with date, delivery route and class. Renewal requires a new
  entry and a new GO — silent extension converts a window into
  standing access.

## Rules

1. New taint is recorded the day it happens, with class and exit
   condition, before the work that created it is called done.
2. A scoped exemption (like T-01/T-02) names its scope and its
   rotation-out in advance; it never generalises to the next key.
3. Rollback plans check this ledger first: a rollback that
   resurrects an `orphan` or re-shares a plane is not a rollback,
   it is a new incident.
4. Entries close on proof (negative test, names-only inventory,
   custody decrypt), recorded with date and generation/PR.
