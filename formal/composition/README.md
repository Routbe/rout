# Cross-protocol composition — formal model (Tamarin / Dolev-Yao)

One theory, `RoutComposition.spthy`, model-checks ROUT's protocols
**together** against an active Dolev-Yao network attacker with explicit
partial-compromise rules (stolen session cookie, copied step-up proof,
stolen sudo token, compromised password, compromised device key,
per-purpose PRF compromise, server-key compromise), in CI on every PR
and push to main (`.github/workflows/tamarin-composition.yml`, Tamarin
1.12.0 + Maude 3.5.1, SHA-256-pinned, same discipline as
`formal/auth` and `formal/fapi2`).

The companion theories prove each protocol in isolation, with its own
session, keys and attacker. Composition failures live in the seams
they abstract away: a proof minted in one protocol consumed in
another, a session from a weaker first factor opening a stronger
gate, a verified step-up reused for a wider grant, a revoked family
whose access token still works, a PRF output presented as a proof.
This theory therefore models each protocol at its interface — the
grant it produces, the binding it carries, the state it checks — but
with **shared** principals, keys, sessions, device and revocation
state, so the attacker can carry values across every seam:

- FAPI 2.0 PAR + signed JAR + PKCE, with the **G6** `dpop_jkt`
  pre-binding inside the signed object, sealed into the code;
- OAuth authorize step-up (OTP / passkey) bound to the full request;
- OPAQUE sign-in producing a session (interface abstraction of
  `RoutOpaqueLogin.spthy`);
- WebAuthn passkey assertion → general step-up proof → Sudo Mode
  mint/use, proof id spent once (the #93 fix);
- WebAuthn PRF per-purpose outputs, never consumed by any server rule;
- the **S1** device-bound session: a request is authenticated only
  with a device proof for that session, and the step-up proof is
  bound to the session+device that earned it;
- refresh rotation, reuse detection revoking the family, consent
  revocation, session revocation, credential revocation — as linear
  state every accept rule must match, so revocation provably reaches
  sudo and the resource server.

Cryptographic internals already proved in the companion theories
(OPAQUE KE transcript and fake-record behaviour, WebAuthn assertion
origin/UV/challenge checks, PAR/JAR carrier integrity and replay
claims, DPoP signature verification, PRF derivation, the
label-separated proof/sudo HMACs and the S1 device proof) are
abstracted to their interface facts — a DPoP proof, for example, is
a fact only the holder of the bound key can create, bound to its
context and consumed once with a `(jkt, jti)` claim; a step-up proof
fact can only be created by the passkey grant and a sudo fact only
by minting, and the attacker obtains either only through an explicit
compromise rule. Code redemption is likewise an interface step:
tokens mint only for the `jkt` sealed into the code (PKCE verifier
and client authentication are companion-theory internals), and the
consent decision consumes the step-up fact that only an
authenticated session+device request can create. Nothing here re-proves those
internals, and no lemma here should be read as strengthening them;
what is proved is that the grants, bindings and revocation state
compose across the seams.

`run-tamarin.sh` requires every lemma to verify in the default build
and every mutant (one protection removed, modelled as an added bypass
rule) to falsify its named lemma.

## The gap this found, and the fix in the same PR

The authorize step-up request id (`src/lib/oauth/step-up-binding.ts`)
bound a verified OTP/passkey proof to client, redirect URI, state,
nonce and PKCE challenge — but **not to scope, RFC 8707 resource,
response mode, or the prompt/max_age/acr_values hints** that trigger
step-up and the strict `acr` claim. The decision
(`decideAuthorizeRequest`, `src/lib/oauth/console.functions.ts`)
consumed the proof by that id and then granted whatever scopes and
resource the decision request carried. A proof verified for a benign
request (`openid profile`) could therefore be consumed by a decision
escalating to e.g. `identity:national_id` or an agent resource under
the same client/redirect/state/nonce/challenge — by a malicious
client steering the member through a benign-looking verification, or
by anyone holding the member's session in the window after a genuine
verification. `MUTANT_STEPUP_UNBOUND_SCOPE` is that code and falsifies
`stepup_scope_binding`.

Fix: the binding now covers `codeChallengeMethod`, the canonicalised
requested scope set (sorted, de-duplicated, implicit `openid` — the
same normalisation `validateRequestedScopes` applies, so the consent
screen and the decision derive the same id for the same request while
any added scope derives a different one), `resource`, `responseMode`,
`prompt`, `maxAge` and `acrValues`; the decision derives the id from
the validated scopes and resource it is about to grant, and the
consent screen sends the same fields with every step-up call.
Declining a scope at consent only narrows the grant and does not
change the binding. A client that does not send the new fields fails
closed (its proof will not match a wider decision). Regression tests:
`src/lib/oauth/step-up-binding.test.ts` ("differs when the decision
escalates scope, resource or step-up hints").

## Specified interfaces: what is not on main yet

Two parts of the default build are **specified interfaces landing in
parallel PRs**, modelled here so the composition lemmas pin down what
those PRs must deliver. They are not claims about main today, and
their mutants are today's code:

- **G6 `dpop_jkt`** — main still refuses `dpop_jkt` in PAR
  (`src/lib/oauth/par.ts`) and JAR (`src/lib/oauth/jar.ts`); binding
  is established by whichever key redeems the code.
  `MUTANT_NO_G6` falsifies `code_dpop_binding`. When the G6 PR lands,
  this mutant becomes its regression witness; the binding must also
  join the authorize step-up request id above.
- **S1 device-bound sessions + proof binding** — main's session is a
  bearer cookie (90-day absolute cap, `src/lib/auth/session-policy.ts`)
  and the step-up proof payload binds user+method+scope+jti only
  (`src/lib/auth/step-up-rules.ts`). The passkey proof is granted in
  the Better Auth `afterVerification` hook
  (`src/lib/better-auth.server.ts`), which runs **before** the new
  session is created, so the proof cannot be bound to that session at
  grant time in current code; it needs the S1 device key (present
  before and after sign-in) or a proof re-issue flow after sign-in.
  `MUTANT_PROOF_UNBOUND` (copied proof mints sudo in a second session,
  e.g. one opened with a compromised OPAQUE password) falsifies
  `proof_session_binding`, and `MUTANT_NO_DEVICE_BINDING` (stolen
  cookie + sudo token, no device) falsifies `sudo_accept_needs_device`.
  Until S1 lands, the residual from `formal/auth/README.md` stands:
  whoever holds a copied proof plus any session of the member can make
  the first exchange; after that the proof is dead.

## What is proved

| Lemma | Property |
|---|---|
| `executable_auth`, `executable_fapi`, `executable_opaque_and_refresh` | The full chain (passkey proof → sudo, PAR/JAR → step-up → code → DPoP resource call, OPAQUE session, refresh) is reachable; the passes are not vacuous. |
| `sudo_traces_to_passkey` | Sudo mints only from a passkey proof for this member/session, or server-key compromise. An OPAQUE session, a PRF output and a stolen cookie do not mint sudo (`MUTANT_OPAQUE_SUDO`, `MUTANT_PRF_AS_PROOF`). |
| `proof_session_binding` | The proof is spent in the session that earned it (S1 interface; `MUTANT_PROOF_UNBOUND` = main today). |
| `proof_single_exchange` | One proof id, at most one exchange (the #93 spend, at the seam). |
| `sudo_accept_needs_device` | Attacker-channel sudo accept needs the device key or server keys (S1; `MUTANT_NO_DEVICE_BINDING` = bearer cookie). |
| `no_sudo_after_session_revoke` | Session revocation reaches sudo (`MUTANT_NO_REVOCATION`). |
| `no_proof_after_credential_revoke` | Deleting the passkey stops new proofs. |
| `stepup_scope_binding` | A consumed authorize step-up was verified for exactly the scope+resource granted (the fix above; `MUTANT_STEPUP_UNBOUND_SCOPE` = pre-fix code). |
| `code_traces_to_stepup` | Every code was issued with a consumed step-up for its grant. |
| `code_dpop_binding` | Tokens mint only for the DPoP key pre-bound in the signed object (G6; `MUTANT_NO_G6` = main today). |
| `token_binding` | Resource accept traces to a token issued for that bound key. |
| `no_rs_after_family_revoke` | Family revocation (consent revoke or refresh reuse) reaches the resource server (`MUTANT_NO_REVOCATION`). |
| `refresh_single_use`, `dpop_proof_single_use`, `jar_single_use` | One-time claims hold across the seams. |
| `prf_purpose_separation`, `secrecy_*` | PRF outputs, password, device key and PRF credential stay secret absent their named compromise. |
| `opaque_session_method` | An OPAQUE-method session exists only via the OPAQUE grant. |

## Code mapping

- Passkey proof grant: `src/lib/better-auth.server.ts`
  (`afterVerification`, UV required), `src/lib/auth/step-up.server.ts`
  (`grantStepUp`), payload in `src/lib/auth/step-up-rules.ts`.
- Sudo mint/use: `src/lib/auth/sudo.server.ts` (`mintSudoToken` spends
  the proof id, `verifySudoToken` binds member+session).
- OPAQUE session: `src/lib/auth/opaque-password-plugin.ts`,
  `src/lib/auth/opaque-server.server.ts`; KE detail in
  `formal/auth/RoutOpaqueLogin.spthy`.
- Authorize step-up binding: `src/lib/oauth/step-up-binding.ts`,
  decision in `src/lib/oauth/console.functions.ts`
  (`decideAuthorizeRequest`), consent screen
  `src/routes/oauth.authorize.tsx`.
- PAR/JAR/PKCE/DPoP: `src/lib/oauth/par.server.ts`,
  `src/lib/oauth/jar.ts`, `src/lib/oauth/tokens.server.ts`,
  `src/lib/eudi/dpop.ts`; carrier detail in `formal/fapi2`.
- Consent revocation: `src/lib/oauth/connected-apps.functions.ts`
  (`revokeConnectedApp` revokes consent + refresh + access tokens in
  one transaction).
- Session lifetime/revocation: `src/lib/auth/session-policy.ts`,
  Better Auth session rows; S1 device binding is the parallel PR.

## Deployment assumptions (target architecture)

The lemmas assume the state checks they model are atomic in
deployment: session, consent, family and one-time-claim state is one
logical store, even when the app runs on the Swiss (Infomaniak
Geneva) nodes of the target architecture — a revocation or spend
that is only eventually consistent across nodes would not satisfy
the linear-state abstraction above. Keeping that true is a hard
deployment gate, not something this theory proves: container images
are digest-pinned and mirrored, with Cosign signature verification
and an SBOM check as hard CI gates before deploy, and infrastructure
changes pass `tofu validate` plus schema/lint checks as a pre-apply
gate. The Tamarin/Maude binaries in this workflow are likewise
SHA-256-pinned release assets, verified before use.

## CI projection for revocation and refresh lemmas

The full theory saturates, but proving the revocation lemmas
(`no_sudo_after_session_revoke`, `no_proof_after_credential_revoke`,
`no_rs_after_family_revoke`), `executable_fapi`,
`refresh_single_use` and the `MUTANT_NO_REVOCATION`
resource-server mutant on the full theory exhausts CI runner
memory (runner shutdown, not a falsification). Those six shards
therefore run on a subsystem projection of the same theory
(`make-subtheory.py`: auth-only or FAPI-only sections, same lemma
statements and same subsystem rules). Every cross-protocol lemma
runs on the full theory. The residual is explicit: a revocation
or refresh bypass that only exists through interaction with the
cut protocol section would not be caught by those six shards; it
would have to surface in a cross-protocol lemma or in review.
The `[reuse]` helper lemmas (`sudo_accept_traces_session`,
`rs_accept_traces_family`) are proved in the same shard and on
the same projection as the revocation lemma that relies on them,
because Tamarin otherwise assumes `[reuse]` lemmas without
proving them. All shards run on `ubuntu-latest`: this repository
is public, so the standard runner is already 4 vCPU / 16 GB, and
the `ubuntu-latest-4-cores` larger-runner label is not
provisioned for this organization (jobs queued indefinitely on
2026-12-14) and would give the same size anyway. A genuinely
larger runner (more RAM) would remove the need for the
projection.

## Wave-2: 49/52 to 52/52 without weakening (draft stacked on #104)

At #104 head `fb537adb` CI is 49/52: the three failures are
exactly the revocation shards above
(`no_sudo_after_session_revoke` OOM-killed at ~9 min,
`no_proof_after_credential_revoke` and
`no_rs_after_family_revoke` hitting the 1800 s Tamarin timeout),
not falsifications. This draft attacks proof search, not the
model: no rule premise/conclusion, restriction, lemma statement
or attacker capability changed, and no `--bound` anywhere.

- Observation-only creation actions (`MintRequestMade`,
  `SudoRequestMade`, `DeviceProofMade`, `RsRequestMade`,
  `FamilyCreated`) on the producing rules.
- Eight new proved `[sources]` lemmas so every remaining linear
  fact (`CredentialState`, `SudoToken`, `MintRequest`,
  `SudoRequest`, `DeviceProof`, `Request`, `DpopProof`,
  `RsRequest`) guides precomputation saturation. Each is true
  under every `MUTANT_*` build (mutant rules emit the same
  creation actions), because `[sources]` lemmas are assumed
  during precomputation for mutant shards too, and each is
  proved in the `main-sources` shard.
- Three `[reuse]` uniqueness helpers (`session_bound_once`,
  `credential_registered_once`, `family_created_once`), each
  proved in `main-sources` on the full theory and again in the
  same shard/projection as the revocation lemma using it.
  `family_created_once` stays true under `MUTANT_NO_G6` (that
  grant's family is fresh; since iteration 4 it also emits
  `FamilyCreated` for it), so it cannot block that mutant's
  falsification.
- `run-tamarin.sh` accepts `TAMARIN_HEURISTIC` (proof-search
  ranking only) for shard-level experiments; default unchanged.
- Iteration 2 (sources alone still OOM/timeout on the three
  revocation shards in CI): tighter projections `auth3`
  (no_sudo), `cred` (no_proof: only Setup/PasskeyProofGrant/
  RevokeCredential remain) and `fapi2` (no_rs) in
  `make-subtheory.py`. Monotonicity, per cut rule: it cannot
  produce the target lemma's state/accept/revoke facts, or it
  only consumes state (removing it adds traces), or it reveals
  values with no consumer in the projection. Relevant attacker
  reveals (session/proof/sudo/device) stay in `auth3`; mutant
  shards are unchanged (full theory / `fapi`), so falsification
  witnesses are not projected away. Same residual class as the
  existing projection, stated here, not hidden.

Runner limits, honestly: standard `ubuntu-latest` for this
public repo is 4 vCPU / 16 GB; larger GitHub runners are not
provisioned for the org and a paid Team plan was rejected
(Jona, 2026-12-15). The temporary Swiss 8-core/32 GB ephemeral
runner kit on main (`infra/golf7/tamarin104`, a8-ram32, 90 min
deadman, ~EUR 0.19) remains the exception path if CI search
guidance is not enough: it is a temporary proof runner, never a
continuous production node, so the <=8 GB production-node rule
does not apply to it, and using it needs its own akkoord for
the apply. 52/52 is only claimed when CI on this head shows it;
until then the three revocation lemmas are UNVERIFIED, not
PASS and not falsified.

### Iteration 3: proof oracle (goal ordering only)

`RoutComposition.oracle` (POSIX awk; Tamarin spawns the oracle
once per proof-search node, and a Python start measured ~30 ms
CPU per call against ~1.5 ms for awk) is wired in
`run-tamarin.sh` for exactly the three revocation shards
(`--heuristic=o --oraclename=...`; `TAMARIN_ORACLE=0` disables
for A/B runs). Mutant falsification shards and every other shard
keep the default heuristic untouched.

Soundness is identical by construction: an oracle only orders
the open proof goals Tamarin presents and must return a
permutation of their indices. It cannot add, remove or change a
rule, restriction, lemma statement or attacker capability, no
branch is pruned (every index is always returned), and Tamarin
still checks every proof step itself. There is no `--bound`, no
new restriction and no assumed lemma anywhere in this iteration.

Ranking, targeted at the observed search shape (goal logs from a
logging oracle on the auth3/cred/fapi2 projections): chain
constraints and equation splits first, then the
revocation/accept action goals, persistent-fact premises, and
premises at the original lemma nodes (`#i`/`#j`) -- both sides of
the revocation/accept pair enter the constraint system before
anything unfolds -- then attacker-knowledge goals (`!KU`/`!KD`),
and generated state premises (`SessionState`/`CredentialState`/
`FamilyState` at generated `#vr.*` nodes) last. That last class
is the state-reproduction-chain unfolding (accept/mint/grant
consumes and reproduces the state fact); delaying it maximally,
with age order inside each class, is the whole intervention.

Local measurement (pinned Tamarin 1.12.0 + Maude 3.5.1, shared
VM, Haskell heap capped at 800 MB to protect the host, so these
are lower bounds on search speed, not CI equivalents): with the
oracle each revocation lemma still timed out at 120 s --
`no_proof_after_credential_revoke` (cred projection, 3 rules)
peak RSS 685 MB, `no_rs_after_family_revoke` (fapi2) 700 MB,
`no_sudo_after_session_revoke` (auth3) 732 MB. For comparison,
every built-in heuristic (`s`, `i`, `I`, `S`, `c`, `C`) also
timed out on the cred projection at 45 s (peak RSS 211-369 MB),
and a consecutive-order logging oracle on auth3 reached 805 MB
in 45 s, so the oracle does slow memory growth on auth3
(~6 MB/s against ~18 MB/s) without closing the proof. The
cred goal log shows why ordering alone may not suffice: after
the first steps the only open goals are `CredentialState`
premises, each branching into "from Setup" (chain ends) or
"from one more PasskeyProofGrant" (chain continues) -- an
induction-shaped search with an infinite branch that goal
ordering cannot prune, only reorder. Whether the full
1800 s / 16 GB standard CI shard closes with the oracle is
decided by CI on this head, not by the local runs; 52/52 is
claimed only if CI shows it. If CI still OOMs/times out, more
RAM alone (the Swiss 8-core/32 GB ephemeral runner) would only
delay the same growth unless the search tree is finite, and the
sound next step to evaluate -- under its own akkoord, since it
changes lemma attributes rather than goal order -- is an
induction-shaped helper (`[use_induction]` on a looping-action
helper lemma, per the Tamarin manual's induction section) or
injective-instance engineering for the state facts, with the
mutant falsification shards as regression. The three lemmas
remain UNVERIFIED until then: not PASS, not falsified.

### Iteration 4: injective instances + induction helpers

Iteration 3's conclusion named the sound next step; this
iteration takes it. No lemma statement, restriction or attacker
capability changed, no `--bound`, no assumed lemma, and the
three revocation lemma statements are byte-identical.

- Injective instances (Tamarin manual, "Reasoning about
  Exclusivity"): `SessionState(session, gen, user, devicePk,
  method)`, `CredentialState(credId, gen, user, pkP)` and
  `FamilyState(family, gen)` now put a fresh identifier first
  and a generation counter second that strictly increases
  (`h(gen)`) on every consume-and-reproduce rule, like the
  manual's `Store(handle, key) -> Store(handle, h(key))`.
  Tamarin's loader now reports all three as "looping facts with
  injective instances" (`SessionState/5`, `CredentialState/4`,
  `FamilyState/2`); before, only `FamilyState` qualified and
  none had a strictly increasing position. The id/generation
  are internal state-row bookkeeping (row id + version column):
  never sent to the attacker, no rule that could fire before is
  blocked now, and forgetting id/gen projects every trace onto
  a trace of the previous model and vice versa.
- Induction helpers: observation-only `*For`/`*UsedFor`
  actions carry `(id, gen)` on the looping accept/grant rules
  and on revocation/creation, and `[reuse, use_induction]`
  helpers (`session_used_not_after_revoke`,
  `proof_not_after_revoke`, `family_used_not_after_revoke`,
  plus `*_for_created`/`*_for_registered` companions) depend on
  a looping action, the manual's condition for induction to be
  fruitful. Where a state fact has two reproduce rules
  (session mint/accept, family accept/rotate) both emit one
  shared `*UsedFor` action: two interchangeable looping
  actions defeat the induction hypothesis (measured on a
  minimal model: one loop closes in 8 steps, two loops time
  out, unified `UsedFor` closes again). Link helpers
  (`sudo_accept_for`, `rs_accept_for`, `proof_granted_for`,
  `*_revoked_for`, `*_used`/`*_accept_used`) connect the
  original actions to the `*For` actions, and each original
  revocation lemma then verifies in 2 steps from its helpers.
- Every helper is true under every `MUTANT_*` build, because
  `[reuse]` lemmas are assumed when later lemmas are proved in
  mutant builds and must never block a required falsification:
  the stateless `MUTANT_NO_REVOCATION` accepts emit
  `MutantSudoAccepted`/`MutantRsAccept` instead of the `*For`
  action and the link helpers name that case as an explicit
  disjunct; the `MUTANT_NO_G6` grant emits `FamilyCreated` for
  its own fresh family like the default grant, so
  `family_created_once` and the sharpened
  `family_state_sources` (now tracing to `FamilyCreated`, not
  `TokenIssued`) stay true there. Mutant shards are the
  regression and must still falsify exactly their named lemma.
- Exists-trace sanity: `executable_sudo_revocation`,
  `executable_proof_revocation` and
  `executable_rs_revocation` show each revocation lemma's
  accept/grant and revocation actions (original and `*For`,
  including `*UsedFor`) really occur, accept before revoke, so
  neither the revocation lemmas nor their helpers are vacuous.
  The rs witness is proved on a tighter `fapi3` projection
  (witness-only: a trace of the sub-model is a trace of the
  full theory; no all-traces lemma is proved on `fapi3`),
  because the backwards exists-trace search explodes on
  `fapi2` interleavings (45 s local timeout, ~0.5 GB RSS)
  while the `fapi3` witness verifies in 16 steps.
- Helpers are proved in the same projection shard as the
  revocation lemma using them, like the revocation lemmas
  themselves. On the full theory the helper proofs explode on
  cross-protocol interleavings (local 60 s timeouts at
  ~1.2 GB RSS for `family_used_not_after_revoke` and
  `session_used_not_after_revoke`), so the projection
  monotonicity argument above is the stated residual for
  helpers and revocation lemmas alike. For credential and
  family helpers the argument is exact: only
  Setup/PasskeyProofGrant/RevokeCredential touch credential
  facts, and only grant/accept/rotate/revoke-consent/reuse
  touch family facts, in the full theory as in the projection.
- Local measurement (pinned Tamarin 1.12.0 + Maude 3.5.1,
  shared VM, Haskell heap capped at 2 GB to protect the host,
  so these are lower bounds on search speed, not CI
  equivalents): `no_proof_after_credential_revoke` shard PASS
  in 3 s (proof helpers 7-8 steps, lemma 2 steps, exists-trace
  8 steps), `no_rs_after_family_revoke` shard PASS in 25 s
  (`family_used_not_after_revoke` 91 steps, lemma 2 steps,
  exists-trace 16 steps on `fapi3`),
  `no_sudo_after_session_revoke` shard PASS in 41 s
  (`session_used_not_after_revoke` 102 steps, lemma 2 steps,
  exists-trace 16 steps). Whether the full standard CI suite
  is 52/52 is decided by CI on this head, not by these local
  runs; 52/52 is claimed only if CI shows it.

## Residuals, honestly

- **Credential deletion does not revoke existing sessions** in current
  code (the Better Auth passkey row is deleted; sessions it created
  live on). The model keeps that behaviour: `no_proof_after_credential_revoke`
  covers new proofs only. Revoking sessions (and sudo/step-up cookies'
  usefulness) on credential deletion is a follow-up, ideally with S1.
- **G8 refresh grace** (idempotent retry of the same successor inside
  a short window) is the parallel FAPI PR's interface and is not
  modelled here; reuse outside that window revoking the family is.
- Time windows (120 s proof, 300 s sudo, DPoP `iat`, PAR/code expiry)
  are abstracted by one-time claims and state facts, as in the
  companion theories; the arithmetic is code-checked and unit-tested.
- The authorize step-up creation rule abstracts OTP vs passkey
  verification to "authenticated browser verified for this request";
  the OTP hash binding and WebAuthn challenge checks are in
  `src/lib/oauth/step-up-binding.ts` / `provider.server.ts` and their
  tests. What is proved here is the binding composition, which is
  where the gap was.
- One member, one client, one device: multi-device and multi-client
  confusion beyond the named bindings is out of scope, as in the
  companion theories.
