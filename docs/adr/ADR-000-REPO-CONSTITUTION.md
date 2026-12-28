# ADR-000: Repository constitution — one product, separated repositories

Status: **Draft** (2026-12-28). Not accepted. No implementation authorized:
this ADR creates no repository, moves no code, changes no licence and
deploys nothing. Production stays frozen on generation 59.

Sequencing gate: the cut described here starts only after, in order,
(1) #326 (Vercel exit teardown + secret rotation) is closed,
(2) #325 (EU PostgreSQL exit) is live, and (3) the owner PQ/hardware-key
ceremony has supplied the air-gapped recipients and hardware public keys
that end the current hard stop. Each repository cut then needs its own
owner akkoord and its own generation; nothing in this ADR is that akkoord.

Anchor: DESIGN-NOTES §5 (2026-12-27, owner-approved end architecture) is
not in this repository, so this ADR is the in-repo anchor for it. Where
this ADR and DESIGN-NOTES §5 conflict, the conflict is named explicitly
(see "Desktop: no Tauri" below) and the owner decision recorded here wins
for repository structure; DESIGN-NOTES §5 keeps winning for runtime
architecture (Key-Broker, hardware-signed releases, transparency log,
zero-IP edge, three zones).

## Context

ROUT is one product — a Sovereign Digital Identity OS — currently built as
one monorepo (`Routbe/rout`, AGPL-3.0) deployed as one web runtime with
build-time surface separation (`APP_MODE`). ADR-0001 already records why
build-time separation is not a physical boundary. This ADR records the
repository-level end state that ADR-0001's trust zones imply, so that
coupling decisions made today can be judged against it, and so the split,
when it happens, is a cut along measured seams rather than a rewrite.

Measured on this PR's branch atop main
`e4f4c7549e90b3401235ecc25a6b4047540c3d47` (2026-12-28) by
`scripts/check-import-boundaries.mjs` (TypeScript AST, rules v2; see
"The ratchet" below): 3,178 TypeScript/JavaScript files under `src/` +
`worker/`, 13,565 static imports, of which 3,777 are cross-zone edges
between the six zones the checker classifies (admin 136 files, public
1,118, connectors 60, tcb 464, contract 19, shared 1,381). 139 of the
cross-zone edges are type-only; there are 0 unresolved internal imports
and 0 computed dynamic imports. The full matrix:

| from \\ to | admin | public | connectors | tcb | contract | shared |
|---|---|---|---|---|---|---|
| admin | — | 181 | 0 | 0 | 60 | 187 |
| public | 0 | — | 47 | 302 | 26 | 2,081 |
| connectors | 0 | 2 | — | 15 | 7 | 53 |
| tcb | 0 | 10 | 1 | — | 11 | 226 |
| contract | 0 | 0 | 2 | 9 | — | 11 |
| shared | 1 | 131 | 37 | 343 | 34 | — |

Rules v1 measured 3,716 cross-zone edges with a lowercase filename
substring rule that miszoned the capitalised `Admin*.tsx` portal pages
and `AdminAppShell` as public, hiding 42 `public -> admin` edges and
the pages' real `admin -> public/shared` coupling. Rules v2 classify
by explicit path / zone-root rules only, so the honest cross-zone total
rises to 3,743 while every forbidden direction falls to zero:
`public -> admin` 42 -> 0, `admin <-> connectors` 9 -> 0 (resolved
through the neutral contract layer below, not by reclassification),
`tcb -> admin` 3 -> 0 and `shared -> admin` 12 -> 1 (the assertion
primitives moved into the contract layer; the one remaining edge is
the composition root's lazy admin-shell import), and `admin -> tcb`
39 -> 0 (the portal now reaches middleware, vault, OAuth review,
quarantine review and session reads only through contract facades).
The ratchet baseline is 3,639 edges: cross-zone edges
whose target is not the contract zone, because contract imports are
the sanctioned direction while contract's own outgoing edges and the
contract file list remain ratcheted.

Reading the matrix honestly: the monorepo is not separable today.
`public -> shared` (2,081) and `shared -> tcb` (343) say the shared
residue is where the product actually lives; `admin -> public` (181,
mostly shared UI primitives the portal still borrows) and
`tcb -> public/connectors` (11) are direction violations against
the end state (nothing may import admin; the TCB imports nothing above
it). The constitution therefore does not order a big-bang split. It
fixes the target repositories, the dependency direction between them,
and a monotone ratchet that makes today's coupling the maximum it will
ever be.

Non-TypeScript inventory at the same commit, for cut sizing:
`crates/` 98 files, `wasm/` 132, `formal/` 46, `specs/` 21, `infra/` 444,
`deploy/` 31, `db/` 331 migrations (+24 `db-pending/`, 5 `db-archive/`),
`tools/` 37, `worker/` 22, 42 GitHub workflows.

## Decision (proposed)

### The repositories

One product, separated by trust and change-rate, never by feature team.
Short timeless names, no date or org prefix in the name itself (existing
naming convention). Exactly **13 repositories** (owner decision,
2026-12-28): `rout-ios` and `rout-android` are separate repositories,
not one `rout-mobile`. The count is closed; adding or merging a
repository requires a superseding ADR.

| Repository | Holds | Licence | May depend on |
|---|---|---|---|
| `rout-spec` | Protocol specifications, wire formats, schemas, conformance vectors and test suites. The contract layer every other repo pins. | CC0-1.0 for specification text; MPL-2.0 for reference code, schemas and vectors | nothing |
| `rout-core` | Pure, reusable core libraries: crypto glue, protocol logic, models. No I/O, no network, no ambient authority. Shared by server and clients. | MPL-2.0 | `rout-spec` |
| `rout-tcb` | The trusted computing base: Key-Broker, identity/auth core, signing, audit checkpointing. Small enough to audit line by line. | AGPL-3.0-or-later | `rout-spec`, `rout-core` |
| `rout-os` | Immutable host image: dm-verity rootfs, zero-SSH node definition, pull/verify agent. | owner decision (proposed AGPL-3.0-or-later) | `rout-spec`, `rout-tcb` (pinned artefacts) |
| `rout-admin` | Admin portal, apart: own repo, own origin, own build, own DB role, own secret set. Never imported by anything. | owner decision (proposed AGPL-3.0-or-later) | `rout-spec` only (typed API client generated from spec) |
| `rout-connectors` | Connector-broker: all third-party integrations, per-connector secret isolation and circuit breaker, LIVE/STAGED flags. | owner decision (proposed AGPL-3.0-or-later) | `rout-spec`, `rout-core` |
| `rout-mail` | Member mailboxes (`routmail.eu`, ADR-0002 layer 3) + auth-mail sealed channel (layer 2) implementation. | owner decision (proposed AGPL-3.0-or-later) | `rout-spec`, `rout-core` |
| `rout-post` | Workspace/creator dispatch (`routpost.eu`, ADR-0002 layer 4), reputation-isolated sending. | owner decision (proposed AGPL-3.0-or-later) | `rout-spec`, `rout-core` |
| `rout-web-public` | Public/member web surface: profiles, QR, links, booking pages. Holds no signing keys, no admin sessions, no vault KEK. | owner decision (proposed AGPL-3.0-or-later) | `rout-spec`, `rout-core` |
| `rout-desktop` | Desktop client. Native UI per platform; **no Tauri, no Electron, no webview shell** (see below). | owner decision (proposed MPL-2.0) | `rout-spec`, `rout-core` (FFI) |
| `rout-ios` | iOS client, native Swift/SwiftUI. | owner decision (proposed MPL-2.0) | `rout-spec`, `rout-core` (FFI) |
| `rout-android` | Android client, native Kotlin/Compose. | owner decision (proposed MPL-2.0) | `rout-spec`, `rout-core` (FFI) |
| `rout-ops` | Operations: infrastructure as code, DNS, deployment definitions, runbooks, transparency-log frontend. No runtime product code. | owner decision (proposed AGPL-3.0-or-later) | `rout-spec` (pinned artefact hashes) |

Dependency direction is a DAG and is law, not taste: `rout-spec` depends
on nothing; `rout-core` only on spec; everything else points down toward
spec/core; `rout-admin` is a leaf that nothing imports and that imports
no product internals — it talks to the system only through the typed,
spec-generated API, exactly like an external client with stronger
credentials. A dependency that would create a cycle is a design error to
be resolved in `rout-spec`, never a shared-utils repo: there is no
`rout-shared`, because a shared repo is where boundaries go to die. Code
used by two repos is either contract (spec), pure logic (core), or it is
duplicated deliberately and the duplication is named.

Licence notes: the three licences above marked without "proposed" are
owner-specified. The current monorepo is AGPL-3.0 as a whole; this ADR
relicenses nothing. Moving code into an MPL-2.0 or CC0 repo is a
relicensing act that needs contributor-rights verification per file
history before the cut, and files whose provenance cannot support the
target licence do not move until that is resolved. `rout-tcb` staying
AGPL is deliberate: the network-copyleft obligation sits on the part an
operator must not be able to enclose, while `rout-core` MPL lets clients
and third parties embed the pure logic file-by-file.

### Origin & Auth matrix (definitive, owner decision 2026-12-28)

Three pillars, one identity core. Every origin below is a hard boundary:
cookies, sessions and tokens never cross origins except through the
named protocol, and no pillar gains write rights over another pillar's
data by virtue of sharing an account. Attribution on every public
surface is ROUT / Delplanche only; no private name appears in public
metadata.

| Origin | Repository | Role | Auth / session law |
|---|---|---|---|
| `id.rout.be` | `rout-os` + `rout-tcb` | Central Account & Security Command Center: passkeys/OPAQUE, hardware keys, PQ Recovery Kit, sessions, Service Launcher | `__Host-` cookies, `SameSite=Strict`; **0 God-Mode write rights on mail/post** |
| `app.rout.be` | `rout-os` | Identity & Hub Studio: profile hub, anonymous questions, dynamic QR, Sovereign Sign | Session via `id.rout.be`; **no separate micro-domains** (no `routbio.eu`, no `routask.eu` — hub features live here, not on lookalike origins) |
| `rout.be`, `routmail.eu`, `routpost.eu` (apex) | `rout-web-public` | Public apex sites | 100% static, **0 session cookies, 0 auth tokens** |
| `app.routmail.eu` | `rout-mail` | Mail control plane, own isolated origin | OIDC + PKCE + DPoP from `id.rout.be`; `__Host-` cookies; Pairwise Pseudonymous ID / BBS+ so mail activity is unlinkable to the hub identity |
| `app.routpost.eu` | `rout-post` | Post control plane, own isolated origin | OIDC + PKCE + DPoP from `id.rout.be`; `__Host-` cookies; multi-tenant workspaces; post web archives on a separate sandbox eTLD+1, never on this origin |
| `rout.dlp.li` | `rout-admin` | Internal control plane | Behind mTLS + hardware FIDO2; 0 vault keys; 0 web UI for infrastructure/releases |

Consequences that bind every cut below: `id.rout.be` is the only
origin that mints sessions; mail and post are relying parties with
pairwise identifiers, not subdomains sharing a cookie; the apexes can
be served as static files with no runtime trust; and the admin origin
stays off the product domains entirely. A feature that needs a new
origin, a shared cookie, or a God-Mode write path across pillars
requires a superseding ADR, not a configuration change.

### Desktop: no Tauri (supersedes DESIGN-NOTES §5.6 on this point)

DESIGN-NOTES §5.6 proposed a Tauri client path. The owner decision
recorded here replaces it: `rout-desktop` is native UI per platform
sharing only `rout-core` logic over FFI and `rout-spec` generated types.
No Tauri, no Electron, no embedded webview as the application shell, and
the same rule for mobile: no React Native, no Flutter, no shared UI
layer. Rationale: a webview shell re-imports the browser attack surface
(XSS-to-key-material, webview patch lag, JS bridge) into the one place
that holds user keys, which is the exact surface the rest of the
architecture spends its budget removing. The cost — three native UIs —
is accepted deliberately; shared behaviour lives in `rout-core` where it
is testable once, and UI divergence between platforms is a product
decision, not an accident. Client releases still follow DESIGN-NOTES
§5.4–§5.6 release law (reproducible build, hardware-signed tag,
transparency-log inclusion, in-app update verification); only the shell
technology changes.

### Forgejo canonical, GitHub mirror

The canonical forge is a self-hosted Forgejo on EU infrastructure under
ROUT control. GitHub is a read-only mirror: public visibility and
discoverability without making a US platform the root of history.

- Canonical history, pull requests, issues, releases and branch
  protection live on Forgejo. The GitHub mirror is push-mirrored from
  Forgejo, never the reverse; a commit that exists only on GitHub is by
  definition not part of the project.
- Mirror integrity is verified, not assumed: mirror pushes are signed,
  a scheduled divergence check compares canonical and mirror heads per
  repo and alarms on any difference, and the mirror can be deleted and
  recreated from canonical at any time without loss.
- CI on GitHub Actions is mirror CI: useful signal, zero authority. A
  release exists only as a hardware-signed tag verified by the pull
  layer (DESIGN-NOTES §5.4); neither Forgejo nor GitHub nor any CI can
  forge one. Forgejo's own CI (runners on EU infrastructure) is the
  canonical gate once the migration gate below passes.
- Migration gate before Forgejo becomes canonical: hardened instance
  (own origin, passkey/2FA, no public registration), backup + restore
  drill proven, signed push-mirroring to GitHub proven including the
  divergence alarm firing on a planted divergence, branch protection and
  signed-commit requirements equivalent to today's GitHub ruleset, and
  an export drill proving the full history + issues leave Forgejo in
  open formats. Until that gate passes, GitHub remains canonical and
  this section is target state only.
- Snapshot/history repos (the numbered `rout-001`… archive convention)
  are not recreated on Forgejo as active repos; history preservation is
  by signed archive bundles, per existing convention.

### The quality law

Every repo, no exceptions for size:

1. **Zero CI theatre.** CI-green means real running proof against real
   containers/runtimes. Stubs, fakes, in-process mocks and unwired code
   are named in the PR, never merged silently. A gate that has never
   failed is not a gate: every new gate ships with a planted-violation
   negative that proves it can fail.
2. **One PR, one topic**, reviewable as a single auditable unit.
   Merges, production SQL, DNS and infra changes only after explicit
   owner akkoord per action. Branch protection and required signed
   commits never go off, on any forge.
3. **Secrets never in any repo, chat or log** — names only. Custody
   follows DESIGN-NOTES §5.1–§5.3 (PQ age, Key-Broker, zero secrets in
   app env); a repo that needs a secret at build time is redesigned.
4. **Supply chain is pinned and registered.** Actions and base images
   by digest/SHA, lockfiles committed and registered in the vet
   registry, cargo-vet tier norm (Tier 0 crypto/parser/syscall: zero
   unaudited exemptions; Tier 1: monotone ratchet + cargo-deny),
   secret scanning over full history with exact-fingerprint baselines.
5. **Ratchets only tighten.** Coverage, vet exemptions, import
   boundaries, bundle-leak markers, definer counts: every baseline in
   every repo is monotone. Raising a baseline needs the same akkoord
   as the change that caused it, named as such — never a drive-by.
6. **TCB/core extra law.** `rout-tcb` and `rout-core` additionally:
   `#![forbid(unsafe_code)]` in first-party code, LOC budget for the
   Key-Broker (<2,000, CI-enforced), Kani harnesses for parsers and
   state machines, Tamarin 52/52 before dependent features leave
   STAGED, two independent EU builders bit-identical, SBOM +
   provenance in the transparency log. Growth past a budget requires
   removing something, in the same PR.
7. **Spec extra law.** `rout-spec` changes ship with conformance
   vectors that fail against the old spec and pass against the new
   one; a spec change without a vector is prose, not a contract.
8. **Honest status vocabulary.** PASS / FAIL / UNVERIFIED / NOT RUN are
   distinct in every report. NOT RUN is never PASS; a skipped or
   path-filtered check proves nothing and is reported as such.

### Cross-repo pinning and expand–contract

- Consumers pin `rout-spec` and `rout-core` by exact version + content
  hash (tag and tree hash), never by floating branch. A pin update is
  a reviewed PR in the consumer showing the spec/core changelog diff;
  pin updates for `rout-spec`, `rout-core` and `rout-tcb` artefacts are
  never auto-merged.
- Contract changes are expand–contract, the same discipline as DB
  migrations and kr2 reader-before-seal: **expand** first (additive
  change, dual-accept window, old and new both valid), then migrate
  every pinned consumer, then **contract** (remove the old form) only
  after the compatibility matrix in `rout-spec` shows zero consumers on
  the old form and the dual-accept window has been observed in
  production. Slot-code and install never land in the same generation;
  the cross-repo form is: contract code and its first consumer never
  land in the same release train.
- Wire/schema versioning is explicit in the artefact (purpose-version
  in AAD/manifest style), never negotiated silently at runtime.
  Downgrade and transplant negatives are merge gates for every format
  change.
- The compatibility matrix (which consumer pins which spec/core
  version) lives in `rout-spec`, is machine-checked in CI of both
  sides, and is the single source of truth for "can we contract yet".

### The ratchet (in force from this PR, before any cut)

`scripts/check-import-boundaries.mjs` + `scripts/import-boundary-baseline.json`
+ `.github/workflows/import-boundaries.yml` implement the measurable
half of this constitution inside today's monorepo:

- **AST, not regex.** Specifiers come from the TypeScript compiler AST
  (the locked `typescript` devDependency): import/export declarations,
  type-only imports, `import("...").Type` type queries, re-exports and
  literal dynamic `import()`/`require()` count as edges; import-shaped
  strings, comments and template literals do not. A computed dynamic
  `import()`/`require()` fails the gate outright, because it would hide
  a coupling from every static check. Asset imports and external
  packages are inventoried, not edges. Bundle/leak gates remain the
  complementary runtime proof.
- **Explicit zone roots, no filename heuristic.** Zones are classified
  by named path rules in the checker: the 13 `Admin*.tsx` portal pages
  and `AdminAppShell` are listed explicitly as admin (rules v1's
  lowercase substring rule miszoned them as public), admin handler
  modules are matched by name token under `src/lib/`, the composition
  root `src/routes/__root.tsx` is shared, and `src/contracts/**` is the
  contract zone. Changing the rules bumps `RULES_VERSION` and requires
  a re-measurement PR, so reclassification cannot launder coupling.
- **Neutral contract layer.** `src/contracts/` is the in-monorepo seed
  of the `rout-spec` typed APIs: pure contract data/rules
  (`integration-switches`, `integrations-catalog`), the neutral
  killswitch read path, typed facades for verification mail and bunq
  status, and the privileged DB client as
  `src/contracts/db-privileged.server.ts` — renamed from
  `src/lib/db/admin.server.ts`, whose name collided with the
  admin-portal module `src/lib/admin.server.ts` and made every
  member/connector handler look like an admin importer. Every zone may
  import contract; contract may import connector/tcb/shared
  implementations behind its typed surface, never admin or public.
  This resolved all 9 `admin <-> connectors` edges without moving
  admin logic into connectors or connector logic into admin: switch
  writing stays admin-only, switch reading is contract, and the admin
  portal reaches Brevo/bunq only through contract facades. The same
  layer now also holds the assertion primitives every zone needs
  (`admin-assert`, `admin-permission`, `owner-role` — assertions and
  audit writing, no admin operations; granting and editing stay in
  the admin zone), the pure sign-in/post-auth policy, the portal-frame
  injection context and the e-mail template-id table, plus typed
  facades through which the admin portal reaches auth middleware,
  developer access, OAuth review, card vault, quarantine review and
  session reads without importing the TCB. Audit-log search/cursor
  and the quarantine recovery handlers moved into the admin zone
  itself, where admin-only code belongs.
- **Exact monotone baseline.** The baseline is the exact set of 3,639
  ratchet edges (3,777 cross-zone edges minus 138 sanctioned
  `-> contract` imports; contract's own 22 outgoing edges count, and
  the 19 contract files are listed in the baseline so a new facade is a
  reviewed spec decision, not a silent shrink). A new ratchet edge
  fails CI. A removed edge fails as a stale baseline until the baseline
  is shrunk in the same PR, so a removed coupling cannot silently
  return. `--write-baseline` refuses to grow the set, add a contract
  file, or absorb a direction violation. Unresolved internal imports
  are ratcheted the same way (currently 0).
- **Direction law above the baseline.** `public -> admin`,
  `tcb -> admin`, `admin -> tcb`, `admin -> connectors`,
  `connectors -> admin`, `contract -> admin` and `contract -> public`
  must be exactly zero regardless of the baseline; `shared -> admin`
  is capped at 1 (the composition root's lazy admin-shell import,
  stubbed out of public builds — removing it needs separate
  entrypoints, not a rename) and `admin -> public` at 181, so neither
  can grow. The workflow runs the checker's planted-coupling
  self-test first (17 assertions: planted `public -> admin`,
  `admin -> connectors`, `tcb -> admin` and `admin -> tcb` edges fail
  direction law, computed dynamic
  import fails, string/comment/template imports are not edges, a new
  contract file fails until reviewed, …), then the real check. A green
  run therefore proves the gate can fail and currently does not.

Direction targets the ratchet serves, in priority order: `* -> admin`
to zero (admin apart; only the composition root's 1 `shared -> admin`
edge remains), `tcb -> *` to zero except spec/core contracts,
`public -> tcb` and `public -> connectors` replaced by spec-typed APIs,
`admin -> public` drained into a shared design system or the admin
repo's own UI, then draining `shared` into its owning repos. No target
has a date; the ratchet guarantees the direction is never negative.

### Cut order (after the sequencing gate)

Strangler-style, one repo at a time, each cut its own akkoord,
generation and rollback; the monorepo keeps serving throughout and a
cut is only done when production runs the cut artefact, not when the
repo exists:

1. `rout-spec` — extract specs, schemas, vectors. Lowest risk, unblocks
   every pin. (`specs/`, `formal/` models, wire-format docs.)
2. `rout-ops` — infra/deploy/DNS definitions and runbooks. No runtime
   coupling; proves Forgejo + pinning discipline on low-blast-radius
   content. (`infra/`, `deploy/`.)
3. `rout-core` — pure libraries out of `crates/` + `wasm/` + pure
   `src/lib` logic, MPL provenance check per file.
4. `rout-tcb` — Key-Broker and identity core, once the broker exists
   and is proven in the monorepo (Draft #347 track); AGPL, Tier-0 law.
5. `rout-os` — immutable image definition consuming pinned tcb
   artefacts; staging refusal proof before any production node.
6. `rout-connectors` — connector-broker, per-connector migration,
   LIVE/STAGED flags preserved; integrations are the moat and are
   never pruned to make the cut easier.
7. `rout-admin` — apart, once `* -> admin` is zero in the ratchet and
   the spec-typed admin API exists; own origin/build/DB role/secrets
   from its first generation.
8. `rout-mail`, then `rout-post` — ADR-0002 layers 3 and 4, each with
   its DNS/mail-auth verification gates; auth-mail sealed channel
   moves only with byte-identical purity proof.
9. `rout-web-public` — what remains of the web surface once admin,
   connectors, mail and TCB are out; the monorepo then retires to an
   archive snapshot under the existing naming convention.
10. `rout-desktop`, `rout-ios`, `rout-android` — clients last, on
    stable spec/core pins; native UI, core over FFI, release law per
    §5.4. Client work before spec/core stability would pin churn.

Forgejo canonicalisation is orthogonal and earlier: it can proceed once
its migration gate passes, independent of the cut order, and every repo
born after it is born on Forgejo with GitHub as mirror from day one.

## Consequences

- Review atomicity decreases as repos separate; the pinning +
  expand–contract discipline is the price, paid deliberately for blast
  radius. Cross-cutting changes become multi-PR trains with a named
  order, never a flag day.
- `shared` (1,381 files, the largest zone) is the real work: most cuts
  are preceded by draining shared code into an owner. The ratchet makes
  that drain visible PR by PR instead of aspirational.
- Three native client UIs cost more than one webview shell. Accepted
  (see Desktop). If that cost ever forces a shell, it requires a new
  ADR superseding this section, not a quiet dependency addition — and
  the ratchet/dependency law makes the addition loud by construction.
- Licence separation (CC0/MPL/AGPL) enables embedding and third-party
  implementation of the spec and core while keeping the TCB enclosed-
  proof; it also creates provenance work at cut time that cannot be
  shortcut.
- Forgejo canonical removes platform dependency for history and review,
  at the cost of operating a forge to the same standard as production
  (backup, restore drills, hardening). A forge operated below that
  standard is worse than GitHub; the migration gate exists for exactly
  that reason.

## Verification gates (before Accepted, and per cut)

- This PR: checker self-test green (planted negatives fail), real
  check green against the rules-v2 baseline measured on `e4f4c754`
  plus this PR's contract-layer moves, matrix in this ADR equals
  checker output, forbidden directions at zero, `shared -> admin`
  capped at 1 and `admin -> public` capped at 181.
- Before Accepted: owner resolves the proposed licences (the
  13-repository count is decided, see above); ADR-0001/ADR-0002
  sequencing gates reconciled with the cut
  order above (no cut before #326/#325 close).
- Per cut: ratchet edges for the departing zone at zero or replaced by
  spec-typed API pins; provenance/licence check recorded; production
  runs the cut artefact with rollback proven; compatibility matrix
  updated; mirror divergence check green for the new repo.
- Forgejo gate: as listed under "Forgejo canonical" — including the
  planted-divergence alarm actually firing.

## Alternatives considered

- **Stay one monorepo forever, zones by directory + ratchet only.**
  Rejected as end state, adopted as the interim: the ratchet in this PR
  is exactly that, but a directory boundary cannot give admin its own
  secret set, the TCB its own licence/audit surface, or clients a
  core they can embed. Repo separation is what makes those physical.
- **Split by feature/product area** (profiles repo, booking repo, …).
  Rejected: multiplies interfaces without shrinking blast radius; the
  trust boundary is the only cut that pays for itself.
- **Micro-repos per crate/service.** Rejected: pinning and review cost
  explode, expand–contract trains become unmanageable for a small
  operator; thirteen repos is already the upper bound of operable.
- **GitHub canonical forever.** Rejected as end state for the same
  sovereignty reason as the rest of the stack; retained until the
  Forgejo gate passes, because an unproven forge is a bigger risk than
  a proven platform.
- **Tauri/Electron desktop, shared-UI mobile.** Rejected by owner
  decision recorded above; supersedes DESIGN-NOTES §5.6 shell choice.
