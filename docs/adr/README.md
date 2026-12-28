# Architecture Decision Records

Decisions that change ROUT's trust boundaries are recorded here before they
are built. Every ADR in this folder is **Draft** until the owner marks it
Accepted in the file itself; a Draft ADR authorizes no code, no migration
and no production change. Each accepted ADR still lands as its own reviewed
pull request(s) with its own deploy generation.

| ADR | Title | Status |
|---|---|---|
| [ADR-000](ADR-000-REPO-CONSTITUTION.md) | Repository constitution — separated repos, Forgejo canonical, import-boundary ratchet | Draft |
| [0001](0001-hard-split-four-trust-zones.md) | Hard split into four trust zones | Draft |
| [0002](0002-five-layer-email-architecture.md) | Five-layer email architecture | Draft |

Format: Context, Decision, Consequences, Verification gates, Alternatives
considered. An ADR must name its negative tests (what must fail) before it
can be accepted.
