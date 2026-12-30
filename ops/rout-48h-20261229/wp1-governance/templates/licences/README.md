# Licence templates

Per-repo SPDX is in `policy/repos.json`. At bootstrap, the owner places the
canonical licence text for that SPDX identifier as `LICENSE` in the
hardware-signed bootstrap commit and records its SHA-256 in the bootstrap
proof. Do not paraphrase licence text and do not copy it from an unverified
source.

| SPDX | Canonical source | Repos (policy) |
|---|---|---|
| CC0-1.0 | https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt | rout-spec (settled), rout-web-public (recommendation) |
| MPL-2.0 | https://www.mozilla.org/media/MPL/2.0/index.815ca599c9df.txt | rout-core (settled); rout-tcb, rout-connectors, rout-desktop, rout-ios, rout-android, rout-ops (recommendations) |
| AGPL-3.0-only | https://www.gnu.org/licenses/agpl-3.0.txt | rout-os, rout-admin, rout-mail, rout-post (recommendations) |

Only rout-spec (CC0-1.0) and rout-core (MPL-2.0) are settled in ADR-000.
Every other licence above is a recommendation pending an explicit owner
decision before that repo is cut; the validator enforces the allowlist and
the two settled values, not the recommendations.

Attribution in public files: ROUT / Delplanche only.
