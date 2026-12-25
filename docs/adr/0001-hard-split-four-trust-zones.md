# ADR-0001: Hard split into four trust zones

Status: **Draft** (2026-12-25). Not accepted. No implementation authorized.
Sequencing gate: only after the Ed25519 audit signer activation, the EU
PostgreSQL exit and the Vercel exit teardown, each with its own owner GO.

## Context

Today ROUT is one TanStack Start codebase deployed as one web runtime.
`APP_MODE=public|admin` splits routes and bundles, and CI proves the public
bundle carries no admin markers. That is a build-time boundary, not a
physical one: one process, one runtime database role (`rout_app`), one
secret set, one origin family. A compromise of the public surface therefore
stands next to admin, identity and signing material, separated by code
review and tests rather than by machines, credentials and network policy.

The identity core is the asset that must survive a public-surface
compromise: passkey credentials, OIDC signing keys, recovery flows. The
control plane (deploy, secrets, backups) must not be reachable from any
public hostname at all.

## Decision (proposed)

Split ROUT into four trust zones with physically separated builds,
binaries, PostgreSQL roles and secret sets. No zone holds another zone's
credentials; cross-zone calls go through narrow, authenticated interfaces.

| Zone | Surface | Holds | Must never hold |
|---|---|---|---|
| 1. Public | Profiles, QR, links, booking pages (`rout.be`) | Public read models, sealed envelopes | Signing keys, admin sessions, vault KEK |
| 2. Identity | Sign-in, passkeys, OIDC provider, recovery (own origin) | Credential store access, sealed OIDC keys | Public content write access, payment secrets |
| 3. Admin | Admin portal (own origin, passkey-only, offline break-glass) | Moderation and operations actions | Member E2EE keys, signing keys |
| 4. Control plane | Deploy, secret delivery, backups, signing daemon | Generation pins, custody material, Ed25519 signer | Any public listener |

Rules that make the split real rather than nominal:

1. **Separate builds and binaries per zone.** A zone's artifact is built
   from an allow-listed entrypoint; a fail-closed CI leak gate fails the
   build if another zone's routes, markers or env names appear in it. The
   existing app-mode bundle gate is the seed, not the end state.
2. **Separate PostgreSQL roles per zone**, each `NOBYPASSRLS`, each granted
   only its zone's tables/functions. The public role cannot read credential
   tables even with valid SQL; RLS remains as the second layer, not the
   only one.
3. **Separate secret sets per zone**, delivered through the sealed overlay
   per zone. Rotating or revoking one zone's secrets never requires
   touching another zone's. No shared fallback secret between zones.
4. **Ed25519 artifact slot-binding.** Every deployable artifact is bound to
   its zone slot by an Ed25519 signature from a separate signing daemon in
   the control plane; a node refuses an artifact whose signature does not
   match its slot, even if the registry or Git history is compromised.
   (The audit-checkpoint Ed25519 signer is the first user of this daemon
   pattern; its delivery path shipped in generation 57, the offline key
   ceremony is still pending.)
5. **Zero-public-surface control plane.** Operations access only over
   WireGuard + mTLS on a dedicated ops domain. The control plane has no
   public DNS name, no public listener, and no dependency on the current
   standby hostname. The apex of any personal domain used today for
   standby routing is never touched by this migration.
6. **Restore drills are automated and gated.** A backup counts only when
   an automated restore into an isolated environment passes parity checks
   (per-table hashes, role probes refusing cross-zone access). Drill
   failure blocks the next deploy generation.
7. **Reproducible build attestations.** Each zone artifact ships with a
   signed attestation (source commit, builder, SBOM digest) that the node
   verifies before activation, alongside the existing Cosign + SBOM gate.

## Consequences

- More moving parts: four pipelines, four role sets, four secret rotations.
  Accepted deliberately; the alternative is one blast radius for identity.
- Cross-zone features (e.g. admin viewing a profile) become explicit API
  calls with their own authorization, latency and failure modes. No shared
  in-process shortcuts.
- Local development needs a compose profile that runs all zones with
  throwaway credentials; the single-process dev mode stays for UI work but
  proves nothing about zone separation.
- Migration is strangler-style, one zone at a time, each with its own
  generation and rollback. Identity moves last-but-one, control plane
  first (it protects everything else), or the reverse if the owner
  decides otherwise in the acceptance note.

## Verification gates (before Accepted, and per zone before live)

- Negative CI test: plant another zone's marker/route/env name in a zone
  build; the leak gate must fail. A gate that has never failed is not a
  gate.
- Role probes: connect as each zone role and prove refusal (not just
  absence of grants in a dump) for every other zone's tables.
- Slot-binding negative test: offer a correctly signed artifact for the
  wrong slot; the node must refuse activation.
- Control-plane reachability scan from the public internet: zero open
  ports, zero resolving public names.
- Restore drill from the newest backup with parity report attached to the
  deploy generation record.

## Alternatives considered

- **Keep `APP_MODE` split only.** Rejected: build-time separation does not
  bound a runtime compromise.
- **Microservices per feature.** Rejected: splits by feature, not by trust;
  multiplies interfaces without shrinking the identity blast radius.
- **Separate repositories per zone now.** Deferred: one repo with
  allow-listed entrypoints keeps review atomic; repo split can follow once
  zone boundaries are proven in production.
