# Deterministic screenshot pipeline (design)

Status: **design only** (2026-12-25). Not implemented. The README carries
no product screenshots until this pipeline exists, because the previous
six frames (`docs/screenshots/*.webp`) aged silently: nothing tied them to
a commit, a seed, or a clock, so they documented a UI that no longer
existed. Screenshots are evidence or they are decoration; this pipeline
makes them evidence.

## Principles

1. **Deterministic or absent.** Same commit + same seed + same frozen
   clock must produce byte-comparable frames. If a frame cannot be made
   deterministic, it does not ship.
2. **Maximum 2-3 frames.** One desktop, one mobile, optionally one
   detail frame. A gallery is marketing; three frames that are provably
   current are documentation.
3. **No binary bloat on `main`.** Frames are build artifacts, published as
   release assets (preferred) or to an orphan `screenshots` branch that
   contains nothing else. `main` holds only this design, the capture
   script, and a manifest with hashes. History never accumulates WebP
   blobs per UI change.
4. **Overflow is a failure, not a crop.** A frame that hides horizontal
   overflow, clipped text or a broken layout must fail the pipeline, not
   be silently cropped into looking fine.

## Pipeline (proposed)

Runner: Playwright with a pinned Chromium build, executed in CI against a
locally built app (`bun run build:selfhost` output served on loopback),
never against production and never against a developer machine.

Determinism inputs, all pinned in the capture script and recorded in the
manifest:

| Input | Pin |
|---|---|
| App commit | Exact SHA under test |
| Seed data | Fixed seed script: one member, one workspace, fixed handles, fixed avatar bytes; no production data, no random names |
| Clock | Frozen via Playwright clock API to a fixed instant; relative times ("2h ago") render identically every run |
| Randomness | `Math.random` and UUID generation seeded/stubbed in the page; animations disabled (`prefers-reduced-motion`, plus CSS animation freeze) |
| Viewports | Desktop 1440x900, mobile 390x844, deviceScaleFactor 1, fixed locale `en`, fixed timezone `Europe/Brussels`, light scheme only |
| Fonts/network | Self-hosted fonts only; all external requests blocked and logged; a frame that needed the network fails |
| Auth state | Seeded session cookie for the seed member; no passkey ceremony in the pipeline |

Capture steps:

1. Build once, start on loopback with the seed database (PGlite or a
   throwaway PostgreSQL with migrations applied by the script).
2. For each frame definition (route, viewport, wait-for selector):
   navigate, wait for network idle **and** the selector, assert
   `document.documentElement.scrollWidth <= clientWidth` (no horizontal
   overflow), assert no element overflows its frame definition's bounding
   rules, then screenshot.
3. Encode to WebP at fixed quality; record SHA-256, dimensions, route,
   viewport, seed version and commit in `screenshots-manifest.json`.
4. Publish frames + manifest as assets on a dated release
   (`screenshots-YYYYMMDD-<short-sha>`) or force-push the orphan
   `screenshots` branch. README links to the release asset URLs and
   states the commit they were captured from.
5. CI gate: a pull request that changes routes/components in a framed
   surface must either refresh the frames or explicitly mark them stale
   in the manifest; stale frames are removed from the README in the same
   PR. A frame older than its surface's last change is a defect.

## Failure modes that must fail the run

- Horizontal overflow or clipped primary text at either viewport.
- Console errors, failed requests, or any external network call.
- Missing seed data (empty states are not product evidence).
- Non-determinism: run capture twice; differing hashes fail the run and
  name the frame. Flaky frames are deleted, not retried into passing.
- Frame count above 3, or any frame committed to `main`.

## What this replaces

The six static frames under `docs/screenshots/` and the README table that
embedded them. Removal of the files themselves is a separate cleanup once
the first pipeline release exists, so the README never links to a frame
that has no provenance. Until then the README shows the architecture and
verification matrix instead of product imagery.
