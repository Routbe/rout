# Forensic extraction plan — Routbe/rout-route-planner

Attribution: ROUT / Delplanche. Read-only check, 2026-12-29.
Method: GitHub REST GET only via the registered Routbe connector
(`tools/forensic_route_planner.py`). No clone, no file content read,
no copy, no rename, no deploy, no mutation of any kind.
Raw metadata: `route-planner.json` in this directory.

## Observed facts (metadata only)

- Exists: `Routbe/rout-route-planner`, owner type Organization.
- **Visibility: public** (`private: false`), not archived, not a fork,
  0 stars, 0 forks, 0 open issues, no description, no topics.
- Created 2026-12-29T00:10:35Z, last push 2026-12-29T00:10:43Z,
  updated 2026-12-29T01:09:56Z. One branch: `main` (default).
- Size 38,495 KB. Languages: TypeScript 265,792 B, CSS 7,104 B,
  JavaScript 1,263 B. Licence detected: **AGPL-3.0**.
- Root tree (names/sizes only): a Vite/TanStack-style app —
  `package.json`, `bun.lock` (166,506 B), `src/routes/` (index,
  adres, veiligheid, webmail), `src/components/ui/` (~45 shadcn-style
  components), `src/lib/` (handle-rules.ts, handle-validation.ts,
  mail-address.ts, reserved-slugs.ts, verified-handle-builder.ts
  19,219 B, webmail-demo.ts, free-handle.ts), `public/logo.svg`
  (32,531 B) and `public/favicon.svg` (32,616 B), self-hosted fonts,
  and a `.lovable/` directory.

## Flags for the owner (no action taken)

1. **Public visibility** conflicts with the standing rule that nothing
   is public apart from the canonical Routbe/rout. Changing visibility
   is an owner decision; this run did not touch it. BLOCKED on akkoord.
2. **AGPL-3.0** conflicts with the ADR-000 licence boundaries
   (rout-spec CC0/MPL-2.0, rout-core MPL-2.0). Any extraction must
   resolve licence provenance first; AGPL code cannot be silently
   relicensed into an MPL/CC0 bundle.
3. `.lovable/` presence and generated UI components mark this as a
   generated monolith snapshot, not a canonical source. Per task
   boundary it must never be renamed, deployed or copied as-is.
4. `public/logo.svg` exists (32,531 B) but its provenance is
   unverified, so it was **not** fetched or copied; the BIMI marks in
   rout-spec are original geometric placeholders.

## Extraction plan (each step its own akkoord)

1. **Provenance record.** Who/what generated it, from which prompt or
   source, and under what licence each part entered. Output: one
   provenance block, no code movement.
2. **Visibility decision.** Owner decides private/archive/keep-public.
   Until then: read-only metadata only.
3. **Classification, names first.** Candidate concepts worth
   re-specifying (not copying): handle rules, reserved slugs,
   mail-address rules, verified-handle builder behaviour, webmail
   demo flows. Discard candidates: generated UI component library,
   router scaffolding, `.lovable/` metadata, fonts, lockfile.
4. **Names-only secret/PII scan** of the tree before any content is
   read; content reading is a separate, explicit step.
5. **Clean-room extraction into spec.** Behaviour becomes rout-spec
   contracts and test vectors written from observed rules, with
   negative tests. No source file is copied into rout-spec (which
   holds 0 executable code) or into any canonical repository.
6. **Disposition.** After extraction is proven, owner decides
   archive/rename/delete under the snapshot naming convention.
   Muse does not archive, rename or delete without explicit akkoord.

## BLOCKED

- Content-level forensic audit: not authorised in this run and
  barred by the no-copy boundary. BLOCKED.
- Logo reuse: provenance unverified. BLOCKED.
- Visibility/licence changes: owner decisions. BLOCKED.
