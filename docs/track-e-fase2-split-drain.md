# Split-drain admin->os 431 -> 0, batches 1-7 (Track E Fase2)

Baseline measured 2026-12-31 on the isolated clone at e4f4c75 + batch0/1
working tree, recount incl. dynamic import(), new batch files classified
by the WP3 rules: **admin->os 429 + admin->web-public 2 = 431**,
96 distinct targets. os->admin = 27, of which real production edges = 0
(19 classifier mis-buckets + 6 admin tests + 1 allowed lazy shell + 1
re-export); batch 1's shared-port work (feature-blocks read model,
contact-triage admin split) already removed the 3 real os->admin edges.
431 -> 0 is NOT done: this is the exact batch decomposition, each batch
its own Draft PR, ratchet never rises, standalone admin tsc is the final
gate (batch 8 in the Blok B plan). Claiming 0 today would be theatre.

| batch | scope | edges | targets |
|---|---|---:|---:|
| 1 | classifier overrides + shared ports (contact-triage, feature-blocks, mis-bucketed handlers) | 8 | 6 |
| 2 | design-system package `components/ui/*` (button 45, input 32, label 20, dialog/textarea 12+12, switch 7, badge 4, checkbox/tabs 2+2, accordion/sheet 1+1) | 138 | 11 |
| 3 | shell + i18n (i18n 23, AppLayout 22, PortalContext/logo/toggles/loader 7) | 52 | 9 |
| 4 | auth boundary (middleware 19, useAuth 5, second-factor/sign-in 3+3, session/owner-admin 2+2, hooks/client/2FA 4) — admin verifies mTLS+FIDO2 against id.rout.be OIDC, never imports os auth | 39 | 11 |
| 5 | platform services (neon 21, db/admin 20, notify 17, rate-limit 11, utils 8, app-mode 6, csv/format 5+4, rest 11) — own DB client + rout_admin role, 0 vault keys | 103 | 15 |
| 6 | domain leftovers (custom-badges 8, profile 6, 42 targets total; each: move to admin, signed mTLS os API, or rout-spec DTO) | 89 | 42 |
| 7 | admin->web-public (ShowcaseAdminPanel->PhoneShowcase, admin-access->legal-name) | 2 | 2 |
| | **total** | **431** | **96** |

8+138+52+39+103+89+2 = 431 exactly (split-drain/batches.json).
Gate per batch: recount script in CI, failing negative fixture first
(import-wall violation must fail), vitest admin-import-boundary green.
Final gate: shadow extraction with admin building standalone
(tsc 0 errors with os sources absent), os->admin = 0, admin->os+web = 0,
then repo cut in ADR-000 order. Until batch 4 lands admin is not
separable; until batch 8 standalone tsc is FAIL/UNVERIFIED, stated plainly.
Attribution: ROUT / Delplanche.
