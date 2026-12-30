# ROUT / Delplanche — Vercel exit #326 (teardown, pending owner GO)

Starting facts: DNS and Git disconnected, no production traffic reaches
Vercel; projects, domains/aliases, environment variables and the GitHub App
installation still exist. The only formerly-active runtime (a cleanup cron)
is disabled. This is a teardown of dormant state, not a migration.

## Preconditions (all must be green before step 1)

1. Custody proof: owner has decrypted the dual-recipient custody bundle
   blind (counts only) — no secret value passes through agent context.
2. Secret rotation split executed or explicitly scheduled per generation:
   every secret that ever lived in Vercel is treated as tainted and rotated
   additive-first (new value live + verified, then old revoked in a
   stand-by round with production green).
3. Production health green on v9 (both hostnames, IPv4+IPv6) immediately
   before the teardown window.
4. Names-only inventory exported (names, never values) and diffed against
   the custody bundle name list; unexplained names block teardown.

## Sequence (one mutation at a time, verify after each)

1. Remove domains/aliases from Vercel projects (DNS already elsewhere;
   verify no record points at Vercel before and after).
2. Delete environment variables project by project (rout, then rout-admin),
   names-only log. The shared Brevo key in admin is NOT deleted here; it
   dies with the mail relay (see `brevo-phase2b.md`), otherwise
   transactional mail breaks.
3. Delete the projects.
4. Owner removes the GitHub App installation on the org (owner click;
   agent verifies absence read-only afterwards).
5. Close/delete the Vercel account/team only after 1–4 verified and a
   7-day observation window with zero impact on production health.

## Rollback

Steps 1–3 are not meaningfully reversible inside Vercel; that is exactly
why custody + rotation + names inventory are preconditions. Production does
not depend on any of it (no traffic, DNS elsewhere), so the rollback for a
mistake is: stop, keep production on v9, and recreate nothing in Vercel.
If a still-needed name is discovered, it is re-issued fresh at its provider
(additive), never restored from Vercel.

## Proof of done

- Read-only API/dashboard evidence: 0 projects, 0 domains, 0 env names,
  GitHub App installation absent.
- Production health 200 before/after each step, recorded with timestamps.
- Rotation ledger: every tainted name either rotated-and-revoked or
  explicitly parked with an owner decision. No silent leftovers.
