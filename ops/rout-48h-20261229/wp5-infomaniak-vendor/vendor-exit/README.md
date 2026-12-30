# ROUT / Delplanche — vendor-exit blueprint (rout-ops/vendor-exit equivalent)

Blueprint only. Production gen59 frozen on Infomaniak v9. Nothing in this
directory authorises a deploy, merge, token, revoke, DNS change or teardown.
Each step needs its own owner GO, in the order in `order-gates-rollback.md`.

## Correct vendor facts (starting state, do not regress)

| Vendor | Fact | Exit track |
|---|---|---|
| Vercel | DNS/Git disconnected, no traffic; projects/domains/env/GitHub App remain | #326 teardown pending (`vercel-326.md`) |
| Neon | `DATABASE_URL` still live in production | #325 EU-PostgreSQL exit (`neon-325.md`) |
| ImprovMX | Code purged in gen55; `dlp.li` MX still points at ImprovMX | Dogfood cutover incl. `dlp.li` (`improvmx.md`) |
| Brevo | Live transactional sender; shared key in admin until relay; `r.click` + List-Unsubscribe injection proven | Phase 2B own relay on `send.rout.be` (`brevo-phase2b.md`) |

Never click "Afmelden"/unsubscribe in Brevo test mail: the injected
List-Unsubscribe header is provider-added, and clicking it poisons the
recipient. Transactional mail must carry 0 tracking and 0 list headers in
the target state; that is a release gate, not a preference.

## Files

- `vercel-326.md` — teardown sequence after custody proof.
- `neon-325.md` — EU-PostgreSQL cutover with PITR/WORM proof gates.
- `improvmx.md` — `dlp.li` MX dogfood cutover to own mail project.
- `brevo-phase2b.md` — `send.rout.be`, separate transactional IP pool,
  DMARC `p=reject`, SPF `-all`, dual DKIM, DANE, 0 tracking, 4-week warmup.
- `order-gates-rollback.md` — zero-downtime order, gates, rollback per step.
- `gates.yaml` — machine-readable gate list validated by the test suite.
