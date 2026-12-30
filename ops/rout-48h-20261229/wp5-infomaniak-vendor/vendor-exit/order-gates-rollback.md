# ROUT / Delplanche — vendor-exit order, gates, rollback (zero-downtime)

One live mutation at a time. Every step: owner GO → execute → runtime proof
on production → record → stop. A red check means stop + rollback, never
"continue and fix forward" on identity/mail/data paths.

## Order (dependencies, not preference)

1. **Custody + rotation preconditions** (blocks everything below).
2. **ImprovMX dogfood** (`improvmx.md`) — proves own mail receive with the
   lowest blast radius (`dlp.li` inbound only, MX flip reversible in 300s).
3. **Brevo Phase 2B warmup** (`brevo-phase2b.md`) — 4 weeks, runs beside
   production; cutover only after warmup gates. Depends on the mail
   project proven in step 2.
4. **Neon #325 cutover** (`neon-325.md`) — after PITR drill; independent of
   mail, but never in the same window as a mail cutover.
5. **Vercel #326 teardown** (`vercel-326.md`) — last, because it is the
   only irreversible-by-design step and nothing depends on it.

Rationale: reversible first, irreversible last; mail receive before mail
send; data path never shares a window with identity-mail path.

## Gate table

| Step | Entry gate | Exit proof | Rollback |
|---|---|---|---|
| Custody | bundle exists, dual-recipient | owner blind-decrypt counts match | n/a (no mutation) |
| ImprovMX flip | dogfood matrix green, TTL lowered | 7d volume parity + DMARC clean | MX back within 300s |
| Brevo 10→100% | warmup week gates | header diff clean, DMARC strict pass | feature flag to Brevo |
| Neon cutover | PITR drill + lag ~0 + backup A+C | health + login/passkey smoke | `DATABASE_URL` back to Neon |
| Vercel teardown | custody + rotation + names diff | 0 projects/domains/env, App absent | stop; recreate nothing |

## Standing rules

- Additive first, instant-kill only in a stand-by round with production green.
- Old keys stay active until the replacement is proven live; revocation is
  its own step with its own GO.
- No secret value in agent context, chat, logs or this blueprint — names only.
- PASS / FAIL / UNVERIFIED are distinct; UNVERIFIED never counts as PASS
  and blocks the next step exactly like FAIL.
- Diag generations never deploy without prior GO; no silent hotfix.
