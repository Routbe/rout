# ROUT / Delplanche — Brevo exit Phase 2B (send.rout.be own relay)

Starting facts: Brevo is the live transactional sender; a shared Brevo key
sits in admin until the relay exists; Brevo injects `r.click` tracking and
a List-Unsubscribe header into transactional mail (proven). Target: own
relay in `rout-prod-mail` sending as `send.rout.be`, 0 tracking,
0 list headers, no third party in the auth-mail path.

## Target configuration (zone: dns/zones/rout.be.zone, send subdomain)

- Dedicated subdomain `send.rout.be` for transactional mail only; apex
  reputation and human mail stay separate.
- Separate transactional IP pool: dedicated IPv4+IPv6 for `mx.send.rout.be`,
  never shared with bulk/post traffic (`rout-prod-post` relays separately
  and can never borrow the transactional pool).
- SPF `v=spf1 ip4:… ip6:… -all` (hard fail, no `include:` of any provider).
- Dual DKIM: `s1` Ed25519 + `s2` RSA-2048, both signing every message;
  key rotation by selector, never in-place.
- DMARC `_dmarc.send.rout.be`: `p=reject; sp=reject; adkim=s; aspf=s; pct=100`.
- DANE: TLSA `3 1 1` on `_25._tcp.mx.send.rout.be`, DNSSEC-signed zone,
  outbound DANE validation enforced (fail closed on TLSA mismatch).
- MTA-STS `enforce` + TLS-RPT reporting; PTR/rDNS matches HELO exactly.
- Headers: no `List-Unsubscribe`, no tracking pixel, no link rewriting —
  verified on the wire for every template (magic-link mail first).

## 4-week warmup (volumes are ceilings, not targets)

| Week | Max/day | Gate to advance |
|---|---|---|
| 1 | 50 | 0 bounces hard, DMARC reports aligned, inbox placement at 3 providers |
| 2 | 200 | complaint rate 0, TLS-RPT clean, DANE validation green |
| 3 | 1,000 | bounce rate <0.5%, no blocklist hits |
| 4 | 5,000 | all above sustained 7 days → cutover candidate |

Warmup traffic is real transactional mail shifted gradually (10% → 25% →
50% → 100% of auth mail), never synthetic bulk. Any gate failure pauses
the ramp; it never "pushes through".

## Cutover + rollback

1. Relay live behind feature flag; templates rendered identically on both
   paths; header diff (Brevo vs own) recorded as proof.
2. Shift auth mail in the warmup percentages; each shift is its own
   generation with health + deliverability checks.
3. At 100% for 7 clean days: remove Brevo key from admin and production
   (remove-not-rotate first, revoke at Brevo after), close Brevo account
   on separate GO.
4. Rollback at any point before key removal: flip the flag back to Brevo
   in a new generation. After key removal, rollback is re-issuing a fresh
   Brevo key (additive) — the old shared key never comes back.

## Gates that block

- Any tracking/List-Unsubscribe header in own-relay output.
- DKIM alignment not strict-pass in DMARC reports.
- Shared IP pool with post/bulk, or PTR/HELO mismatch.
- Admin still holding a Brevo key after cutover (the shared-key debt is
  the thing being exited).
