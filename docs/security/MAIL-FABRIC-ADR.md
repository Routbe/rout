# Mail Fabric ADR — four sending trust planes

Status: **Proposed, design-only.** Companion to ADR-12 (rotation),
the Ultimo credential ADR (relay/OpenBao/custody) and
`TAINT-LEDGER.md`. Nothing here authorises a merge, generation,
DNS change or provider change; each plane migration keeps its own
akkoord/GO.

## Why planes, not senders

Today auth, system and notification mail share one Brevo account,
one bridging key in rout (taint T-01), a shared old key in
rout-admin (T-04) and one DKIM story (`@send.rout.be` rewrite).
A reputation or credential incident in any of them is an incident
in all of them — and sign-in mail is the one flow that must never
share fate with anything optional. The fabric therefore splits
*sending* into four trust planes. Inbound/alias forwarding is a
separate fabric (Infomaniak MX today, 6A/Stalwart later; alias
provider selection fail-closed per PR #313) and is not a sending
plane.

## The four planes

### Plane 1 — Auth (identity)
- **Identity:** `auth@rout.be` today; target dedicated subdomain
  (`auth.rout.be`) with its own DKIM selector and DMARC alignment,
  so auth reputation is separable from everything else.
- **Traffic:** sign-in codes, magic links, recovery, security
  notices, email change, re-authentication. Nothing else, ever.
- **Headers:** no `List-*`, no `Precedence`, no campaign headers,
  no tracking, no link rewriting. A `List-Unsubscribe` on this
  plane is a defect; rout source cannot emit one (builders strip
  caller `List-*`, PR #314) — if observed, it is added downstream
  (provider account settings) and fixed there.
- **Credential:** relay-held only (Ultimo fase A); rout/rout-admin
  hold zero mail credentials. Until the relay, the T-01 bridging
  key is this plane's named debt.
- **Failure mode:** queue in outbox + external alert; never silent
  fallback to another plane or provider. Auth mail delayed is an
  incident; auth mail sent from the marketing plane is a worse one.
- **Quota/policy:** per-account/per-IP throttles from the auth
  flow itself; recipient is always the account address in the flow.

### Plane 2 — System / transactional
- **Identity:** `system@rout.be`; `Reply-To: hallo@rout.be` (the
  only real mailbox; quota 1/1, not raised; `auth@`/`system@` are
  sender identities, not mailboxes — no devices, no IMAP).
- **Traffic:** receipts, payment notices, workspace/booking
  notices, parental consent, admin alerts.
- **Headers:** same prohibitions as Plane 1. Transactional means
  no list headers; a receipt with one-click unsubscribe is a
  category error that trains clients to treat ROUT as bulk.
- **Credential:** relay-held, separate from Plane 1 upstream
  credential where the provider allows scoping; otherwise
  separate relay policy + quota per message type.
- **Failure mode:** outbox retry with dead-letter + alert;
  admin-alert mail must not depend on the plane it reports on
  without an external alerting path.

### Plane 3 — Notification
- **Identity:** system sender today; target its own subdomain/
  selector if volume ever justifies it.
- **Traffic:** opt-out-able member notifications (today
  `node_expiry` warnings). Category allowlist is code
  (`canUnsubscribeNotification`), not caller choice.
- **Headers:** RFC 8058 one-click pair is **required**:
  `List-Unsubscribe: <https://rout.be/api/public/email/unsubscribe?token=…>`
  + `List-Unsubscribe-Post: List-Unsubscribe=One-Click`, minted
  by policy, typed through both builders, validated to the exact
  endpoint (PR #314). Preference is honoured before send; the
  one-click endpoint disables without login.
- **Credential:** relay policy per message type with quota;
  suppression list honoured in the relay, not per caller.
- **Failure mode:** drop-with-record beats retry storms;
  notification mail never blocks auth/system planes.

### Plane 4 — Marketing / community (`routpost.eu`)
- **Identity:** separate domain `routpost.eu`, own SPF/DKIM/DMARC,
  own upstream credential and sending IPs/pool. Never `rout.be`,
  never a rout.be subdomain: marketing reputation must be
  burnable without touching identity mail.
- **Traffic:** newsletters/community mail to explicit subscribers
  only. Does not exist in rout source today; this plane is a
  boundary drawn before the first send, not a launch plan.
- **Headers:** RFC 8058 one-click + `List-Id` required; bulk
  requirements (Gmail/Yahoo sender rules) are this plane's
  problem by design.
- **Credential:** never in rout/rout-admin; separate service/
  account, separate taint-ledger scope.
- **Failure mode:** fully independent; a marketing blocklist
  event must be a non-event for Planes 1–3, proven by separate
  domain/credential/IP, not asserted.

## Cross-plane rules

1. **No shared credential across planes** in the end state; every
   current sharing is a taint-ledger entry (T-01, T-04) with an
   exit, not a convenience.
2. **Typed messages only** through the relay: message-type enum
   fixes plane, sender, template and quota. Callers supply data,
   never `From`, never raw headers, never HTML. Header injection
   and plane confusion are then structural impossibilities, with
   negative tests per type.
3. **Header policy is per plane and enforced in builders**, not
   in callers: Planes 1–2 strip/refuse `List-*`; Plane 3 requires
   the one-click pair; Plane 4 requires one-click + `List-Id`.
   The IMAP-header gate (sample real delivered mail per plane and
   assert headers) is the live proof; unit tests alone do not
   prove what a provider adds downstream.
4. **One DKIM/SPF/DMARC story per plane**, documented with the
   plane; DMARC aggregate reporting stays monitored per domain.
   CAA/DNS changes keep their own GO and never break renewal
   paths (fase-3 lesson).
5. **Deliverability proof per plane before cutover:** real send +
   redeem/receipt on both hosts where applicable, header sample,
   bounce/complaint path tested. No raw VPS-MX sending to
   Gmail/Outlook as a sovereignty gesture (Ultimo ADR §2.2).
6. **Suppression and preference state is fabric state**, shared
   by Planes 3–4, never consulted to block Planes 1–2 security
   mail. Essential mail must not be accidentally disable-able.

## Current state vs target (honest)

| Plane | Today | Gap |
|---|---|---|
| 1 Auth | Brevo HTTPS, `auth@rout.be` → `@send.rout.be` DKIM rewrite, bridging key T-01 | No dedicated subdomain/selector; key tainted; relay not built |
| 2 System | Same Brevo account/key family, shared old key in admin T-04 | No credential separation; relay not built |
| 3 Notification | `node_expiry` policy + one-click endpoint; headers were discarded until PR #314 | PR #314 merge/deploy + delivered-header proof |
| 4 Marketing | Does not exist | Boundary only; no domain/credential/IP provisioned |

## Sequencing

1. PR #314 (Plane 3 headers) and PR #313 (alias fail-closed) land
   on their own akkoord; delivered-header sample per plane after.
2. Relay fase A moves Planes 1–3 credentials out of rout/admin
   (closes T-01/T-04); per-type policy encodes this ADR's table.
3. Plane 1 subdomain/DKIM separation as its own DNS GO with
   deliverability proof; Plane 4 only when a real marketing send
   is approved, provisioned separate from day one.
