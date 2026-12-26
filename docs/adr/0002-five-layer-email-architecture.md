# ADR-0002: Five-layer email architecture

Status: **Draft** (2026-12-25). Not accepted. No implementation authorized.
Sequencing gate: only after the Ed25519 audit signer activation, the EU
PostgreSQL exit and the Vercel exit teardown, each with its own owner GO.
The `.post` layer additionally depends on UPU processes outside ROUT's
control and may never become available.

## Context

One domain currently carries organisation mail, transactional auth mail and
provider rewriting. Measured on 2026-12-25: `rout.be` DMARC is
`p=reject; sp=reject; pct=100` and DNSSEC validates, but
`send.rout.be` DMARC is still `p=none`, SPF on both is `~all` (softfail),
and the transactional provider has been observed injecting click-tracking
and `List-Unsubscribe` headers into auth mail. Auth mail that a provider
rewrites is auth mail an attacker model can rewrite; a sign-in link must
arrive byte-identical or not at all.

Mail is also an identity surface: a member mailbox, a workspace dispatch
address and an organisation address have different trust, reputation and
abuse profiles. Sharing one domain and one sending reputation couples
their failures.

## Decision (proposed)

Five layers, one hard verification standard: every layer publishes DNSSEC,
SPF `-all` (never `~all` once live), aligned DKIM, DMARC `p=reject` with
reporting, and MTA-STS/DANE where the layer receives mail. A layer that
cannot meet the standard does not launch; there is no `p=none` steady
state.

| Layer | Domain | Purpose | Sending | Receiving |
|---|---|---|---|---|
| 1 | `rout.be` (apex) | Organisation mail only (`hallo@`, `security@`) | Humans only, never application mail | Organisation inboxes |
| 2 | `send.rout.be` | ROUT auth/security mail only (`auth@send.rout.be`) | Application only, own VERP bounce domain, `Reply-To` to layer 1 | SMTP `550` refusal, never auto-reply, no backscatter |
| 3 | `routmail.eu` | Verified member mailboxes (`username@routmail.eu`) | Verified accounts only, behind the gatekeeper | Member inboxes, zero-knowledge storage |
| 4 | `routpost.eu` | Workspace/creator dispatch | Isolated sending, own IP reputation, BYOD, dual DKIM | Consent-ledger bound, zero tracking |
| 5 | `.post` (future, UPU permitting) | Hard-verified members only | None: SPF `-all`, DMARC `p=reject` | Inbound only |

Layer rules:

1. **Apex is people, never machines.** No application ever sends as
   `@rout.be`. A compromised app cannot mint organisation mail; a
   compromised mailbox cannot mint auth mail.
2. **Auth mail is a sealed channel.** Layer 2 sends only sign-in, recovery
   and security notices, from one address, with no tracking pixels, no
   click rewriting, no list headers. Inbound to layer 2 is refused at
   SMTP time (`550`), so bounces and replies cannot create backscatter or
   an oracle. Bounces go to a dedicated VERP domain so per-message
   attribution never exposes member addresses.
3. **Member mailboxes sit behind a gatekeeper ("Poortwachter").** Sending
   is off until the account is verified; the member controls an on/off
   switch and a sender allowlist; storage is zero-knowledge (server holds
   ciphertext). Private aliases are opaque (no `+tag` structure to guess
   or strip), can be toggled per alias, and use First-Sender Lock: the
   first verified sender binds the alias, later senders are refused until
   the member re-opens it. Unverified accounts are strictly inbound-only.
4. **Dispatch is reputation-isolated.** Workspace/creator bulk and
   transactional sending (layer 4) never shares IPs, DKIM selectors or
   domains with auth mail. Bring-your-own-domain is supported with dual
   DKIM (ROUT selector + owner selector), DANE/MTA-STS on receiving, a
   consent ledger as the sending precondition, and zero open/click
   tracking.
5. **`.post` is receive-only by construction.** If and when the UPU `.post`
   space becomes usable, only hard-verified members get addresses, with
   SPF `-all` and DMARC `p=reject` so any mail claiming to be from them is
   forged by definition.

## Consequences

- Five domains/zones to keep DNSSEC-, DKIM- and DMARC-clean, with report
  processing (rua) actually read, or the standard is theatre.
- The current provider path for auth mail must be replaced or constrained
  to zero rewriting before layer 2 can claim the standard; until then the
  README matrix keeps `send.rout.be` DMARC `p=none` listed as a gap.
- Member mail (layer 3) is a product with abuse, storage and legal
  obligations, not a feature flag. It launches only with the gatekeeper,
  quotas and a takedown process in place.
- BIMI (SVG Tiny PS) can be added per layer once DMARC enforcement is
  real; BIMI before enforcement is decoration and is not planned.

## Verification gates (before Accepted, and per layer before live)

- External check per layer: DNSSEC AD flag, SPF `-all`, DKIM alignment,
  DMARC `p=reject` on apex and subdomains, MTA-STS policy fetch, DANE TLSA
  validation where receiving.
- Auth-mail purity test: send sign-in mail through the production path to
  an external mailbox and diff headers/links against what the app emitted;
  any provider-added tracking host or list header fails the gate.
- Refusal test: mail to layer 2 addresses receives SMTP `550`, generates
  no auto-reply, and creates no bounce to a forged sender.
- Alias tests: `+tag` variants do not resolve, a locked alias refuses a
  second sender, a disabled alias refuses everyone, and none of these
  responses distinguish "alias exists" from "alias unknown" to outsiders.
- Scanner test: prefetching every link in an auth mail consumes nothing;
  only the explicit `POST` confirmation or the Crockford code redeems.

## Alternatives considered

- **One domain, strict DMARC.** Rejected: couples organisation, auth and
  member reputation; one abuse incident poisons sign-in mail.
- **Subdomains for everything under `rout.be`.** Rejected for layers 3-4:
  member and dispatch abuse would still sit under the identity apex and
  its `sp=reject` umbrella; separate registrable domains isolate failure.
- **Keep the transactional provider with tracking disabled by contract.**
  Rejected as end state: observed injection proves the control is the
  provider's, not ours. Acceptable only as a measured interim with the
  purity test running.
