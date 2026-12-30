# ADR (Draft, unnumbered): Open Sovereign Sender Attestation (OSSA)

Status: **Draft** (2026-12-30). Not accepted. No implementation, DNS, or
production change authorized. Numbering provisional pending owner.
Attribution: ROUT / Delplanche only. Builds on ADR-0002 (five-layer email)
and the ADR-000 origin matrix; where they conflict, this ADR does not
override them — it adds an attestation layer above them.

## Context

SPF (RFC 7208), DKIM (RFC 6376), DMARC (RFC 7489) and ARC (RFC 8617)
authenticate a *domain*, not a *person*. A verified ROUT handle
(`rout.be/@handle`, member mailbox on routmail.eu, dispatch identity on
routpost.eu) currently has no portable, third-party-verifiable binding to
the mail it sends: any compromised mailbox, provider rewrite, or lookalike
domain breaks the chain between "this handle" and "this message", and a
receiver has nothing to check beyond domain alignment. Conversely, naive
per-person signing (raw public keys in headers, recipient-visible key
history) creates a tracking surface: key rotation, send times and volumes
become public metadata about a natural person.

Goal: a sender attestation that (a) binds a ROUT handle to a message
cryptographically, (b) composes with — never replaces — SPF/DKIM/DMARC/ARC,
(c) is verifiable by anyone without a ROUT account or a ROUT-operated
oracle, (d) reveals nothing about recipients, volume, or other messages,
and (e) fails closed: absence or failure of attestation is never silently
upgraded to trust.

## Decision (proposed)

### 1. Identity binding

- Each handle has a long-term identity keypair registered in rout-os
  (id.rout.be pillar): Ed25519 (RFC 8032) today, ML-DSA-65 (FIPS 204)
  hybrid as the PQ migration path, mirroring the owner-signed
  link/profile direction. Private identity keys never leave the member's
  devices / key-broker boundary; mail servers never hold them.
- The binding `handle ↔ identity public key ↔ authorized sending domains`
  is a signed statement by ROUT (the registrar statement) plus a
  countersignature by the identity key (proof of possession). Handles are
  tombstoned forever (0 recycling, per rout-mail rule): a retired handle's
  attestation history can never be inherited by a new registrant.
- Key rotation and revocation are first-class signed statements with
  monotonic sequence numbers; a verifier that sees a lower sequence than
  one it has already seen must reject (rollback protection).

### 2. Per-message attestation

- The sending client (or, for dispatch, the rout-post signer under a
  scoped, expiring delegation from the handle key) emits an
  `OSSA-Attestation` header: a detached signature over a canonical digest
  binding {handle, sending domain, DKIM selector + DKIM signature value
  hash, Message-ID hash, Date bucket (hour granularity), body canonical
  hash per DKIM `bh=`}. Binding to the DKIM signature value — not just the
  domain — means a provider or forwarder cannot transplant the attestation
  onto different content, and ARC sealing by intermediaries remains
  independently checkable.
- The attestation contains **no recipient address, no subject, no body
  content, no per-message unique identifier linkable across receivers**
  beyond what DKIM already exposes. Two receivers of the same message see
  the same attestation (it is a sender statement, not a tracking token);
  there is no open/click tracking, no remote fetch required to verify,
  and verification must not phone home to ROUT.
- Delegation (routpost.eu dispatch, workspace sending): short-lived
  (≤ 24 h), scope-bound (domain, list/campaign class, rate ceiling)
  delegation certificates signed by the handle key; the dispatch signer
  cannot exceed scope, and revocation is a sequence-numbered statement
  (§1). Auth mail (send.rout.be layer) carries **no** handle attestation:
  it is machine mail, and binding it to a person would be a category error.

### 3. Domain layer stays mandatory

OSSA is additive. Every sending layer still publishes DNSSEC, SPF `-all`,
aligned DKIM, DMARC `p=reject` with aggregate reporting actually read,
MTA-STS (RFC 8461) / TLS-RPT (RFC 8460) and DANE where it receives mail,
per ADR-0002. A message with valid OSSA but failing DMARC alignment is
rejected/quarantined exactly as today; a message with valid DMARC but no
OSSA is ordinary domain-authenticated mail, displayed as such — never as
handle-verified. BIMI, where present, remains a domain-level brand signal
and must not be presented as person verification.

### 4. Transparency log

- Registrar statements, rotations, revocations and delegations (never
  messages, never recipients) are appended to an RFC 6962-style Merkle
  transparency log with C2SP checkpoint format, external witnesses, and
  inclusion/consistency proofs verifiable offline. This makes silent
  re-binding of a handle to a different key detectable by anyone, the
  same trust-elimination pattern as the release-signing log.
- Log entries contain handle, key fingerprint, sequence, timestamp bucket
  and statement hash — no e-mail addresses, no IP addresses, no send
  metadata. Witnesses see the same public entries; there is no private
  log view for ROUT that differs from the public one.
- A verifier may check inclusion proof against a witnessed checkpoint
  without contacting ROUT; stale checkpoints beyond a stated max age
  downgrade the result to "unverified", never to "verified".

### 5. Anti-spoof and abuse

- Lookalike handles/domains: attestation verifies the exact handle; UI
  must render the verified handle from the attestation, not from the
  display name or From local-part, and must flag confusable-handle
  mismatch (the classic display-name spoof becomes visible, not hidden).
- Replay: attestation is bound to DKIM signature + Message-ID hash + hour
  bucket; replay outside the bucket or onto re-signed content fails.
- Compromised mailbox without the identity key cannot mint attestation;
  compromised identity key is bounded by revocation + log visibility
  (the attacker cannot revoke-and-rebind silently).
- Rate/abuse: attestation is not a deliverability bypass. Receivers keep
  full freedom to filter; ROUT publishes revocation and abuse-contact
  statements in the same log so a receiver can act without a side channel.

### 6. Privacy

- No recipient data in headers, log, or verification path; no
  verification oracle (offline verification from header + log proof +
  DNS). ROUT learns nothing when a receiver verifies.
- Pairwise option: a handle may register per-context sub-identities
  (e.g. dispatch vs personal) unlinkable to each other by receivers,
  linked only in the member's own account view; the log records each
  sub-identity as its own statement without a public link field.
- Retention: log is append-only by design, therefore entries are minimal
  (§4) and contain no personal data beyond the public handle the member
  chose to publish; erasure requests are handled by tombstoning +
  revocation, with the historical binding remaining verifiable — stated
  plainly to members before opt-in. Attestation is opt-in per handle;
  default off until the member enables it.

## Consequences

- New client/signing surface (identity key custody on member devices) —
  the hard part is key UX and recovery, not the header format. Recovery
  must not silently rebind: recovered identity = new sequence + log entry,
  old key revoked, receivers see the transition.
- Receivers that ignore OSSA see ordinary DMARC-pass mail: no breakage,
  no flag day. Value accrues only where verifiers exist; ROUT must ship a
  reference verifier (rout-spec, 0-code spec + test vectors) before
  claiming the feature.
- Log operation is a permanent public commitment (witnesses, checkpoint
  cadence, availability); a log that stops checkpointing must cause
  verifiers to downgrade, which is an operational obligation, not a
  launch detail.

## Verification gates (negative tests first)

1. Forged attestation (wrong key, transplanted header, altered body,
   altered DKIM signature) → reject. Attestation replayed in a later
   hour bucket → reject.
2. Valid OSSA + DMARC fail → not handle-verified. Valid DMARC + absent
   OSSA → domain-verified only. Expired delegation, over-scope dispatch,
   revoked key, rolled-back sequence → reject.
3. Log: split-view attempt (two checkpoints, same size, different root)
   detected by witness consistency proof; inclusion proof for a
   non-logged binding fails; stale checkpoint downgrades.
4. Privacy: verification performed with network egress blocked except
   DNS/log mirror succeeds; header + log entry contain no recipient,
   subject, or per-receiver token (asserted by schema test).
5. Interop vectors in rout-spec: canonicalization, hybrid Ed25519 +
   ML-DSA-65 verification, ARC-sealed forwarded message still verifies
   against original DKIM binding.

## Alternatives considered

- **DKIM-only with per-handle selectors**: binds domain infrastructure,
  not the person; selector proliferation leaks send patterns; rejected.
- **S/MIME / OpenPGP per message**: real person binding, but key
  discovery, revocation transparency and receiver UX have failed at
  scale for decades; OSSA borrows the binding, adds the log and the
  DKIM composition, keeps the header minimal.
- **Provider-asserted identity (proprietary header, ROUT API lookup)**:
  creates a verification oracle and a tracking point; violates
  third-party verifiability; rejected.
- **Blockchain anchoring**: the witnessed Merkle log gives the same
  append-only guarantee without fees, finality games, or a token;
  rejected as theatre.

## Addendum 2026-12-30 (Tier-SSS Track D): wire format + negative gates

- Header `OSSA-Attestation: v=1; handle=<handle>; domain=<domain>;
  sel=<dkim-selector>; dkim=<sha256 of DKIM-Signature value, base64url>;
  mid=<sha256 of Message-ID, base64url>; bucket=<YYYY-MM-DDTHH>Z;
  bh=<DKIM bh= value>; sig=<Ed25519, base64url>` — field set is closed:
  unknown fields MUST be rejected (no extension-by-stealth tracking).
  Canonical signed bytes: the header value with `sig=` emptied, UTF-8,
  no folding. Contract: rout-spec `contracts/ossa-attestation.json` v0.1.
- Negative tests required before any implementation PR may merge:
  transplant onto re-signed content fails; replay outside hour bucket
  fails; lower sequence than seen fails; valid OSSA + failing DMARC is
  NOT upgraded; missing OSSA renders as domain-authenticated only;
  confusable handle renders the attested handle, not the display name;
  verification performs 0 network fetches (asserted, not assumed).
- routpost.eu dispatch uses scoped delegation (≤24h, list class + rate
  ceiling); routmail.eu personal mail signs on-device; auth mail
  (send.rout.be) carries no OSSA. Status remains Draft, unnumbered,
  authorizes nothing.
