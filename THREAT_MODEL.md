# Threat model

Status: living document, last reviewed 2026-12-25. It states what ROUT
defends against, what it does not, and where the proof lives. A control is
only listed as live when it can be verified from outside or from CI; planned
controls are marked as such. See the verification matrix in
[`README.md`](README.md#proof-first-security--verification-matrix).

## Assets

1. Member identities: passkey credentials, sessions, pairwise OIDC subjects.
2. Sealed personal data: vault envelopes, encrypted ledger, sealed booking
   and inquiry payloads. The server stores ciphertext for these.
3. Signing material: OIDC signing keys (sealed under a KEK), audit-log
   signing keys, wallet-pass certificates.
4. The audit trail: hash-chained `audit_logs` with signed checkpoints.
5. Availability and integrity of `rout.be` DNS and mail authentication
   (DNSSEC, SPF, DKIM, DMARC).

## Actors

- **Network attacker** between browser and edge, or between services.
- **Malicious member**: a valid account attacking other members or admins.
- **Malicious relying party**: an OAuth client trying to correlate or
  over-collect member data.
- **Compromised dependency or build step** (supply chain).
- **Compromised application server**: code execution in the web runtime.
- **Compromised database credential**: the runtime login, not the owner.
- **Insider with mailbox or provider access** (mail, DNS, object storage).

Out of scope: a compromised member device/browser, physical coercion, and
volumetric denial of service. See [`SECURITY.md`](SECURITY.md).

## Boundaries and controls

### Browser <-> edge

- TLS at the own Caddy edge; HSTS; strict CSP with Trusted Types
  (`trusted-types rout-worker` is the only policy name live).
- Passkeys (WebAuthn, user verification) are the primary factor. E-mail
  sign-in is scanner-proof by design: the mailed link never consumes the
  token on `GET`/`HEAD`; confirmation is a `POST`, bound to the requesting
  browser, with an 8-character Crockford code for cross-device sign-in.
  Mail scanners that prefetch links therefore cannot burn or redeem tokens.
- Keys for E2EE, vault and ledger operations never enter the UI thread;
  they run in the crypto-enclave worker, which zeroes secret buffers after
  each operation (enforced by tests).

Residual risk: web-delivered encryption trusts the code the server ships on
each visit. A fully compromised server can serve malicious JS to a targeted
member. This is the known limit of the current model, not a solved problem.

### Application <-> database

- The runtime login holds only the `rout_app` role: `NOBYPASSRLS`, no owner
  membership. The transport refuses to run as owner/superuser/BYPASSRLS.
- Row-level security on every table, with transaction-local
  `rout.current_user_id` / `rout.workspace_id` context. A stolen runtime
  credential still faces RLS; it does not get table-owner access.
- Migrations run only by a human with a separate owner credential, never
  from build or deploy. Migration files are immutable once applied.
- Tokens (session, recovery, booking, API) are stored as hashes only.

Residual risk: RLS is only as complete as its policies. The Z3 verification
(`bun run verify:rls`) covers the modelled obligations; unique-key oracles
and anything outside the model remain open and are named in the README.

### Identity core <-> relying parties

- OIDC subjects are pairwise per client by default, so clients cannot
  correlate a member across apps by subject identifier.
- Signing keys are sealed under a KEK and published via JWKS; rotation is
  add-new, publish, retire-old.
- Social providers only link identities; they can never sign a member in.

Residual risk: FAPI 2 conformance is not certified. The profile work is
tracked in `docs/security/FAPI2-GAP-ANALYSIS.md`; do not read "OIDC
provider" as "FAPI 2 certified".

### Audit trail

- `audit_logs` is hash-chained with a head lock; checkpoints are signed on
  a schedule and an outbox relays them idempotently.
- Ed25519 checkpoint signing: the **delivery path** for the signer key
  shipped in production generation 57 (#332/#333, `rout_overlay_audit`).
  The signer itself is **not provisioned yet**: it waits for an offline key
  ceremony. Until then checkpoints rely on the existing HMAC signing, and
  no document may claim live Ed25519 audit signatures.

### DNS and mail

- `rout.be` is DNSSEC-signed (algorithm 13, DS published at the parent,
  validating resolvers return AD). See the README matrix for the check.
- DMARC at the apex is `p=reject; sp=reject; pct=100`. The transactional
  subdomain `send.rout.be` still publishes `p=none` and both domains use
  SPF `~all` (softfail), not `-all`. These are known gaps, listed as such
  in the matrix, and addressed by the draft five-layer email ADR.
- Provider-side mail rewriting (click tracking, injected
  `List-Unsubscribe`) is treated as a defect class for auth mail: auth mail
  must reach the inbox byte-identical in its links. The long-term fix is an
  own mail relay with zero provider credentials in the app; that is design,
  not live.

### Supply chain and deployment

- Production runs on own EU infrastructure (Infomaniak Public Cloud,
  Geneva) behind an own hardened edge; images are digest-pinned, mirrored,
  and verified with Cosign + SBOM before a node pulls them.
- CI actions are pinned to full commit SHAs; dependencies install with
  `--frozen-lockfile --ignore-scripts`.
- Each production change is its own generation with a rollback pin; a red
  gate stops the sequence. Secrets are delivered through a sealed overlay,
  never through git, and custody copies are age-encrypted to two
  recipients (the node and the owner's offline key).

Residual risk: a single production node is a single point of failure for
availability. High availability is designed, not live. Backups are proven
by restore drills (snapshot + encrypted dump outside the database
provider), not by backup-job success messages.

## Explicit non-goals (today)

- No external security audit has been performed. Internal verification
  evidence is named per claim; it is not an audit opinion.
- No claim of post-quantum security for live traffic. PQ components
  (ML-KEM-1024 hybrid sealing for bookings, ratchet experiments) are scoped
  to the features that use them and named as such.
- No anonymity against a global passive adversary; cookieless analytics and
  zero-IP logging reduce data, they do not make members untraceable.

## Review triggers

Revisit this document when any of these change: the Ed25519 signer is
provisioned, the hard-split trust zones (ADR-0001) are accepted, the
five-layer email architecture (ADR-0002) is accepted, the database leaves
its current provider, or an external audit is commissioned.
