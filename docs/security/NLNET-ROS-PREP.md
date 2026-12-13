# NLnet / NGI Zero grant summary + Radically Open Security audit prep

Status: **preparation summary only (2026-12-13 nightshift). Nothing
submitted, nobody contacted.** Pinnacle pillar 6: after the hardening
wave, prepare NLnet/NGI Zero grant content and a Radically Open
Security (ROS) audit. Dates/amounts below were checked against public
sources on 2026-12-13 and must be re-verified on nlnet.nl before any
submission; treat third-party summaries as leads, not authority.

## NLnet / NGI Zero — the shape of the opportunity

- NLnet runs back-to-back open calls with deadlines on the 3rd of
  every odd month; the current round closes **3 January 2027, 12:00
  CET**. Thematic funds open in this round include Restack (scalable
  open internet stack) and CodeSupply (software supply-chain
  security), plus the general open call. ROUT's sovereign identity
  core fits Restack/general best; supply-chain work (SLSA/SBOM/
  reproducible builds) fits CodeSupply.
- First grants are **EUR 5,000–50,000**, no co-financing required;
  scale-up is possible after a completed project (per-proposal cap
  EUR 150,000, lifetime cap EUR 500,000 per third party in NGI Zero
  Commons terms). Anyone can apply — individuals, collectives
  without legal entity, foundations, companies — with a European
  dimension requirement for NGI Zero funds (>= 60% of funds to team
  members in Horizon Europe countries; ROUT is Belgian/EU, so this
  is naturally satisfied).
- Everything funded must be published under free/open licences. That
  is the sharpest scoping question for ROUT: fund a clearly open,
  reusable component (e.g. the pure-Rust crypto/protocol core
  `rout-core`, the compliance gate, the Merkle witness verifier,
  OIDC/FAPI conformance work), not the hosted product as such. The
  licence choice per component is Jona's decision and belongs in the
  proposal, not after it.
- The form is short and in English: project summary, requested
  amount with budget breakdown, comparison with existing efforts,
  technical challenges, ecosystem, team background. Generative-AI use
  must be disclosed and AI-generated proposal text is restricted —
  **the proposal must be written by Jona in his own words**; Muse
  can prepare facts, structure and evidence, not the submission text.
- Fit narrative (facts, for Jona to write from): sovereign European
  digital identity, passkeys-only, OIDC provider, EU infrastructure
  (Infomaniak Geneva, Phase 5), open standards (OIDC/FAPI 2.0,
  SD-JWT VC/OpenID4VP toward eIDAS 2.0), audit-grade engineering
  (hash-chained audit log, SECURITY DEFINER hardening, strict
  CSP/Trusted Types, reproducible WASM, TLA+ models). Milestones
  should be the already-planned pinnacle items with dates, so the
  grant funds the roadmap instead of inventing a parallel one.
- Practical prep list: pick fund + component + licence; 2-page scope
  with milestone budget inside EUR 5k–50k; public repo/README state
  that matches the claims; team/European-dimension statement; AI-use
  disclosure wording; submit well before 3 Jan 2027 12:00 CET
  (portal validation of the e-mail address takes a round-trip).

## Radically Open Security — audit preparation

ROS is the audit house NLnet commonly pairs with NGI Zero grants
(security audits of funded open-source projects, reports published
openly). Whether via NLnet or commissioned directly, preparation is
the same; nothing here assumes an engagement exists.

### Scope candidates (ranked by risk, for Jona to cut)

1. Identity core: passkey/WebAuthn flows, OIDC provider (incl. FAPI
   2.0 surface from 6B), session/revocation, /tour takeover paths.
2. Database boundary: SECURITY DEFINER inventory and caller checks,
   RLS, role split (rout_app/rout_system/rout_auth), audit hash
   chain v2 + checkpoints.
3. Vault/crypto: RVE1 envelopes, KEK custody, recovery ceremony
   (threshold-2), OPAQUE direction, browser crypto-enclave worker.
4. Edge/browser: CSP/Trusted Types/COOP/COEP, Fetch Metadata,
   __Host- cookies, custom-domain on-demand TLS + tls-allow.
5. Supply chain: pinned Actions, SLSA/SBOM/Cosign, reproducible
   builds, dependency policy.

### Evidence pack to assemble before any kickoff

- Architecture + threat model docs (this folder), HANDOVER
  invariants, definer inventory, compliance-gate output (current +
  pinnacle gap list), Merkle witness design, Phase 5 infra design.
- Reproducible test evidence: CI history, formal models (TLA+
  recovery/DANE), fuzz targets, conformance-suite results when 6B
  lands. Auditors price uncertainty; every claim with a test or a
  report attached is cheaper than a claim alone.
- Known-gaps list stated upfront (COEP report-only on public pages,
  unsigned security.txt, no AAAA yet, CAA unpinned, PQ unproven on
  the current edge). ROS publishes findings; a self-declared gap list
  reads as engineering maturity, a discovered one reads as concealment.
- Access plan: read-only repo + staging environment, no production
  secrets, no production data; coordinated-disclosure contact via
  security.txt (sign it before the audit, with the Encryption field).
- Fix-and-retest budget: reserve time/money for remediation and a
  retest round; an audit without a remediation window is a press
  release, not a security improvement.

### Sequencing

Hardening wave first (current PR queue), compliance gate green on
`current` continuously, pinnacle gaps shrinking on staging; NLnet
submission by 3 Jan 2027 if Jona chooses; ROS audit scoped once the
funded component and its licence are fixed, so the audit covers the
code the public can actually inspect.
