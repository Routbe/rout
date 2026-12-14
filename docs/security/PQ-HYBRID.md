# Post-quantum hybrid profile (CEILING-5)

Status: **engines and configuration only — nothing here is live.** No route,
token endpoint, DNS record, deployment or key changed. Activation of each
leg is a separate decision with its own approval; this document records
what exists, what it proves, and what it deliberately does not claim.

## Hybrid TLS key exchange (X25519MLKEM768)

- Own-edge dual-stack is definitive: one edge proxy per node behind the
  per-node floating IPv4+IPv6 pair, no Octavia amphorae on the public path.
  (The OpenTofu edge module still models the Octavia shape; removing it is
  a separate infra change, not silently done here.)
- Caddy (chosen edge, `infra/edge/Caddyfile` + root self-host `Caddyfile`):
  `curves x25519mlkem768 x25519 secp256r1` pinned on public, admin and
  customer vhosts. Caddy ≥ 2.10 (Go ≥ 1.24 `crypto/tls`) negotiates the
  hybrid group; classical X25519 remains as fallback for clients without
  ML-KEM. The compose stack already pins `caddy:2.10.2-alpine`.
- Envoy variant (`infra/edge/envoy.yaml`): same profile for Envoy ≥ 1.40
  with the BoringSSL backend, `ecdh_curves: [X25519MLKEM768, X25519, P-256]`
  pinned on public, admin and both upstream clusters, TLS 1.3 minimum.
  The runtime flag `envoy.reloadable_features.pqc_default_ecdh_curves`
  must never be set false.
- Internal mTLS: edge → app/admin legs present the service-CA client
  certificate `rout_edge`, verify the upstream service-CA server
  certificate (SAN `app.app.internal` / `rout-admin.app.internal`), and pin
  `tls_curves x25519mlkem768 x25519`. Admin ingress keeps the separate
  admin-client-CA `require_and_verify` gate in front of passkeys.
  Activation gate: app/admin listeners must actually terminate TLS with
  service-CA certificates before this config is applied; plain-HTTP
  upstreams are not a fallback.
- Proof: `caddy adapt` in CI (curve count + mTLS identities), policy tests
  (`infra/tests/test_pq_edge.py`, `policy-check.py`), and a local live
  handshake against Caddy 2.10.2 where a Node/OpenSSL-3.5 client offering
  only `X25519MLKEM768` negotiated exactly that group (TLS 1.3), with
  classical X25519 still working for legacy clients. Certificates remain
  classical (ECDSA): no public CA issues ML-DSA certificates, so PQ covers
  key exchange, not authentication, on the public edge.

## Hybrid signing (Ed25519 + ML-DSA-65, both required)

One rule everywhere: a hybrid signature counts only when **both** legs
verify. Missing, duplicated, swapped or tampered legs reject the whole
object. Legacy classical-only verification exists only as explicitly named
functions (`verifyLegacyEd25519Jws`, tlog `verifyCheckpoint`) whose results
report `pq: false`; no hybrid verifier falls back to them.

- Tokens (`src/lib/crypto/hybrid-jws.ts`): JWS General JSON Serialization
  with exactly two signatures — `EdDSA` and `ML-DSA-65` (RFC 9964, empty
  context) — both carrying `crit: ["rout_hybrid"]`, so a verifier that does
  not understand the hybrid requirement must reject rather than accept one
  leg. Compact single-signature form is refused. JWKS publication form is
  OKP + AKP under one kid. **Not wired** into OAuth/OIDC issuance: those
  keep ES256 (FAPI profile) and the JWKS readiness metadata still reports
  `hybrid_signing_enabled: false` until keys are published and discovery
  updated under a separate approval.
- C2SP checkpoints (`src/lib/transparency/tlog-pq.ts`): standard ML-DSA-44
  cosignatures (signed-note type `0x06`, `CosignedSubtree` struct) for
  witness interoperability, plus the ROUT hybrid profile — Ed25519 log
  signature **and** ML-DSA-65 cosignature quorum. C2SP assigns no type byte
  to ML-DSA-65, so the ROUT cosignature uses the signed-note `0xff` escape
  hatch with the identifier `rout.tlog.ml-dsa-65-cosignature/v1`; unknown
  verifiers ignore the line, ROUT hybrid verifiers reject its absence.
  Extension lines are refused (PQ cosignatures do not cover them).
- PAdES-LTA (`src/lib/sign/pades/hybrid-lta.ts`): detached CMS with exactly
  two SignerInfos (Ed25519 + ML-DSA-65) over the same ByteRange digest,
  each with a signature-time-stamp unsigned attribute (B-T), plus document
  timestamp verification (B-LTA archive stamp). Signer certificates are
  pinned by SPKI fingerprint. This is the cryptographic profile engine
  only: it does **not** make ROUT Sign PAdES/qualified — QTSP adapter, DSS
  validation data and PDF incremental plumbing remain separate work
  (`src/lib/sign/AGENTS.md`).

## RFC 3161 timestamps + RFC 4998 evidence records

- `src/lib/evidence/rfc3161.ts`: TimeStampReq builder, https-only client
  (no redirects, size cap, verify-before-return; server callers inject the
  pinned egress guard), and a fail-closed CMS/TSTInfo verifier. Trust is a
  pinned TSA SPKI SHA-256 fingerprint; the token must embed that key, bind
  imprint/nonce/policy, and carry a valid CMS signature (Ed25519, ML-DSA-65,
  ECDSA, RSA PKCS#1/PSS). Chain building, revocation and qualified-TSA
  status are not claimed.
- `src/lib/evidence/ers.ts`: RFC 4998 DER EvidenceRecord with reduced hash
  trees, timestamp renewal (same chain, hash of previous token) and
  hash-tree renewal (new chain, `H(sorted(H(data), H(previous sequence)))`
  under the new algorithm). Every embedded token is verified against the
  pinned TSA keys; genTimes must be non-decreasing. `cryptoInfos` /
  `encryptionInfo` and archive-timestamp attributes are refused, not
  skipped, until a profile decision covers them.

## Library availability (honest)

- `@noble/post-quantum@0.8.0` was already a locked dependency (ML-DSA-44/65,
  ML-KEM). It is auditable and ACVP-tested but **self-audited, not
  independently audited**, and JS implementations cannot promise
  side-channel resistance. That is acceptable for verification and for
  signing with caller-held seeds in this inert profile; production signing
  custody (OpenBao/HSM) is the activation decision, as with the existing
  hybrid signer.
- No new dependency was added. WebCrypto covers RSA verification; ECDSA
  uses the already-locked `@noble/curves`.
- Envoy ≥ 1.40 / Caddy ≥ 2.10 are the floors for X25519MLKEM768; older
  binaries must fail the adapt/policy gates rather than negotiate silently
  classical-only. ML-DSA in X.509/CMS uses the RFC 9881 OIDs
  (`2.16.840.1.101.3.4.3.18` for ML-DSA-65, parameters absent).

## Known gaps

- OIDC/OAuth token issuance, checkpoint serving/witness enrolment, TSA
  selection (QTSP), and PAdES PDF plumbing are not wired; each needs its
  own approval and key-custody decision.
- App/admin internal TLS listeners do not exist yet; the edge config is the
  target state and must not be applied before they do.
- The OpenTofu edge module still contains the Octavia shape; own-edge is
  the decision, removal is follow-up infra work.
- Hybrid token size: an ML-DSA-65 signature is 3309 bytes (≈4.4 KB
  base64url) — header/cookie budgets must be checked before any token
  surface adopts the profile.

## Supply-chain gates (recorded 2026-12-14, Jona)

- **Exact digests for the target architecture.** The Swiss nodes run
  `linux/amd64`; `infra/supply-chain/images.lock.json` locks every
  third-party image by index digest *and* linux/amd64 platform digest
  (caddy, postgres, valkey, bun bases) plus the linux/amd64 binary
  digests for cosign/caddy/opentofu/tflint. Compose pins the same
  digests with `platform: linux/amd64`; a digest for another
  architecture is a policy failure, not a fallback. CI re-resolves the
  locked references and fails on any mismatch.
- **Mirrored registry + Cosign + SBOM is a hard gate.** The containers
  workflow builds only `linux/amd64`, generates the CycloneDX SBOM per
  image, and Cosign-signs (keyless, checksum-pinned cosign 3.1.6) and
  verifies the SBOM + image-digest payload; missing or mismatched
  signature/SBOM/digest fails the workflow — no warning-only path.
  Production nodes pull only from the mirrored registry, only by
  digest, only after `infra/scripts/verify-release-images.sh` verifies
  the Cosign signature and CycloneDX attestation; the gate fails closed
  while `ROUT_MIRRORED_REGISTRY` is unset (no mirror hostname is baked
  in before the registry exists).
- **OpenTofu pre-apply gate.** Wherever infra is touched, the infra
  workflow is the mandatory pre-apply gate: `tofu fmt -check`,
  `tofu validate`, provider schema resolution
  (`tofu providers schema -json`, both providers non-empty), mock-provider
  `tofu test`, `tflint` (warning = failure) and fail-closed `checkov`
  must all pass before any apply is considered.
