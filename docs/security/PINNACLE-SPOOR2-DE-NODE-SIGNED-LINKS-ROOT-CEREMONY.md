# Pinnacle Spoor 2 — de-Node daemon, signed links/profiles, offline M-of-N root ceremony

Status: **roadmap + proof of concept only (2026-12-16). Nothing here is
live, wired, or deployed.** No production key, no DNS, no infra change.
Every step below that touches production needs its own explicit akkoord.
Cost so far: €0. This document extends Pinnacle pillars 1, 2 and 4
(OpenBao/HSM custody, external transparency, reproducible builds) and
builds on what already exists — it does not duplicate it:

- `src/lib/transparency/tlog.ts`: sans-I/O C2SP tlog-tiles/checkpoint/
  signed-note/cosignature engine, five allowlisted public-anchor entry
  types, anti-split-view client + witness state machines. **Not served,
  no log key, no witnesses enrolled.**
- `docs/security/TRANSPARENCY-LOG.md`, `MERKLE-WITNESS-DESIGN.md`,
  `OPENBAO-TRANSIT.md`, `ASSURANCE-GRAPH.md`, `ROUT-VERIFY.md`.
- Exit A–F rework: real-container CI proof discipline. This PoC follows
  the same rule: claims below are labelled *proven* (running test),
  *designed* (this doc), or *gap* (named, not hidden).

PoC code: `crates/rout-pinnacle-poc/` (std-only daemon core, 15 tests,
clippy `-D warnings`, `forbid(unsafe_code)`), CI:
`.github/workflows/rout-pinnacle-poc.yml` (path-filtered, not a required
check).

---

## 1. De-Node Rust daemon serving static assets with SRI manifest verification

### Why

The public surface is a TanStack Start app on Node (Nitro). Node is the
largest runtime in the stack: JIT, npm supply chain, a server process
that can reach the database. The static shell (HTML/JS/CSS/WASM/fonts)
does not need any of that. Splitting it out shrinks the blast radius:
a compromised static tier can serve *wrong bytes* only if it can also
forge the release signature or the transparency anchor — and wrong
bytes are detectable by anyone, including the browser via SRI.

### Design

```
build (CI, reproducible) ──► asset tree + manifest (canonical text)
                              │  Ed25519 release signature
                              │  + tlog anchor: release-digest entry
                              ▼
edge (Caddy/Envoy, TLS) ──► rout-static daemon (Rust, std::net)
                              │  startup: verify signature + full tree,
                              │  refuse to bind on any mismatch
                              │  per request: allowlist lookup,
                              │  re-hash before serving, fail 500
                              ▼
browser: SRI sha384 on every <script>/<link>, strict CSP
```

- **Manifest** (`rout-asset-manifest:v1`): release id + one line per
  file: path, size, `sha256:<hex>`, SRI `sha384-<base64>`. Canonical
  serialisation (sorted, LF, no free text) is the signed byte string;
  a parsed manifest must re-serialise identically or it is rejected.
  Proven in `manifest.rs` tests: roundtrip, signature tamper, same-size
  content swap, unsafe/duplicate/unsorted paths, extra/missing files,
  symlink refusal.
- **Daemon**: GET/HEAD only, manifest allowlist only (no directory
  listing, no percent-decoding, no query handling — hashed asset URLs
  need none), hardening headers, strong ETag = manifest SHA-256,
  `X-Rout-Sri`/`X-Rout-Release` for observability. Proven over a real
  TCP socket in tests, including post-startup tampering → 500, never
  tampered bytes.
- **Browser side**: the HTML shell references every asset with its SRI
  hash from the same manifest, so even a fully compromised daemon +
  edge cannot inject script into a browser that checks SRI. (CSP
  `require-sri-for` is not broadly shipped; the integrity attribute is
  the enforcement, CSP is defence in depth. Honest label: *designed*,
  the shell generator does not exist yet.)

### Threat model (static tier)

| Threat | Mitigation | Residual |
|---|---|---|
| Tampered file on disk / in image | Startup full-tree verify + per-request re-hash; extra files and symlinks refused | Attacker with write access can DoS (500s), not inject |
| Compromised daemon process | No DB credentials, no secrets, read-only rootfs, cap_drop ALL (deployment); SRI stops browser-side injection | Can serve stale-but-signed release (rollback) — countered by tlog-anchored release digest + `rout-verify` freshness check, *designed* |
| Compromised build | Reproducible build + two-builder digest comparison (pillar 4), release signature from offline-root-derived key (§3), tlog anchor before promotion | A signed-but-malicious release is *detectable*, not preventable; that is the transparency bargain, stated plainly |
| Path traversal / encoding tricks | Allowlist lookup; `%`, `?`, `#`, dot segments rejected, never normalised | — |
| Slow-loris / connection flood | Edge rate limits + timeouts; daemon PoC is sequential | **Gap**: bounded thread pool + per-connection limits are milestone D2, not in the PoC |
| TLS interception | Edge terminates TLS; daemon binds loopback/private only | Binding the daemon publicly would be a deployment bug; guard in deployment config, *designed* |

### Milestones

- **D0 (this PR)**: manifest format + daemon core + tests. *Proven.*
- **D1**: shell generator emitting SRI attributes from the manifest;
  CI gate that fails if any `<script>`/`<link>` lacks integrity.
- **D2**: bounded concurrency, connection/read limits, graceful
  shutdown, structured no-PII logging; load + slow-loris tests.
- **D3**: container image (distroless/scratch, digest-pinned, SBOM,
  Cosign), read-only rootfs, seccomp; staging soak behind the edge.
- **D4**: blue/green release promotion gated on manifest signature +
  tlog inclusion proof of the `release-digest` anchor; automatic
  rollback on integrity failure. Only after akkoord + staging proof.

## 2. Signed links/profiles with C2SP transparency anchoring

### Why

A profile at `rout.be/@handle` and its link set are only as trustworthy
as the server serving them. Signed statements flip that: the profile
key signs each version; the server becomes an untrusted courier; the
transparency log proves the version history was not rewritten,
rolled back, or split-viewed per visitor.

### Design

- **Statement**: canonical length-prefixed encoding of
  domain (`rout-profile-anchor:v1` / `rout-link-anchor:v1`, so a profile
  signature can never be replayed as a link signature), handle hash,
  content hash, sequence number (from 1), previous statement hash.
  Ed25519, strict RFC 8032 verification. Proven in `anchor.rs` tests:
  content/seq/kind tampering all fail verification.
- **Log entry**: `profile-anchor|<handle-hash>|<content-hash>|<seq>|<statement-hash>`
  — fixed fields, hex only, no free text, no profile content, no
  low-entropy user data (handles are public identifiers; the hash is
  for format uniformity, not secrecy). This extends the existing tlog
  allowlist from five to seven entry types; that engine change is a
  separate PR with its own tests, *designed* here, not smuggled in.
- **Anchoring**: RFC 6962 Merkle tree (leaf `H(0x00‖entry)`, node
  `H(0x01‖l‖r)`), inclusion proofs (RFC 9162 §2.1.3.2 verification),
  C2SP tlog-checkpoint body (origin / tree size / base64 root).
  Proven: exhaustive inclusion proofs for all tree sizes ≤ 64 with
  truncation negatives, checkpoint origin/size forgery rejected.
  Witness cosigning and anti-split-view already exist in the TS engine;
  enrolment of real witnesses is an operational decision, not code.
- **Client verification**: profile page ships statement + signature +
  inclusion proof + checkpoint; `rout-verify` (and later the browser
  enclave worker) checks signature → statement hash → inclusion →
  checkpoint → witness quorum, and distinguishes *proven* / *claimed* /
  *failed*. Rollback: a client that has seen seq N rejects seq < N for
  the same handle hash; first-seen is trust-on-first-use and labelled
  as such.
- **Key rotation / revocation**: a rotation statement signed by the old
  key (and countersigned by the new) anchored in the log; revocation
  is an anchored tombstone statement. A compromised profile key can
  sign a malicious version — the log makes it *visible and attributable*
  and bounds the window; it does not prevent it. Recovery via the
  account's passkey-bound recovery flow re-anchors a fresh key with a
  `prev_hash` pointing at the tombstone.

### Threat model (signed profiles)

| Threat | Mitigation | Residual |
|---|---|---|
| Server serves forged profile | Signature check fails; no server key can forge | Availability only |
| Server rolls back to old version | seq + prev-hash chain + anchored latest; client memory | First-visit TOFU window, labelled |
| Split-view (different history per visitor) | Witness-cosigned checkpoints, consistency proofs (existing engine) | Needs real witnesses enrolled — **gap** |
| Profile key compromise | Anchored rotation/revocation, visible window | Malicious signed version until revocation anchors |
| Log operator rewrites history | Consistency proofs + witness quorum + `rout-verify` | Detection, not prevention — stated, not hidden |
| Privacy leak via log | Hashes only, fixed fields, no content | Handle hash is linkable across versions by design (public identity) |

### Milestones

- **S0 (this PR)**: statement format, log entry, Merkle inclusion,
  checkpoint body + tests. *Proven.*
- **S1**: add `profile-anchor`/`link-anchor` to the TS tlog allowlist
  with cross-language test vectors generated from this crate.
- **S2**: persisted tlog-tiles store + static serving of
  checkpoint/tiles (the engine's `staticResources()` map), log key in
  OpenBao transit, witness enrolment decision.
- **S3**: profile/link publish flow signs statements (key custody per
  §3 tiers); public profile responses carry proof bundles.
- **S4**: `rout-verify` profile check + browser-enclave verification;
  rollback memory in clients.

## 3. Offline M-of-N hardware root of trust ceremony

### Why

Every signature above chains back to a root: release signing, log key,
OpenBao unseal, DNSSEC, attestation. If that root is a file on a server
or one person's laptop, the whole Pinnacle stack is theatre. The root
must be born offline, split across hardware holders, and reconstructible
only by a quorum, in a ceremony whose transcript is itself anchored.

### Design

- **Root seed**: 32 bytes generated inside the offline ceremony machine
  (air-gapped, live-OS from verified media, no network interfaces
  enabled, screen/keyboard only). It derives purpose-separated subkeys
  (HKDF with domain labels: release, log, attestation, OpenBao unseal
  wrapping) so no single operational key *is* the root.
- **Split**: Shamir M-of-N over GF(256) — proven in `shamir.rs`: every
  M-subset of (2,3), (3,5), (4,7), (5,5) reconstructs; M-1 cannot;
  corrupted share detected by checked reconstruction; AES FIPS-197
  field known-answer. Recommended starting point: **3-of-5** (tolerates
  2 lost holders, requires 3 colluding/compromised to abuse).
  Coefficients come from the ceremony machine's CSPRNG; the PoC takes
  them as input precisely so no RNG claim is faked.
- **Share custody** (one share per holder, never two shares in one
  place or on one device):
  1. HSM partition (PKCS#11, non-exportable wrap of the share),
  2. FIDO2 token with resident key (share sealed to the token; PIN +
     touch to unseal),
  3. second FIDO2 token, different vendor, different location,
  4. sealed tamper-evident envelope (checksummed share encoding,
     safe-deposit / notary),
  5. OpenBao Shamir-unseal share held by a second operator — only if a
     second trusted operator exists; otherwise a third location.
  Honest label: *designed*. No HSM/FIDO2 device code exists in this PoC;
  sealing formats are milestone C2.
- **Ceremony transcript**: attendees, device serials, media hashes,
  public keys derived, share x-coordinates and holder assignments,
  timestamp — signed by all attendees, hashed, and anchored as a
  transparency-log entry before any derived key is trusted. The
  transcript contains no secret material.
- **Use**: operational keys live in OpenBao transit / HSM (non-exportable,
  short-lived, rotatable). The root itself is reconstructed only for:
  initial provisioning, root rotation, disaster recovery. Each
  reconstruction is a ceremony with its own anchored transcript.
- **Recovery**: lost holder → remaining quorum reconstructs in ceremony,
  re-splits with fresh coefficients (proactive refresh: old shares
  become useless), new share issued, transcript anchored. Lost quorum
  (fewer than M) → root is gone by design; operational keys keep
  running, but root rotation becomes a public re-genesis with a new
  root and a log-anchored discontinuity statement. That is the price
  of M-of-N and it is chosen consciously.
- **Rotation**: scheduled (e.g. yearly refresh, 3-year root rollover)
  and event-driven (holder departure, suspected compromise). Rollover:
  new root signs a statement naming old root public key + new root
  public key, old root countersigns if still available, both anchored;
  verifiers follow the chain. Subkey rotation is routine and does not
  need the root.
- **Verifiable secret sharing upgrade**: Feldman commitments published
  in the transcript so each holder can verify their share without
  reconstructing. *Designed* (milestone C1); the PoC's checked combine
  catches accidents, not a malicious dealer — in a single-operator
  ceremony the dealer is Jona, and that trust assumption is stated.

### Threat model (root)

| Threat | Mitigation | Residual |
|---|---|---|
| Single holder compromised/lost | M-of-N; one share = zero information | — |
| Ceremony machine compromised | Air-gap, verified live media, no persistence, transcript hashes of media | Supply-chain trust in hardware/media; mitigated, not eliminated |
| Coercion of one person | Quorum across locations/vendors; no single person holds M | Coercion of M holders is out of scope, stated |
| Silent root use | Every reconstruction = anchored transcript; derived-key use logged in OpenBao audit + tlog anchors | A quorum acting off-transcript is detectable only via unexplained derived keys — which the log makes visible |
| Share encoding typo / decay | Checksummed encoding (C1), yearly share-verification drill without reconstruction (Feldman, C1) | Until C1: drill = test reconstruction in ceremony |
| Quantum adversary (future) | Hybrid PQ profile already designed for tlog cosignatures (PQ-HYBRID.md); root rollover path exists | Ed25519 root is not PQ-safe long-term; rollover before CRQC is the plan, labelled |

### Milestones

- **C0 (this PR)**: Shamir split/combine/checked-combine + tests. *Proven.*
- **C1**: checksummed share encoding (SLIP-0039-style), Feldman
  commitments, ceremony transcript format + anchor entry type.
- **C2**: share sealing to FIDO2 resident keys and PKCS#11 HSM wrap;
  tested against real tokens on staging hardware (needs hardware +
  akkoord, €0 until then).
- **C3**: dry-run ceremony with throwaway root, full transcript,
  recovery + refresh drill, timed and documented.
- **C4**: real genesis ceremony; derived operational keys provisioned
  into OpenBao/HSM; transcript anchored; only then do D4/S3 trust it.

## Sequencing and gates

D0/S0/C0 land together as this PoC PR (prepare-only, no merge without
akkoord). S1 and C1 are pure-code follow-ups. D1–D3 and S2 need staging
decisions. Anything touching production keys, DNS, witnesses, or live
traffic (D4, S3–S4, C3–C4) waits for its own akkoord and, where it
depends on the Swiss stack, for the Phase 5 gates. Nothing in this
spoor spends money or changes live state.

## Explicit gaps (not hidden)

1. Daemon: sequential connections, plain HTTP, no range/HTTP2/TLS —
   edge-terminated by design, concurrency is D2.
2. No SRI shell generator yet (D1); browser enforcement is designed,
   not proven.
3. tlog allowlist does not yet accept the two new entry types (S1);
   no persisted tile store, no log key, no witnesses (S2).
4. Shamir: raw shares, caller-supplied coefficients, no Feldman VSS,
   no HSM/FIDO2 sealing (C1–C2).
5. Cross-language vectors between this crate and the TS tlog engine do
   not exist yet (S1) — formats are aligned by construction and by the
   RFC 6962/9162 algorithms, not yet by shared test vectors.
