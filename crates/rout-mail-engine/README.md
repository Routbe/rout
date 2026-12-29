# rout-mail-engine — ROUT MAIL zero-disk engine

ROUT / Delplanche. Isolated Draft crate; no production wiring,
production remains frozen. Nothing here opens a socket, touches
disk, or reads the environment: the caller owns IO, DNS, custody
and storage, this crate owns the byte-exact fail-closed decisions.

## What is implemented (real, tested)

| Module | Contents |
| --- | --- |
| `smtp` | Strict RFC 5321 server state machine; CRLF-only line endings (bare LF/CR and CR-CR-LF close the session — SMTP-smuggling shapes), dot-unstuffing exactly once, 512/1000-octet line caps, recipient cap, sequence/syntax strictness, chunk-boundary invariance. Synchronous zero-disk proxy core: one RAM buffer with hard cap, policy gate before upstream, 250/4xx/5xx passthrough, zeroize on every path, no spool/tempfile/queue. |
| `firewall` | Default-deny alias firewall: OPEN vs DEFAULT-DENY, `+tag` kill (beats OPEN) / allow, sender-domain pinning that only counts with DMARC alignment, alias/tag/override TTLs, allow/deny overrides, 4-tier validation (syntax → SPF/DKIM → DMARC → pinned) with per-tier token-bucket quota that only burns on allowed mail, constant-time table lookup (full-visit proof + dudect-style timing test). |
| `alias` | Reverse aliases: AES-256-GCM + independent HMAC bound to alias/sender/destination/epoch, epoch grace window, DMARC + destination checks on open, token split over local-part + wildcard subdomain labels (LDH-safe). Deterministic HMAC rewrite of Message-ID/In-Reply-To/References and MIME boundaries (threads survive), stripping Received/X-Originating-IP/X-Originating-Email/User-Agent/X-Mailer/Authentication-Results. |
| `dkim` | Dual DKIM sign/verify: RSA-2048+ (`rsa` PKCS#1 v1.5 SHA-256, <2048 refused) and Ed25519 (`ed25519-dalek`, RFC 8463), relaxed/relaxed only, byte-exact `bh=`, protected-header policy (present protected headers must be signed; From exactly once). SRS0 mint/open with HMAC + TTL. ARC (RFC 8617) seal/verify chain mechanics with instance ordering and prior-seal binding. |
| `worm` | Append-only hash-chained Merkle tombstone log: deleted aliases never recycle (no expiry path), SHA-256-only alias storage, O(log n) inclusion proofs against a pinned root, crash rebuild from fixed-size journal records (torn tail dropped + reported, corrupted middle = hard error). |
| `mime` | Strict header-block parser: bare-LF/CR rejection, no space-before-colon, folding, size caps, byte-exact round-trip. |
| `util` | SHA-256/HMAC-SHA256 (RustCrypto, length-prefixed tuple MACs), constant-time equality (`subtle`), strict Crockford base32, base64. |

## Verification

- Unit tests per module + `tests/e2e.rs` driving
  SMTP → firewall → proxy → dual-DKIM/ARC → reverse-alias reply →
  tombstone. The only test double is the scripted upstream, named
  as such; no library path pretends delivery happened.
- Kani bounded proofs (`src/kani_proofs.rs`): Crockford
  round-trip/canonicality, token-bucket invariants, constant-time
  lookup full visit, SMTP arbitrary-bytes (DATA only completes on
  exact CRLF.CRLF), MIME round-trip.
- cargo-fuzz targets: `fuzz_smtp` (whole vs byte-at-a-time
  equivalence), `fuzz_mime` (round-trip), `fuzz_reverse_alias`
  (arbitrary addresses never open), with committed seeds.
- dudect-style timing test for the firewall lookup (ignored by
  default, run explicitly in CI).

## Honest limits

- DNS key retrieval, SPF/DKIM/DMARC evaluation, and ARC cv= policy
  are caller inputs (`SenderFacts`), not done here — they need a
  resolver and clock policy. Canonicalisation/signing/verification
  mechanics are complete and offline-testable.
- DKIM is relaxed/relaxed only; simple canonicalisation is refused
  rather than half-supported.
- WORM durability (Object Lock / append-only volume) and external
  root witnessing are deployment layers; this crate produces and
  verifies the journal bytes and proofs.
- Reverse-alias nonces are caller-supplied (fresh CSPRNG per mint,
  or derived by the caller for stable per-conversation addresses).
- No socket listener, LMTP/submission client, or mailbox storage:
  that wiring is a later, separately-approved step.

## Safety

`#![forbid(unsafe_code)]`, exact-pinned dependencies with committed
`Cargo.lock`, clippy `unwrap_used`/`expect_used`/`panic` warnings
denied in CI outside tests.
