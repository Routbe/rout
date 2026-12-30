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

## Deepening 2: authentication + transport + OpenPGP (Draft)

Sans-IO, `#![forbid(unsafe_code)]`, caller owns DNS/IO/entropy:

- `spf` — RFC 7208 evaluator: 10 DNS-mechanism and 2 void-lookup
  hard limits, include/redirect loop detection (visited stack +
  record cap), macro expansion with transformers/delimiters and
  the 255-octet cap, a/mx/ptr/exists/include/redirect, dual CIDR.
- `dkim_verify` — RFC 6376/8463 verification for all four
  canonicalisation pairs, RSA-2048+ and Ed25519, DNS TXT key
  parsing (SPKI/PKCS#1, revoked/testing/granularity handling),
  `l=` always rejected, duplicate singleton/critical headers
  rejected, duplicate tags rejected.
- `dmarc` — RFC 7489 record parsing, organisational-domain
  alignment (caller-supplied public-suffix set), p/sp/pct
  application, ROUT linked pinning and reverse-alias binding.
- `arc_chain` — RFC 8617 validation/sealing from raw headers:
  1..50 continuous sets, cv rules, full §5.1.1 seal scope,
  §5.1.2 cv=fail scope, oldest-pass. Note: the first-generation
  `dkim::arc_seal` sealed only prior seals for i>1; corrected to
  RFC scope in this change.
- `transport` — DANE TLSA only 3 1 1 / 2 1 1 (SPKI SHA-256),
  MTA-STS policy + TXT parsing, one-label wildcard MX matching.
- `openpgp` — RFC 9580 in-RAM: SKESK v6 (Argon2id or
  iterated-SHA256 S2K), PKESK v6 X25519 + AES-128 key wrap,
  SEIPD v2 AES-256-GCM chunked, literal packet, armor without
  CRC24, zeroizing buffers, caller-supplied per-message entropy.
  No signatures/key packets/compression/OCB/EAX. Interop with a
  named external "PrivacyShield" product was not establishable
  from this environment (no identifiable/accessible
  implementation); claims are RFC packet-level only.
- `header_protection` — RFC 9788 hp="cipher" construction with
  HP-Outer receipts and receiver-side exposure classification
  (intent vs observed envelope kept separate).

Kani adds TLSA-parameter, MX-wildcard and OpenPGP packet-length
harnesses; cargo-fuzz adds `fuzz_spf`, `fuzz_dkim`, `fuzz_arc`,
`fuzz_mta_sts`.
