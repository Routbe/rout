# rout-id-proto — login-broker skeleton (ADR-15)

Track G prototype, F0-safe: nothing here is wired into production,
no socket is opened, the rpId/issuer stay `rout.be`, and there is
no `serve` command. Pure Rust, `#![forbid(unsafe_code)]`, zero
dependencies.

## What is real here

- **Contract types + wire codec** against the Track E protobuf
  contracts in `contracts/rout-id/v1/` (`rout_id.proto`,
  `admin_envelope.proto`, copied verbatim from the Track E draft
  of 2026-12-20; canonical location is still a decision, see
  below). A test parses the `.proto` text and pins every field
  number the Rust codec uses, so contract and code cannot drift
  silently. The hand-rolled proto3 wire codec (varint +
  length-delimited) rejects unknown fields, wrong wire types,
  duplicate singular fields, truncated/overlong varints, invalid
  UTF-8, unknown enum values and oversized messages — all
  fail-closed, all covered by negative tests.
- **Broker state machine** (in-memory): single-use ceremonies
  (a finish attempt consumes, success or failure), expiry,
  idempotency keys (same key + same payload replays the grant;
  same key + different payload is refused), email-code attempt
  cap, TOTP hard lockout per subject with no source-address input,
  audience/scope-validated capabilities with TTL cap, step-up
  bound to the canonical action label, session revoke, and admin
  envelope verification (bounded window, single-use nonce,
  signature over SHA-256 of the encoded envelope). Time is an
  explicit `now_unix` parameter everywhere, so
  `tools/dst-sim` can drive this machine deterministically.
- **Mockable `CryptoProvider`**: randomness, assertion
  verification, admin-signature verification, code hashing and
  TOTP verification all go through the trait; any provider error
  maps to a denied enum, never a grant, never a panic. The only
  implementation in this crate is `TestOnlyCryptoProvider`, a
  deterministic, keyless test double that is forgeable by anyone
  who has read the file. It exists to prove broker logic without
  real credentials and must never be reachable from a production
  binary.
- **Minimal-JS server templates** for WebAuthn, FedCM, Digital
  Credentials and admin confirmation. Honest constraint:
  zero-JS is not achievable for these ceremonies — all three
  credential APIs are JavaScript-only. The floor implemented
  here is server-rendered HTML plus one small first-party inline
  module script per ceremony (`assets/*.js`, `node --check` in
  CI), no framework, no third-party code, no inline handlers,
  strict nonce CSP without `unsafe-inline`/`unsafe-eval`,
  HTML-escaped interpolation, and a `<noscript>` that says what
  cannot happen. The admin page renders the canonical text,
  target and target state version from the envelope itself, so
  what the admin reads is what the signature covers; expired
  envelopes do not render.
- **Declarative Landlock/seccomp profile** (`src/sandbox.rs`):
  validated in code (writable paths only under
  `/var/lib/rout-id` and `/run/rout-id`, no writable+executable,
  dangerous syscalls rejected, empty allowlist rejected, weakened
  systemd flags rejected) and rendered as a systemd unit fragment.

## What is not here (gates, in order)

1. No HTTP server, no database, no mail delivery. Broker state is
   in-memory; nonce consumption + audit append atomicity needs
   the database.
2. No real WebAuthn/FedCM/Digital-Credentials verification and no
   real key custody. Production `CryptoProvider` (vetted WebAuthn
   verification, OpenBao/HSM-backed keys, OS randomness) is a
   separate approved step. FedCM additionally needs the
   `/.well-known/web-identity` + config endpoints; Digital
   Credentials is experimental and wallet-dependent.
3. The sandbox profile is described and rendered, **not applied**.
   Applying Landlock/seccomp needs raw syscalls or a vetted crate
   (conflicts with forbid-unsafe + zero-deps here), so it lands
   via systemd/launcher and must be proven in staging by
   attempting the denied writes/syscalls. The seccomp allowlist
   must be validated against the real binary (audit/strace)
   before it is trusted.
4. Contracts are not yet machine-validated with protoc/buf (not
   available in the authoring environment). First implementation
   PR adds buf lint + breaking-change check in CI and replaces
   the hand-rolled codec with generated code; the negative tests
   here become its corpus. Canonical contract location
   (here vs a top-level `contracts/`) is an open decision —
   this copy exists so the skeleton is self-contained and
   drift-checked.
5. Licence, repo placement (`services/` vs a future rout-core
   workspace) and the ADR-15 strangler gates (through-Caddy
   proof, rpId irreversibility) remain Jona decisions. Nothing
   here pre-empts them.

## Run it

```sh
cargo test --release
cargo run --release -- self-check
cargo run --release -- render webauthn   # CSP goes to stderr
cargo run --release -- sandbox
```
