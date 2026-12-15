# rout-privacy-pass

Real Privacy Pass issuer/verifier mechanics (RFC 9576–9578),
proven in CI, **hard-off in production**.

- Type `0x0001` privately verifiable: VOPRF P-384/SHA-384
  (RFC 9497) issuance, redemption, replay refusal.
- Type `0x0002` publicly verifiable: blind RSA-2048/SHA-384/PSS
  (RFC 9474) issuance by a private-key issuer, redemption by a
  public-key-only origin verifier, replay refusal.
- Both: host-bound zero-IP `TokenChallenge` (IP literals refused),
  challenge-digest binding at redemption (wrong challenge refused
  before the nonce is touched), forged authenticator refused
  without burning the nonce, atomic reserve/commit/release
  single-use burn (exactly one of 32 concurrent reserves wins).

Protocol cryptography is the `privacypass` crate
(`=0.2.0-pre.4`, exact-pinned with a committed `Cargo.lock`);
this crate owns the ROUT policy gate and stores around it.

## Honest status — why this is not a production issuer

- Upstream states the `privacypass` implementation **has not been
  independently audited** and should not be used in production
  without professional security review. No audited Rust Privacy
  Pass crate was found; claiming otherwise would be theatre.
- `rsa`/`pkcs1` are pinned to release candidates
  (`0.10.0-rc.18` / `0.8.0-rc.4`): the `0.10.0`/`0.8.0` finals
  changed the `PrivateKeyParts`/key types and break
  `blind-rsa-signatures 0.18.0` (verified 2026-12-15). Remove the
  pins when upstream moves to the finals.
- The ADR conditions (`docs/security/privacy-pass-adr.md`) are
  unmet: no independent European attester/issuer, no
  blind-signing key custody at root-key standard. ROUT as
  attester+issuer+origin would void unlinkability.
- Therefore `PRIVACY_PASS_ENABLED = false`, `Gate::production()`
  refuses issuer construction, issuance and redemption, and
  `Gate::ci_proof_only()` exists only for throwaway-key CI tests.
  The memory-hard PoW remains the live bot check and fallback.

Enablement path: independent attester/issuer (or OpenBao/HSM
custody) **and** an audited implementation, then flip the gate in
one reviewed change with key-rotation and nonce-store persistence
(the in-memory `ReplayStore` here is the atomicity contract, not
the production store).
