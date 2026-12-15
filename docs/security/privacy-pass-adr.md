# ADR — Privacy Pass (RFC 9576–9578) for the bot check: not now, seam kept

Status: accepted (prepare-only; sketch code hard-off, no issuer keys, no deployment).
Context date: 2026-12-13, alongside the first-party memory-hard
proof-of-work worker (`wasm/rout-pow`, `/workers/rout-pow.js`).

## Context

The auth bot check is a first-party memory-hard proof-of-work: the server
issues a signed, single-use challenge bound to origin host, action class,
egress network bucket, tier and a 300 s TTL; a dedicated same-origin
worker solves it; the server verifies with the same WASM engine and burns
the signature exactly once. No third-party script, iframe or service is
involved, and nothing about the visitor is tracked.

Privacy Pass (RFC 9576 architecture, RFC 9577 HTTP authentication scheme,
RFC 9578 issuance protocol) would let a client redeem an anonymous,
unlinkable token instead of solving work per request: an attester vouches
for the client, an issuer blind-signs tokens (VOPRF or blind RSA), and
the origin verifies redemption without learning which issuance it came
from. That is strictly better privacy than egress-bucket binding *if* the
attester/issuer separation is real.

## Decision

Do not adopt Privacy Pass now. Reasons, in order:

1. **No independent attester exists in this deployment.** ROUT would be
   attester, issuer and origin at once. RFC 9576's unlinkability rests on
   those roles not colluding; a single operator holding all three keys
   gets token plumbing without the privacy property — security theatre,
   which this codebase refuses elsewhere (no default Trusted Types
   policy, no half-true positioning).
2. **Key custody is not ready.** Blind-signing keys need the same
   treatment as other root signing material (offline/split custody,
   rotation, HSM later — the pinnacle-pillar direction). Issuing tokens
   from an env-var key would be a downgrade in custody discipline.
3. **The current check already meets the requirement.** Memory-hard work
   with adaptive tiers, origin/action/egress binding and single-use burn
   stops credential-stuffing economics without tracking; the measured
   cost is ~0.25 s of background work on a normal sign-in.
4. **Client support is not there.** Browser-native Privacy Pass /
   Private Access Tokens are platform-gated (Apple/Google attesters),
   which would reintroduce exactly the third-party dependency this
   design removed from the auth surface.

## Seam kept for later

- The challenge/proof envelope is versioned (`v: 2`,
  `algorithm: "ROUT-MH-SHA256"`); a token redemption can arrive as
  `v: 3` with a Privacy Pass token type without breaking the burn store
  (signature column already stores an opaque single-use value).
- Tier selection is signal-based (identity failures, egress velocity);
  a redeemed token would map to "tier waived", not to a new code path
  through auth.
- Revisit when either (a) an independent European attester/issuer pair
  exists that ROUT does not operate, or (b) the OpenBao/HSM key-custody
  pillar lands and blind-signing keys can be held to that standard.
  At that point implement RFC 9578 issuance with the VOPRF token type,
  keep proof-of-work as the fallback for clients without tokens, and
  never let token redemption bypass the single-use burn.

## Issuance/redemption proven in CI (still hard-off)

`crates/rout-privacy-pass` now proves the real mechanics with
throwaway keys: RFC 9578 VOPRF P-384 (`0x0001`) and blind RSA
(`0x0002`) issuance, challenge-bound redemption, forged-token
refusal without nonce burn, and atomic single-use replay burn
(exactly one of 32 concurrent reserves wins). Protocol crypto is
the `privacypass` crate, which upstream states has **not been
independently audited**; no audited Rust Privacy Pass crate was
found, and `rsa`/`pkcs1` need release-candidate pins to build.
That keeps this a CI-proven seam, not a production issuer: the
decision above stands until an independent attester/issuer (or
OpenBao/HSM custody) **and** an audited implementation exist.
`Gate::production()` refuses issuer construction, issuance and
redemption; only CI constructs `Gate::ci_proof_only()`.

## Sketch landed (still hard-off)

`src/lib/pow-wasm/privacy-pass-sketch.ts` makes the seam concrete:
the v3 envelope (origin/action/tier/expiry binding, RFC 9578 token
types 0x0001/0x0002), the RFC 9577 `PrivateToken` header shape, and
a zero-IP rule that refuses any address-derived field, so the seam
cannot regress the zero-IP property. `PRIVACY_PASS_ENABLED` is a
hard-off constant; the validators refuse everything by default and
no cryptographic verification exists yet, deliberately. The
memory-hard PoW remains the live check and the future fallback.
