# cargo-vet audit-debt reduction plan (Apex wave3)

State after wave6: **97 exemptions** (wave5: 101, wave4: 121,
wave3: 138), **45 audits** (wave5: 41), 86 distinct crates still exempted in
`crates/rout-crypto-core/supply-chain/`. `cargo vet check
--locked` must stay green; the ratchet
(`infra/apex-wave3/supply/check.py`) fails if exemptions grow
past 97, audits drop below 45, or an audited crate version
reappears as an exemption. Exemptions are unaudited debt,
never approval.

Wave4 batches (17): the small RustCrypto trait crates from
queue item 1 — aead 0.6.1, base16ct 0.2.0+1.0.0, block-buffer
0.10.4+0.12.2, cipher 0.5.2, const-oid 0.9.6+0.10.3,
crypto-common 0.1.7+0.2.2, ctutils 0.4.9, digest
0.10.7+0.11.3, generic-array 0.14.7+1.4.5, hybrid-array
0.4.16, inout 0.2.6. Queue item 1 trait layer is done; next
are the direct crypto deps themselves (zeroize, sha2, sha3,
ed25519-dalek, …).

## First audits (this PR, method in audits.toml notes)

| Crate | Version | Why first | Unsafe surface |
|---|---|---|---|
| cfg-if | 1.0.5 | everywhere, tiny | none |
| subtle | 2.6.1 | direct crypto dep (ct_eq) | 2 blocks, read |
| byteorder | 1.5.1 | parsing primitive | same-size reinterprets |
| base64ct | 1.8.3 | token/JWK encoding | scoped allows in encoding.rs |

Method: `.crate` sha256 == Cargo.lock checksum, full `src/`
read, build.rs/proc-macro/net/fs surface, every `unsafe`
block in context. Criteria: built-in `safe-to-deploy` only;
no custom criteria until Jona decides the audit bar (open
decision from wave2, still open).

## Reduction queue (priority order, one PR per batch)

1. **Direct crypto deps** (production path): zeroize,
   sha2, sha3, ed25519-dalek, aes-gcm-siv, aes-gcm,
   chacha20poly1305, fips204, p256, ml-kem, ml-dsa,
   x25519-dalek, cms, x509-cert, der, opaque-ke, argon2,
   blake3. Largest first is wrong: audit the small
   RustCrypto trait crates they share first (digest,
   crypto-common, block-buffer, cipher, aead, const-oid,
   base16ct, generic-array/hybrid-array) so the big-crate
   audits shrink to their own code.
2. **Build-time execution** (supply-chain blast radius):
   cc, proc-macro2, quote, syn (x2 versions) done in wave5/6
   (quote wave5; cc/proc-macro2/syn x2 wave6, systematic
   unsafe/effect-site audit, see audits.toml notes); remaining
   zerocopy-derive,
   zeroize_derive, der_derive, curve25519-dalek-derive,
   thiserror-impl, serde_derive, displaydoc, rustversion.
   A compromised proc-macro/build.rs runs at build time with
   full host access; these outrank runtime leaf crates.
3. **Entropy/platform**: getrandom, rand, rand_core (x2),
   rand_chacha, cpufeatures (x2), libc, core_detect, cpubits.
4. **Math/curve internals**: crypto-bigint (x2),
   elliptic-curve (x2), ff/group (x2), fiat-crypto,
   curve25519-dalek, primefield/primeorder, sec1/spki/
   pkcs8/signature (x2 each), ecdsa, rfc6979, hmac (x2),
   hkdf, keccak (x2), blake2, chacha20, ctr, ghash,
   poly1305, universal-hash, aead/aes.
5. **Remainder**: everything else in config.toml, smallest
   first; duplicate-version exemptions (sha3 x3, ~20 crates
   x2) are a version-unification target before auditing both.

## Rules

- One batch = one PR, audits.toml notes carry checksum +
  unsafe/build surface, matching exemptions deleted in the
  same PR, ratchet baseline lowered in the same PR.
- Version bump of an audited crate = new audit (delta audit
  `version = "a -> b"` only if the diff was actually read).
- Importing third-party audit sets (e.g. Mozilla/Google
  cargo-vet imports) is a Jona decision: it would cut debt
  fast but imports someone else's bar. Not done here.
- Other lockfiles (rout-privacy-pass, parser-sandbox,
  rout-verify, wasm crates) have baseline ratchets from
  wave2 but no cargo-vet store yet; same queue applies,
  rout-crypto-core first because it is the live crypto path.

## GAP

- 97/142 exemptions remain. Direct hash/KDF/trait deps are
  audited; no big primitive (dalek/fips204/ml-kem/opaque-ke/
  p256/cms/x509-cert/der) is audited yet.
- Audits are agent-performed with the method above, not an
  external human audit; `who` says so in audits.toml.
