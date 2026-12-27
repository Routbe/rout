# kr2 suite s1 wire format — AES-256-GCM-SIV + CMT-4 committing tag

Status: Draft (PR #345). No caller migration, no env change, no
activation. Gate-off writes remain byte-identical legacy format.

**Production rule (hard): kr2 s1 sealing AND opening only via
the Rust Key-Broker (`crates/rout-key-broker`, PR #347 stacked
on this PR) with hardware AES, never pure-JS AES in V8.**
`@noble/ciphers` AES is table-based — no AES-NI, no
constant-time guarantee against a co-located cache-timing
attacker — so the TypeScript APIs route every s1 seal/open
through the typed broker RPC (below) and throw fail-closed when
no broker is configured; there is no pure-JS s1 decrypt fallback
and rollback readability of s1 rows goes through the broker
open op. `ROUT_KEYRING_KR2_SEALING=1` alone must therefore never
be set in production: activation is one generation carrying the
gate, `ROUT_KEY_BROKER_KR2_SOCKET` + `ROUT_KEY_BROKER_EPOCH`,
and the matching broker provisioning slot, on its own GO. The
TS deterministic core (`kr2S1SealDeterministicConformanceOnly`)
is conformance-only with synthetic material. The broker refuses
seal/open unless `aes::hardware_accelerated()` (AES-NI/VAES or
ARMv8 AES); its constant-time software fallback is never used
for kr2. Derived keys are `Zeroizing`, the AES key
schedule/subkeys zeroize on drop, and long-lived material lives
in the broker's mlock'ed, dumpable=0/coredump_filter=0 key page.
In broker-only mode (no env material) 0 raw key bytes enter V8
on the s1 path; during the migration window env material may
still serve the legacy/pre-s1 open-only paths and the pepper
hash, and removing it is gated on a completed rewrap batch plus
a broker pepper op (not in this PR — named gap).

Golden vectors: `src/lib/crypto/keyring-vectors.json` (synthetic
material only, generated with an independent Python implementation —
`cryptography` AESGCMSIV + HKDF-SHA256 — and reproduced byte-exact
by the TypeScript test **and** by the Rust broker test from a
byte-identical copy at `crates/rout-key-broker/ci/keyring-vectors.json`;
SHA-256 of both copies:
`cbf926760b820d0b9113f308c1378d897ed993e22e4e0e8a0db4e941a6fec671`,
asserted in Rust). Rust ↔ Python ↔ TypeScript are bit-identical
on all 5 vectors (AAD, framed plaintext, base ciphertext,
commitment, wire ciphertext, iv). This document is the
language-independent spec any other port must match.

## Why this construction

Two orthogonal gaps in plain AES-256-GCM (the pre-s1 kr2 suite):

1. **Nonce misuse is catastrophic** in GCM: one repeated
   (key, nonce) pair leaks plaintext XOR and the GHASH key.
2. **GCM is not key-committing**: one ciphertext can be made to
   decrypt validly under two different keys (invisible
   salamanders / partitioning oracles). The same holds for
   AES-GCM-SIV and XChaCha20-Poly1305 on their own — neither is
   key-committing, and XChaCha is not nonce-misuse resistant
   either (a 24-byte random nonce only makes reuse unlikely).

Suite s1 therefore composes:

- **Base AEAD: AES-256-GCM-SIV** (RFC 8452), 12-byte nonce,
  16-byte tag. Nonce-misuse resistant (MRAE): a repeated nonce
  leaks only whether the full (nonce, AAD, plaintext) tuple was
  identical — never keystream XOR, never the authentication key.
- **Committing tag (CTX family, AE-then-hash form):**
  `T* = SHA-256("rout-kr2-s1-commit" || lp(K) || lp(nonce) ||
  lp(AAD) || lp(base_ciphertext))`, 32 bytes, appended to the base
  ciphertext and verified in constant time **before** the base
  AEAD runs. Literal CTX (Chan–Rogaway) replaces the AEAD tag
  with `H(K, N, A, T)`; that requires a tag-based AE and does not
  compose with SIV, whose tag is the synthetic IV. Hashing the
  whole base output instead keeps the black-box MRAE base intact
  (the AEtH shape of Chen–Karadžić).

**CMT-4 argument** (commitment to key, nonce, AAD and plaintext,
Bellare–Hoang): two distinct input tuples producing the same wire
output either differ in `(K, nonce, AAD)` while sharing the base
ciphertext and `T*` — a SHA-256 collision on distinct
length-prefixed inputs — or share `(K, nonce, AAD)` with different
plaintexts mapping to one base ciphertext, which GCM-SIV
encryption injectivity rules out. Commitment strength is thus
bounded by SHA-256 collision resistance (~128-bit birthday) and
the 128-bit base tag.

## Encoding rules

- `lp(x)` = 4-byte big-endian length of `x` || `x`. Every
  variable-length field in every s1 encoding is length-prefixed;
  there are no separator joins.
- All strings are UTF-8. Base64 is standard alphabet with padding,
  canonical (re-encoding the decoded bytes must reproduce the
  string exactly, or the value is refused).
- Wire value: `ciphertext = "kr2." || kid || ".s1." ||
  base64(base_ciphertext || T*)`, `iv = base64(nonce)` with
  exactly 12 nonce bytes. (`iv` keeps its column name; for s1 it
  is the GCM-SIV nonce.) Minimum body is 48 bytes
  (16-byte tag for empty plaintext + 32-byte `T*`).

## Key derivation

```
K = HKDF-SHA256(
      ikm  = UTF8(material),
      salt = "rout-kr2-s1",
      info = "rout-kr2-s1-key" || lp(UTF8(purpose_label)) || lp(UTF8(kid)),
      L    = 32)
```

`material` is the env-slot value for the kid (current or
`_PREVIOUS`); it must be high-entropy — the 32-character minimum
in `readKeyring` is a length check, not an entropy guarantee, and
`T*` gives an offline check value for guessing weak material
exactly like an AEAD tag does.

## AAD

Free-form path (`sealWithKeyring`):

```
AAD = "rout-kr2-s1-aad" || lp(kid) || lp(purpose_label) || lp(caller_aad)
```

Context path (`sealWithContext`), fields in fixed order, every
field mandatory and non-empty:

```
AAD = "rout-kr2-ctx-v2" || lp(kid) || lp("s1") || lp(purpose)
      || lp(padding) || lp(schema_ver) || lp(table) || lp(column)
      || lp(row_id) || lp(subject_id)
```

`schema_ver` is the decimal ASCII of an integer ≥ 1. `padding`
is `"padme"` or `"fixed"`, fixed per purpose/column constant,
never per call. Context plaintext is framed before encryption:
`u32be(len) || UTF8(plaintext) || zero padding` to the canonical
PADME bucket (64-byte floor) or fixed bucket
(256/1Ki/4Ki/16Ki/64Ki, refuse above). Unpadding is strict
canonical: exact bucket, all-zero pad, fatal UTF-8 decode.

## Seal / open

Seal (Rust broker only): draw a fresh random 12-byte nonce inside
the broker from the OS CSPRNG, compute `base_ct =
AES-256-GCM-SIV(K, nonce, AAD, plaintext)` on hardware AES, append
`T*`. The deterministic cores (TS conformance-only, Rust
broker-internal) exist for golden vectors; production callers
never choose the nonce and never supply material to a generic
seal oracle — the typed kr2 zone allowlists (slot, purpose,
context template / free-form AAD prefix) from the broker
provisioning bundle.

Open (Rust broker only): strict-parse prefix/kid/suite/base64/
nonce, recompute `T*` and compare in constant time, only then
run GCM-SIV decryption. Any mismatch — wrong key, kid relabel,
suite downgrade, swapped context field, transplanted `T*`,
truncated or non-canonical body — is a broker crypto-mismatch
status that TS maps to null. Unknown kid/suite fails closed;
there is no try-all-keys path. Operational refusals (no broker,
epoch mismatch, breaker trip, peer denied, framing) throw in TS
instead of masquerading as tampering.

## Broker RPC (frame v2)

Binary canonical length-prefixed IPC over the per-zone Unix
socket `kr2.sock` (`SO_PEERCRED` peer-uid allowlist, 0660 socket
in a 0750 runtime dir). No JSON anywhere. Exactly one frame per
connection; the broker dispatches on the complete frame,
refuses trailing bytes queued behind it, answers and closes,
so a second op can never be dispatched on one connection.
No write-side-EOF requirement (some client runtimes cannot
half-close a Unix socket without losing the response).

```
request  = u32be(frame_len) || "RKB2" || u8(2) || u8(opcode)
           || u64be(epoch) || payload
response = u32be(frame_len) || u8(status) || payload
payload  = fixed-schema lp fields per opcode (exact count,
           per-field caps, no trailing bytes)
```

`frame_len` (everything after the prefix) is capped at 128 KiB
and enforced from the 4-byte prefix before the body is read.
Opcodes: `0x11` seal free-form `[slot, purpose, aad, plaintext]`,
`0x12` open free-form `[slot, purpose, aad, ciphertext, iv]`,
`0x13` seal context `[slot, purpose, padding, schema_ver, table,
column, row_id, subject_id, plaintext]`, `0x14` open context
(same + `[ciphertext, iv]`). Seal response `[kid, ciphertext,
iv]`; open response `[kid, plaintext, needs_rewrap]`. There is
no material field and no nonce field in any schema. The epoch
is pinned client config (`ROUT_KEY_BROKER_EPOCH`), never
auto-discovered: after an admin epoch advance, stale-epoch
callers refuse (rollback gate), and the kr2 zone breaker
(3000 ops/min initial cap) locks the zone on bulk seal/open
until an epoch advance. Status codes: 0 ok, 1 framing, 2 epoch,
3 unknown op, 4 breaker, 5 peer denied, 6 invalid schema,
7 epoch-advance invalid, 8 crypto mismatch, 9 allowlist
mismatch, 10 internal (e.g. hardware AES unavailable).

Provisioning is a length-prefixed binary bundle on the broker's
stdin fd (never argv/env/file): signing seeds plus up to 16 kr2
slots, each binding slot name, purpose, kind (free-form with
AAD prefix, or context with padding/schema/table/column
template), current kid and current/previous material. Material
is copied into the mlock'ed key page and the bundle buffer is
zeroized; duplicate slot names and kid/material shape
mismatches refuse startup. Material may repeat across slots
(free-form to context migration of one column); purpose
derivation and distinct AAD domains separate the oracles.

## Compatibility

- Pre-s1 kr2 (`kr2.<kid>.` + base64 AES-256-GCM, SHA-256
  derivation, colon-joined free-form AAD / ctx-v1 context AAD) is
  **open-only** on both paths, reports `needsRewrap`, and rewrap
  upgrades it to s1 even at the same kid. It never seals again.
- Legacy untagged values keep opening byte-identically; gate-off
  sealing and rewrap are unchanged (legacy write / verified
  no-op), so a generation carrying s1 code with the gate off
  writes nothing a rollback cannot open.
- **Rollback floor:** once the gate has been on and s1 rows
  exist, pre-s1 code cannot open them. Activation must therefore
  happen in a generation carrying s1, and rollback past s1 after
  activation would strand s1 rows. This is the same one-way door
  as the original kr2 activation, moved to the s1 format.

## Limits and honest gaps

- Overhead vs pre-s1: +32 bytes per value (the committing tag).
- Random 96-bit nonces under one derived key stay within RFC 8452
  bounds for any realistic row count; misuse beyond that still
  degrades to equality leak only.
- `@noble/ciphers` AES is pure JS: no AES-NI, no FIPS validation,
  and table-based AES is not a constant-time guarantee against a
  co-located cache-timing attacker. **Not acceptable for
  production seal or open** — hence the hard rule above. The
  conformance-only deterministic core remains in TS for golden
  vectors with synthetic material; it is not reachable from the
  production APIs. Env-held material during the migration
  window (legacy/pre-s1 open, pepper) is the remaining custody
  gap until the rewrap batch completes and a broker pepper op
  exists.
- No post-quantum claim: AES-256 + SHA-256 retain ~128-bit
  Grover-era strength, which is the design target here.
- Pepper/hash dual-verify is unchanged by s1 (hash candidates
  cannot rewrap; that path is not an AEAD). In broker-only mode
  it throws (`kr2_pepper_requires_broker_op_not_wired`) instead
  of returning empty candidates.

