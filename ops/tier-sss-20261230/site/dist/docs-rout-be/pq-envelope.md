---
title: "PQ envelope v1 — ROUT docs"
description: "Wire format: X25519 + ML-KEM-768 + HKDF-SHA256 + XChaCha20-Poly1305 + PADME. Header 1157 B, public bundle 1216 B, fail-closed error codes."
canonical: https://docs.rout.be/pq-envelope.html
lang: en
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# PQ envelope v1

The envelope the routmail.eu Inspector runs, specified so anyone can reimplement and cross-check it byte-for-byte.

## Wire format

magic 8 B 'ROUTPQ1\0' · version 1 B · ephemeral X25519 public key 32 B · ML-KEM-768 ciphertext 1088 B · XChaCha nonce 24 B · padded_len u32 LE · ciphertext padded_len + 16 B tag. Header total 1157 B. Public bundle: X25519 public key 32 B + ML-KEM-768 encapsulation key 1184 B = 1216 B. Secret bundle (demo only): X25519 secret 32 B + ML-KEM seed 64 B = 96 B.

## Key derivation

HKDF-SHA256, IKM = X25519 shared secret || ML-KEM shared secret (hybrid AND: both required), salt = SHA-256(ephemeral public || recipient X25519 public || ML-KEM ciphertext || recipient encapsulation key), info = 'ROUTMAIL-PQ-V1 X25519+MLKEM768 XCHACHA20POLY1305'. AEAD associated data is the full 1157 B header. Plaintext framing inside the AEAD: u32 LE original length || plaintext || zero padding to the PADME bucket.

## PADME and limits

PADME bucket: e=floor(log2(n)), s=floor(log2(e))+1, z=e-s, round up to a multiple of 2^z. Examples: 100→104, 1025→1088, 16388→17408. Plaintext cap 16 KiB in the demo kernel. Note: the earlier #370 Inspector printed PADME(100)=112 with a coarser bucket; Tier-SSS uses the standard PADME formula and says so.

Fail-closed rejection: wrong magic/version, non-PADME padded_len, truncation, trailing bytes, all-zero X25519 shared secret, AEAD failure, inconsistent inner length or non-zero padding. Error codes: -1 length, -2 magic, -3 PADME, -4 AEAD, -5 non-contributory, -6 key, -7 too large.

## Randomness boundary

The WASM kernel has 0 imports and takes randomness explicitly from the host (crypto.getRandomValues): ephemeral X25519 secret 32 B, ML-KEM encapsulation randomness 32 B, nonce 24 B. Deterministic given those inputs, which makes the pinned test vector possible: fixed seed+randomness+'Meet at the archive at nine.' → envelope SHA-256 4592abfe049df06c4bee37b115b88d77435f59a1c8b5c84a8bc2829d56ee1981. Production keys are native-only; the browser demo is a proof, not a client.

Markdown twin of https://docs.rout.be/pq-envelope.html · ROUT / Delplanche · pre-launch, not deployed.
