---
title: "Inspector — post-quantum envelope, locally — ROUT // MAIL"
description: "Run a real X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME envelope in your browser via lazy-loaded Rust/WebAssembly. Nothing is sent anywhere."
canonical: https://routmail.eu/inspector.html
lang: en
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Inspector — post-quantum envelope, locally

A real hybrid post-quantum envelope, computed on this device: X25519 + ML-KEM-768 key agreement, HKDF-SHA256, XChaCha20-Poly1305 AEAD, PADME length-hiding padding. The Rust/WebAssembly kernel loads lazily on first use, has 0 imports, and sends nothing anywhere. Demo keys are ephemeral and never leave the page — production keys are native-only.

## How to check it

Generate an ephemeral recipient keypair, encrypt a message, then decrypt it. Tamper with one byte of the envelope and decryption must fail closed. Two plaintexts in the same PADME bucket produce envelopes of identical length, so size leaks only the bucket.

Without JavaScript/WebAssembly this page still reads in full; the envelope format, sizes and failure codes are documented on docs.rout.be. The kernel is deterministic given host randomness from crypto.getRandomValues, which is stated plainly because a demo must not pretend to be a mail client.

Markdown twin of https://routmail.eu/inspector.html · ROUT / Delplanche · pre-launch, not deployed.
