---
title: "Inspector — post-quantum envelope, lokaal — ROUT // MAIL"
description: "Draai een echte X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME-envelope in je browser via lazy-geladen Rust/WebAssembly. Er wordt niets verzonden."
canonical: https://routmail.eu/nl/inspector.html
lang: nl
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Inspector — post-quantum envelope, lokaal

Een echte hybride post-quantum envelope, berekend op dit apparaat: X25519 + ML-KEM-768, HKDF-SHA256, XChaCha20-Poly1305 AEAD, PADME-lengteverhulling. De Rust/WebAssembly-kernel laadt lazy bij eerste gebruik, heeft 0 imports en verzendt niets. Demo-sleutels zijn efemeer; productiesleutels zijn native-only.

## How to check it

Generate an ephemeral recipient keypair, encrypt a message, then decrypt it. Tamper with one byte of the envelope and decryption must fail closed. Two plaintexts in the same PADME bucket produce envelopes of identical length, so size leaks only the bucket.

Without JavaScript/WebAssembly this page still reads in full; the envelope format, sizes and failure codes are documented on docs.rout.be. The kernel is deterministic given host randomness from crypto.getRandomValues, which is stated plainly because a demo must not pretend to be a mail client.

Markdown twin of https://routmail.eu/nl/inspector.html · ROUT / Delplanche · pre-launch.
