---
title: "Inspektor — Post-Quantum-Envelope, lokal — ROUT // MAIL"
description: "Führen Sie eine echte X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME-Envelope im Browser aus, per lazy geladenem Rust/WebAssembly. Nichts wird gesendet."
canonical: https://routmail.eu/de/inspector.html
lang: de
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Inspektor — Post-Quantum-Envelope, lokal

Eine echte hybride Post-Quantum-Envelope, auf diesem Gerät berechnet: X25519 + ML-KEM-768, HKDF-SHA256, XChaCha20-Poly1305 AEAD, PADME-Längenverhüllung. Der Rust/WebAssembly-Kernel lädt lazy, hat 0 Imports und sendet nichts. Demo-Schlüssel sind ephemer; Produktionsschlüssel sind native-only.

## How to check it

Generate an ephemeral recipient keypair, encrypt a message, then decrypt it. Tamper with one byte of the envelope and decryption must fail closed. Two plaintexts in the same PADME bucket produce envelopes of identical length, so size leaks only the bucket.

Without JavaScript/WebAssembly this page still reads in full; the envelope format, sizes and failure codes are documented on docs.rout.be. The kernel is deterministic given host randomness from crypto.getRandomValues, which is stated plainly because a demo must not pretend to be a mail client.

Markdown twin of https://routmail.eu/de/inspector.html · ROUT / Delplanche · pre-launch.
