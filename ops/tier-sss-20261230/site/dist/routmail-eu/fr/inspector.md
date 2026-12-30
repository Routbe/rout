---
title: "Inspecteur — enveloppe post-quantique, localement — ROUT // MAIL"
description: "Exécutez une vraie enveloppe X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME dans votre navigateur via Rust/WebAssembly chargé paresseusement. Rien n'est envoyé."
canonical: https://routmail.eu/fr/inspector.html
lang: fr
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Inspecteur — enveloppe post-quantique, localement

Une vraie enveloppe hybride post-quantique, calculée sur cet appareil : X25519 + ML-KEM-768, HKDF-SHA256, XChaCha20-Poly1305 AEAD, bourrage PADME. Le noyau Rust/WebAssembly se charge paresseusement, a 0 import et n'envoie rien. Les clés de démo sont éphémères ; les clés de production sont native-only.

## How to check it

Generate an ephemeral recipient keypair, encrypt a message, then decrypt it. Tamper with one byte of the envelope and decryption must fail closed. Two plaintexts in the same PADME bucket produce envelopes of identical length, so size leaks only the bucket.

Without JavaScript/WebAssembly this page still reads in full; the envelope format, sizes and failure codes are documented on docs.rout.be. The kernel is deterministic given host randomness from crypto.getRandomValues, which is stated plainly because a demo must not pretend to be a mail client.

Markdown twin of https://routmail.eu/fr/inspector.html · ROUT / Delplanche · pre-launch.
