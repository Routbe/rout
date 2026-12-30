---
title: "Inspecteur — enveloppe post-quantique, localement — ROUT // MAIL"
description: "Exécutez une vraie enveloppe X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME dans votre navigateur via Rust/WebAssembly chargé paresseusement. Rien n'est envoyé."
canonical: https://routmail.eu/fr/inspector.html
lang: fr
org_id: https://rout.be/#org
status: pré-lancement, non déployé
---

# Inspecteur — enveloppe post-quantique, localement

Une vraie enveloppe hybride post-quantique, calculée sur cet appareil : X25519 + ML-KEM-768, HKDF-SHA256, XChaCha20-Poly1305 AEAD, bourrage PADME qui masque la longueur. Le noyau Rust/WebAssembly se charge paresseusement au premier usage, a 0 import et n'envoie rien. Les clés de démo sont éphémères et ne quittent jamais la page ; les clés de production sont native-only.

## Comment le vérifier

Générez une paire de clés destinataire éphémère, chiffrez un message, puis déchiffrez-le. Modifiez un octet de l'enveloppe et le déchiffrement doit échouer en mode fermé. Deux textes clairs dans le même bucket PADME produisent des enveloppes de longueur identique, de sorte que la taille ne révèle que le bucket.

Sans JavaScript/WebAssembly, cette page reste entièrement lisible ; le format de l'enveloppe, les tailles et les codes d'erreur sont documentés sur docs.rout.be. Le noyau est déterministe à partir de l'aléa hôte de crypto.getRandomValues, ce qui est dit franchement parce qu'une démo ne doit pas prétendre être un client mail.

Jumeau Markdown de https://routmail.eu/fr/inspector.html · ROUT / Delplanche · pré-lancement, non déployé.
