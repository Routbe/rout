---
title: "Inspektor — Post-Quantum-Envelope, lokal — ROUT // MAIL"
description: "Führen Sie eine echte X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME-Envelope im Browser aus, per lazy geladenem Rust/WebAssembly. Nichts wird gesendet."
canonical: https://routmail.eu/de/inspector.html
lang: de
org_id: https://rout.be/#org
status: Pre-Launch, nicht deployed
---

# Inspektor — Post-Quantum-Envelope, lokal

Eine echte hybride Post-Quantum-Envelope, auf diesem Gerät berechnet: X25519 + ML-KEM-768, HKDF-SHA256, XChaCha20-Poly1305 AEAD, PADME-Längenverhüllung. Der Rust/WebAssembly-Kernel lädt lazy bei erster Nutzung, hat 0 Imports und sendet nichts. Demo-Schlüssel sind ephemer und verlassen die Seite nie; Produktionsschlüssel sind native-only.

## So prüfen Sie es

Erzeugen Sie ein ephemeres Empfänger-Schlüsselpaar, verschlüsseln Sie eine Nachricht und entschlüsseln Sie sie dann. Verändern Sie ein Byte der Envelope, und die Entschlüsselung muss geschlossen fehlschlagen. Zwei Klartexte im selben PADME-Bucket ergeben Envelopes identischer Länge, sodass die Größe nur den Bucket verrät.

Ohne JavaScript/WebAssembly bleibt diese Seite vollständig lesbar; Envelope-Format, Größen und Fehlercodes sind auf docs.rout.be dokumentiert. Der Kernel ist deterministisch gegeben Host-Zufall aus crypto.getRandomValues, was ehrlich benannt wird, weil eine Demo nicht so tun darf, als wäre sie ein Mail-Client.

Markdown-Zwilling von https://routmail.eu/de/inspector.html · ROUT / Delplanche · Pre-Launch, nicht deployed.
