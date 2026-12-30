---
title: "PQ-Envelope v1 — ROUT-Docs"
description: "Drahtformat: X25519 + ML-KEM-768 + HKDF-SHA256 + XChaCha20-Poly1305 + PADME. Header 1157 B, öffentliches Bündel 1216 B, fail-closed Fehlercodes."
canonical: https://docs.rout.be/de/pq-envelope.html
lang: de
org_id: https://rout.be/#org
status: Pre-Launch, nicht deployed
---

# PQ-Envelope v1

Die Envelope, die der Inspektor auf routmail.eu ausführt, so spezifiziert, dass jeder sie Byte für Byte reimplementieren und prüfen kann.

## Drahtformat

magic 8 B 'ROUTPQ1\0' · version 1 B · ephemerer X25519-Public-Key 32 B · ML-KEM-768-Ciphertext 1088 B · XChaCha-Nonce 24 B · padded_len u32 LE · Ciphertext padded_len + 16 B Tag. Header insgesamt 1157 B. Öffentliches Bündel: X25519-Public-Key 32 B + ML-KEM-768-Encapsulation-Key 1184 B = 1216 B. Geheimes Bündel (nur Demo): X25519-Secret 32 B + ML-KEM-Seed 64 B = 96 B.

## Schlüsselableitung

HKDF-SHA256, IKM = X25519-Shared-Secret || ML-KEM-Shared-Secret (hybrides UND: beide erforderlich), Salt = SHA-256(ephemerer Public-Key || X25519-Public-Key des Empfängers || ML-KEM-Ciphertext || Encapsulation-Key des Empfängers), Info = 'ROUTMAIL-PQ-V1 X25519+MLKEM768 XCHACHA20POLY1305'. AEAD-Associated-Data ist der volle Header von 1157 B. Klartext-Framing innerhalb der AEAD: u32 LE Originallänge || Klartext || Null-Polsterung bis zum PADME-Bucket.

## PADME und Grenzen

PADME-Bucket: e=floor(log2(n)), s=floor(log2(e))+1, z=e-s, aufrunden auf ein Vielfaches von 2^z. Beispiele: 100→104, 1025→1088, 16388→17408. Klartext-Obergrenze: 16 KiB im Demo-Kernel. Hinweis: Der frühere Inspektor aus #370 gab PADME(100)=112 mit einem gröberen Bucket aus; Tier-SSS nutzt die Standard-PADME-Formel und sagt das auch.

Fail-closed Ablehnung: falsches magic/version, Nicht-PADME-padded_len, Trunkierung, Trailing-Bytes, X25519-Shared-Secret aus lauter Nullen, AEAD-Fehler, inkonsistente Innenlänge oder Nicht-Null-Polsterung. Fehlercodes: -1 Länge, -2 magic, -3 PADME, -4 AEAD, -5 nicht-beitragend, -6 Schlüssel, -7 zu groß.

## Zufallsgrenze

Der WASM-Kernel hat 0 Imports und nimmt Zufall explizit vom Host (crypto.getRandomValues): ephemeres X25519-Secret 32 B, ML-KEM-Encapsulation-Zufall 32 B, Nonce 24 B. Deterministisch gegeben diese Eingaben, was den gepinnten Testvektor ermöglicht: fester Seed+Zufall+der englische Testsatz des Vektors → Envelope-SHA-256 4592abfe049df06c4bee37b115b88d77435f59a1c8b5c84a8bc2829d56ee1981. Produktionsschlüssel sind native-only; die Browser-Demo ist ein Beweis, kein Client.

Markdown-Zwilling von https://docs.rout.be/de/pq-envelope.html · ROUT / Delplanche · Pre-Launch, nicht deployed.
