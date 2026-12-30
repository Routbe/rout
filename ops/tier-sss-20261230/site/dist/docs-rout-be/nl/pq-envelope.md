---
title: "PQ-envelope v1 — ROUT-docs"
description: "Draadformaat: X25519 + ML-KEM-768 + HKDF-SHA256 + XChaCha20-Poly1305 + PADME. Header 1157 B, publieke bundel 1216 B, fail-closed foutcodes."
canonical: https://docs.rout.be/nl/pq-envelope.html
lang: nl
org_id: https://rout.be/#org
status: pre-launch, niet gedeployed
---

# PQ-envelope v1

De envelope die de Inspector op routmail.eu draait, gespecificeerd zodat iedereen hem byte-voor-byte kan herimplementeren en controleren.

## Draadformaat

magic 8 B 'ROUTPQ1\0' · version 1 B · efemere X25519-publieke sleutel 32 B · ML-KEM-768-ciphertext 1088 B · XChaCha-nonce 24 B · padded_len u32 LE · ciphertext padded_len + 16 B tag. Header totaal 1157 B. Publieke bundel: X25519-publieke sleutel 32 B + ML-KEM-768-encapsulatiesleutel 1184 B = 1216 B. Geheime bundel (alleen demo): X25519-geheim 32 B + ML-KEM-seed 64 B = 96 B.

## Sleutelafleiding

HKDF-SHA256, IKM = X25519-gedeeld geheim || ML-KEM-gedeeld geheim (hybride EN: beide vereist), salt = SHA-256(efemere publieke sleutel || X25519-publieke sleutel van de ontvanger || ML-KEM-ciphertext || encapsulatiesleutel van de ontvanger), info = 'ROUTMAIL-PQ-V1 X25519+MLKEM768 XCHACHA20POLY1305'. AEAD-geassocieerde data is de volledige header van 1157 B. Framing van de platte tekst binnen de AEAD: u32 LE oorspronkelijke lengte || platte tekst || nulvulling tot de PADME-bucket.

## PADME en grenzen

PADME-bucket: e=floor(log2(n)), s=floor(log2(e))+1, z=e-s, afronden naar boven op een veelvoud van 2^z. Voorbeelden: 100→104, 1025→1088, 16388→17408. Plafond voor platte tekst: 16 KiB in de demo-kernel. Opmerking: de eerdere Inspector van #370 printte PADME(100)=112 met een grovere bucket; Tier-SSS gebruikt de standaard PADME-formule en zegt dat ook.

Fail-closed weigering: foute magic/version, niet-PADME padded_len, truncatie, trailing bytes, X25519-gedeeld geheim van allemaal nullen, AEAD-falen, inconsistente interne lengte of niet-nul vulling. Foutcodes: -1 lengte, -2 magic, -3 PADME, -4 AEAD, -5 niet-contribuerend, -6 sleutel, -7 te groot.

## Willekeur-grens

De WASM-kernel heeft 0 imports en neemt willekeur expliciet van de host (crypto.getRandomValues): efemeer X25519-geheim 32 B, ML-KEM-encapsulatiewillekeur 32 B, nonce 24 B. Deterministisch gegeven die inputs, wat de gepinde testvector mogelijk maakt: vaste seed+willekeur+de Engelse testzin uit de vector → envelope-SHA-256 4592abfe049df06c4bee37b115b88d77435f59a1c8b5c84a8bc2829d56ee1981. Productiesleutels zijn native-only; de browserdemo is een bewijs, geen client.

Markdown-twin van https://docs.rout.be/nl/pq-envelope.html · ROUT / Delplanche · pre-launch, niet gedeployed.
