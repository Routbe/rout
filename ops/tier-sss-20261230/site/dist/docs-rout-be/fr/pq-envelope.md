---
title: "Enveloppe PQ v1 — docs ROUT"
description: "Format sur le fil : X25519 + ML-KEM-768 + HKDF-SHA256 + XChaCha20-Poly1305 + PADME. En-tête 1157 B, paquet public 1216 B, codes d'erreur fail-closed."
canonical: https://docs.rout.be/fr/pq-envelope.html
lang: fr
org_id: https://rout.be/#org
status: pré-lancement, non déployé
---

# Enveloppe PQ v1

L'enveloppe que l'Inspecteur de routmail.eu exécute, spécifiée pour que chacun puisse la réimplémenter et la vérifier octet par octet.

## Format sur le fil

magic 8 B 'ROUTPQ1\0' · version 1 B · clé publique X25519 éphémère 32 B · texte chiffré ML-KEM-768 1088 B · nonce XChaCha 24 B · padded_len u32 LE · texte chiffré padded_len + 16 B d'étiquette. En-tête total 1157 B. Paquet public : clé publique X25519 32 B + clé d'encapsulation ML-KEM-768 1184 B = 1216 B. Paquet secret (démo uniquement) : secret X25519 32 B + graine ML-KEM 64 B = 96 B.

## Dérivation de clé

HKDF-SHA256, IKM = secret partagé X25519 || secret partagé ML-KEM (hybride ET : les deux requis), salt = SHA-256(clé publique éphémère || clé publique X25519 du destinataire || texte chiffré ML-KEM || clé d'encapsulation du destinataire), info = 'ROUTMAIL-PQ-V1 X25519+MLKEM768 XCHACHA20POLY1305'. Les données associées AEAD sont l'en-tête complet de 1157 B. Cadrage du texte clair dans l'AEAD : u32 LE longueur originale || texte clair || bourrage zéro jusqu'au bucket PADME.

## PADME et limites

Bucket PADME : e=floor(log2(n)), s=floor(log2(e))+1, z=e-s, arrondi au multiple supérieur de 2^z. Exemples : 100→104, 1025→1088, 16388→17408. Plafond de texte clair : 16 KiB dans le noyau de démo. Note : l'Inspecteur antérieur de #370 affichait PADME(100)=112 avec un bucket plus grossier ; Tier-SSS utilise la formule PADME standard et le dit.

Rejet fail-closed : magic/version erronés, padded_len non-PADME, troncature, octets trailing, secret partagé X25519 tout à zéro, échec AEAD, longueur interne incohérente ou bourrage non nul. Codes d'erreur : -1 longueur, -2 magic, -3 PADME, -4 AEAD, -5 non contributif, -6 clé, -7 trop grand.

## Frontière de l'aléa

Le noyau WASM a 0 import et prend l'aléa explicitement de l'hôte (crypto.getRandomValues) : secret X25519 éphémère 32 B, aléa d'encapsulation ML-KEM 32 B, nonce 24 B. Déterministe à partir de ces entrées, ce qui rend possible le vecteur de test épinglé : graine+aléa fixes+la phrase de test anglaise du vecteur → SHA-256 de l'enveloppe 4592abfe049df06c4bee37b115b88d77435f59a1c8b5c84a8bc2829d56ee1981. Les clés de production sont native-only ; la démo navigateur est une preuve, pas un client.

Jumeau Markdown de https://docs.rout.be/fr/pq-envelope.html · ROUT / Delplanche · pré-lancement, non déployé.
