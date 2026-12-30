---
title: "Comparer — ROUT // MAIL"
description: "Objectifs de conception ROUT // MAIL face aux archétypes webmail classique, boîte E2EE et auto-hébergée. Aucune affirmation non vérifiée sur des entreprises nommées."
canonical: https://routmail.eu/fr/compare.html
lang: fr
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Comparer — des archétypes, pas des publicités d'attaque

Une matrice de comparaison n'est honnête que si chaque cellule est vérifiable. Celle-ci compare des archétypes, pas des concurrents nommés, et la colonne ROUT // MAIL est étiquetée objectif de conception jusqu'à la vérification de lancement. Là où ROUT perd aujourd'hui — pré-lancement — la matrice le dit.

## Matrix

| Critère | ROUT // MAIL (objectif) | Webmail classique | Boîte E2EE | Auto-hébergé |
|---|---|---|---|---|
| Mail bodies stored on provider disk | ○ 0 by design | ● yes | ◐ encrypted at rest | ◐ your server |
| Handle/address ever reissued to someone else | ○ tombstoned forever | ● recycled after inactivity (typical) | ● recycled (typical) | ◐ your choice |
| Password phishing surface | ○ passkeys only | ● password (+2FA) | ◐ password (+2FA) | ◐ varies |
| Browser holds decryption keys | ○ native-only lock | ● webmail holds session | ● webmail decrypts in browser | ◐ varies |
| Sender policy before message body (DATA) | ● pinning + default-deny + DMARC | ○ accept, then filter | ○ accept, then filter | ◐ configurable |
| Post-quantum hybrid envelope (demo, verifiable) | ● X25519+ML-KEM-768 in Inspector | ○ | ◐ varies by provider | ○ |
| Length hiding (PADME padding) | ● receipts + envelope demo | ○ | ○ | ○ |
| Public static site: cookies / trackers | ○ 0 / 0 | ● typically present | ◐ typically minimal | ◐ your choice |
| Live service you can sign up for today | ○ pre-launch, honestly | ● yes | ● yes | ● self-host today |
| Operational burden on you | ○ none (managed, at launch) | ○ none | ○ none | ● full stack is yours |

## Lire la matrice

● = oui · ◐ = partiel / variable · ○ = non. « Typique » décrit l'archétype, pas un fournisseur précis.

La différence structurelle n'est pas un nombre de fonctions. Une boîte stocke le courrier et loue une adresse ; ROUT // MAIL ne stocke aucun corps et lie l'adresse à un enregistrement tombstoné, jamais réémis.

Markdown twin of https://routmail.eu/fr/compare.html · ROUT / Delplanche · pre-launch.
