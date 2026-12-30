---
title: "Comparer — ROUT // MAIL"
description: "Objectifs de conception ROUT // MAIL face aux archétypes webmail classique, boîte E2EE et auto-hébergée. Aucune affirmation non vérifiée sur des entreprises nommées."
canonical: https://routmail.eu/fr/compare.html
lang: fr
org_id: https://rout.be/#org
status: pré-lancement, non déployé
---

# Comparer — des archétypes, pas des publicités d'attaque

Une matrice de comparaison n'est honnête que si chaque cellule est vérifiable. Celle-ci compare des archétypes, pas des concurrents nommés, et la colonne ROUT // MAIL est étiquetée objectif de conception jusqu'à la vérification de lancement. Là où ROUT perd aujourd'hui — pré-lancement — la matrice le dit.

## Matrix

| Critère | ROUT // MAIL (objectif) | Webmail classique | Boîte E2EE | Auto-hébergé |
|---|---|---|---|---|
| Corps de messages conservés sur le disque du fournisseur | ○ 0 par conception | ● oui | ◐ chiffrés au repos | ◐ votre serveur |
| Handle/adresse jamais réémis à quelqu'un d'autre | ○ tombstoné pour toujours | ● recyclé après inactivité (typique) | ● recyclé (typique) | ◐ votre choix |
| Surface d'hameçonnage de mot de passe | ○ passkeys uniquement | ● mot de passe (+2FA) | ◐ mot de passe (+2FA) | ◐ variable |
| Le navigateur détient les clés de déchiffrement | ○ native-only lock | ● le webmail détient la session | ● le webmail déchiffre dans le navigateur | ◐ variable |
| Politique d'expéditeur avant le corps du message (DATA) | ● pinning + default-deny + DMARC | ○ accepter, puis filtrer | ○ accepter, puis filtrer | ◐ configurable |
| Enveloppe hybride post-quantique (démo, vérifiable) | ● X25519+ML-KEM-768 dans l'Inspecteur | ○ | ◐ variable selon le fournisseur | ○ |
| Masquage de longueur (bourrage PADME) | ● reçus + démo d'enveloppe | ○ | ○ | ○ |
| Site statique public : cookies / traqueurs | ○ 0 / 0 | ● typiquement présents | ◐ typiquement minimal | ◐ votre choix |
| Service en ligne auquel s'inscrire aujourd'hui | ○ pré-lancement, honnêtement | ● oui | ● oui | ● auto-héberger aujourd'hui |
| Charge opérationnelle pour vous | ○ aucune (gérée, au lancement) | ○ aucune | ○ aucune | ● toute la pile est à vous |

## Lire la matrice

● = oui · ◐ = partiel / variable · ○ = non. « Typique » décrit l'archétype, pas un fournisseur précis.

La différence structurelle n'est pas un nombre de fonctions. Une boîte stocke le courrier et loue une adresse ; ROUT // MAIL ne stocke aucun corps et lie l'adresse à un enregistrement tombstoné, jamais réémis.

Jumeau Markdown de https://routmail.eu/fr/compare.html · ROUT / Delplanche · pré-lancement, non déployé.
