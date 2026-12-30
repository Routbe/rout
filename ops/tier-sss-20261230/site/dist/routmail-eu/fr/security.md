---
title: "Sécurité — ROUT // MAIL"
description: "Politique SMTP fail-closed, Native-Only Lock, modèle de menace honnête et matrice RFC. Engagements de conception, pas des affirmations sur un service en ligne."
canonical: https://routmail.eu/fr/security.html
lang: fr
org_id: https://rout.be/#org
status: pré-lancement, non déployé
---

# Sécurité — fail closed, ou pas du tout

Le modèle de sécurité tel que conçu, y compris ce qu'il ne protège pas. Pré-lancement : des engagements de conception à vérifier avant la première adresse, pas des affirmations sur un service en ligne.

## ROUT-POLICY-V2

Une seule politique versionnée décide de chaque session SMTP, dans un ordre fail-closed fixe. Si un contrôle ne peut pas s'exécuter, la réponse est non — jamais un accord silencieux.

Politique signée côté client : chaque changement de politique est signé localement avec une signature hybride Ed25519 ET ML-DSA-65 (enveloppe passkey, epoch monotone, Native-Only Policy Lock) — un serveur web ou une base de données compromis ne peut pas ajouter silencieusement un BCC, échanger une clé ou revenir en arrière sur la politique.

D'abord la forme de smuggling : LF nu, CR nu, obs-fold ou octets de contrôle → 550 5.5.2, avant tout contrôle de confiance. Ensuite le pinning de clé : une clé d'expéditeur qui ne correspond pas à la clé épinglée → 550, même si DMARC passe. Troisièmement default-deny : un expéditeur absent de la liste d'autorisation → 550 avant DATA. DMARC appliqué, pas seulement observé : échec d'alignement sous p=reject → 550. Jamais de texte clair sur disque ; handles tombstonés pour toujours, jamais recyclés.

## Native-Only Lock

Les clés de politique et de déchiffrement n'existent que dans les applications natives, dans le stockage sécurisé de la plateforme. Le navigateur ne détient jamais de clé de politique ou de mail : app.routmail.eu sert au compte et aux réglages sur une origine isolée, et il n'y a aucun dépôt de clés webmail à hameçonner, à fuiter ou à remettre sous contrainte.

Le prix est le confort, dit franchement : lire le mail exige un client natif, et perdre tous ses appareils signifie une récupération via l'enregistrement passkey ROUT — pas un lien de réinitialisation dans la boîte d'un autre. La démo navigateur de l'Inspecteur n'utilise donc que des clés de démo éphémères, générées et détruites dans la page ; c'est une preuve de l'enveloppe, pas un client mail.

## Modèle de menace honnête

Un modèle qui prétend tout protéger ne protège rien. Voici la frontière telle que conçue.

| Protège contre | Ne protège pas contre |
|---|---|
| Mail au repos : le serveur ne conserve aucun corps de message ; au plus un reçu de livraison chiffré avec bourrage PADME | Un terminal compromis : un logiciel malveillant sur l'appareil voit le texte clair |
| Recyclage de handle et usurpation par réémission | La copie du correspondant : son serveur, ses règles |
| Smuggling SMTP et différentiels d'analyseurs (LF nu) | Métadonnées : horaires et correspondants sont visibles par le réseau ; PADME ne brouille que la taille |
| Mots de passe hameçonnés : passkeys, aucun cookie partagé | Contrainte et obligation légale visant la personne, pas le serveur |

## Matrice RFC

Le statut est honnête : chaque ligne est un objectif de conception ou un contrôle modélisé localement jusqu'à la vérification de lancement. Rien ci-dessous n'est revendiqué en production.

| RFC | Domaine | Statut |
|---|---|---|
| 5321 | SMTP | Objectif de conception |
| 5322 | Format de message, lignes de 998 octets | Modélisé dans l'Inspecteur |
| 7208 | SPF | Objectif de conception |
| 6376 | DKIM | Objectif de conception |
| 7489 | DMARC p=reject | Modélisé dans l'Inspecteur |
| 8461 | MTA-STS | Objectif de conception |
| 8460 | TLS-RPT | Objectif de conception |
| 7672 | DANE pour SMTP | Objectif de conception |
| 8617 | ARC | Objectif de conception |
| 6531 | SMTPUTF8 | Objectif de conception |
| 8689 | REQUIRETLS | Objectif de conception |
| 8058 | Désinscription en un clic | Objectif de conception |

## Statut et contact

Pré-lancement, non déployé, signature d'artefact pré-Fase-0 (non signée) — voir security-status.json. Contact sécurité : hallo@rout.be, aussi dans /.well-known/security.txt. La procédure de clearsign pour ce fichier est préparée et documentée ; la signature elle-même est une étape de cérémonie du propriétaire, jamais fabriquée.

Jumeau Markdown de https://routmail.eu/fr/security.html · ROUT / Delplanche · pré-lancement, non déployé.
