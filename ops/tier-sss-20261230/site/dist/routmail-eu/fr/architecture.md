---
title: "Architecture — ROUT // MAIL"
description: "SMTP Rust Zero-Disk, quatre tiers d'adresses, répartition sur trois origines et chemin du message. Conception pré-lancement, pas un service en ligne."
canonical: https://routmail.eu/fr/architecture.html
lang: fr
org_id: https://rout.be/#org
status: pré-lancement, non déployé
---

# Architecture — zero-disk par conception

Comment ROUT // MAIL est conçu. Ceci est un document de conception pré-lancement, pas un service en ligne : rien n'est déployé et aucune adresse ne peut être ouverte aujourd'hui.

## SMTP Rust Zero-Disk

La bordure SMTP est un démon Rust à sûreté mémoire avec une règle dure : le texte clair ne touche jamais le disque. Un message entrant n'existe qu'en RAM pendant que la politique s'exécute, est éventuellement chiffré en RAM, puis transmis vers votre propre boîte. Aucune boîte aux lettres, aucun corps de message sur disque, aucun spool à fuiter, saisir ou sauvegarder ; seul un reçu de livraison compact, chiffré localement (bourrage PADME, sans contenu de mail), peut éventuellement être conservé dans l'E2EE Delivery Ledger.

Le compromis est honnête et délibéré : la RAM est finie, donc la taille des messages et les limites de débit échouent en mode fermé avec une erreur SMTP temporaire, et un plantage avant acceptation signifie que le serveur émetteur réessaie — sémantique SMTP standard — au lieu d'une perte silencieuse depuis un fichier spool à moitié écrit.

## Les quatre tiers

Un handle, quatre sortes d'adresses, quatre promesses différentes. Le tier fait partie de l'adresse elle-même, pour qu'un correspondant voie à quel type d'enregistrement il écrit.

| Tier | Exemple | Promesse |
|---|---|---|
| 1 | alex.vermeer@routmail.eu | Handle vérifié, lié à un enregistrement d'identité ROUT |
| 2 | kestrel4827@u.routmail.eu | Pseudonyme, non liable au Tier 1 par conception |
| 3 | alias inverse (dérivé HMAC) | Par correspondant, révocable sans changer le handle |
| 4 | tombstoné | Libéré et retiré ; jamais réémis à qui que ce soit |

## Répartition des rôles : trois origines, trois tâches

Chaque origine ne conserve que ce que sa tâche exige. Une compromission du site public ne livre aucune clé ; une compromission de l'origine de compte ne livre aucun mail.

| Origine | Tâche | Conserve |
|---|---|---|
| routmail.eu | Site d'archive public (ce site) | Pages statiques, 0 cookie, aucune clé, aucun mail |
| app.routmail.eu | Compte et réglages, origine isolée | Session OIDC + PKCE + DPoP ; aucune clé de mail |
| rout.be | Identité : passkeys et registre des handles | L'enregistrement du handle auquel chaque tier se lie |

## Chemin du message

La session SMTP s'ouvre ; la politique d'expéditeur s'exécute avant DATA (pinning, default-deny, DMARC). Les octets bruts sont contrôlés pour les formes de smuggling — LF nu, obs-fold, octets de contrôle — et rejetés, pas réparés. Le mail accepté n'existe qu'en RAM, est éventuellement chiffré en RAM, puis transmis vers votre propre boîte. Aucun corps de message n'atteint le disque. Seul un reçu de livraison chiffré, avec bourrage PADME, peut éventuellement être conservé.

## Statut honnête

Pré-lancement. Ce site est construit et vérifié localement et n'est pas déployé ; les adresses ne sont pas ouvertes ; la signature d'artefact est pré-Fase-0 (non signée). La page Inspecteur exécute le modèle de politique et une vraie enveloppe post-quantique localement dans votre navigateur, pour que la conception puisse être vérifiée, pas seulement lue.

Jumeau Markdown de https://routmail.eu/fr/architecture.html · ROUT / Delplanche · pré-lancement, non déployé.
