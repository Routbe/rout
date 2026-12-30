---
title: "security.txt — docs ROUT"
description: "security.txt RFC 9116 pour routmail.eu et cérémonie de clearsign du propriétaire : outil préparé, fail-closed, jamais une signature fabriquée."
canonical: https://docs.rout.be/fr/security-txt.html
lang: fr
org_id: https://rout.be/#org
status: pré-lancement, non déployé
---

# security.txt et clearsign

Chaque origine statique ROUT publie /.well-known/security.txt (RFC 9116). Le fichier est préparé non signé ; la signature clearsign PGP est une étape de cérémonie du propriétaire.

## Champs

Contact: mailto:hallo@rout.be · Expires: 2027-06-30T00:00:00.000Z · Preferred-Languages: en, nl, fr, de · Canonical: https://routmail.eu/.well-known/security.txt · Policy: https://routmail.eu/security.html. Encryption pointe vers cette page jusqu'à ce que le propriétaire publie une clé de production ; aucune clé placeholder n'est jamais imprimée.

## Cérémonie de clearsign (propriétaire)

tools/clearsign-security-txt.sh échoue en mode fermé sauf si ROUT_SECURITY_TXT_KEY_ID nomme la clé du propriétaire. Il clearsigne le fichier dist exact vers security.txt.asc, puis vérifie la signature et que le corps signé est identique, octet par octet, au fichier canonique non signé. Une signature de quelqu'un d'autre, ou sur d'autres octets, est pire qu'aucune — l'outil refuse donc d'en improviser une.

Jusqu'à cette cérémonie, security-status.json indique artifact_signing: pre-fase0-unsigned. Honnêtement non signé vaut mieux que théâtralement signé.

Jumeau Markdown de https://docs.rout.be/fr/security-txt.html · ROUT / Delplanche · pré-lancement, non déployé.
