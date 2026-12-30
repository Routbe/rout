---
title: "security.txt — ROUT-docs"
description: "RFC 9116 security.txt voor routmail.eu en de clearsign-ceremonie van de eigenaar: voorbereid, fail-closed tooling, nooit een gefabriceerde handtekening."
canonical: https://docs.rout.be/nl/security-txt.html
lang: nl
org_id: https://rout.be/#org
status: pre-launch, niet gedeployed
---

# security.txt en clearsigning

Elke statische ROUT-origin publiceert /.well-known/security.txt (RFC 9116). Het bestand is ongetekend voorbereid; de PGP-clearsign-handtekening is een ceremonie-stap van de eigenaar.

## Velden

Contact: mailto:hallo@rout.be · Expires: 2027-06-30T00:00:00.000Z · Preferred-Languages: en, nl, fr, de · Canonical: https://routmail.eu/.well-known/security.txt · Policy: https://routmail.eu/security.html. Encryption verwijst naar deze pagina tot de eigenaar een productiesleutel publiceert; er wordt nooit een placeholdersleutel geprint.

## Clearsign-ceremonie (eigenaar)

tools/clearsign-security-txt.sh faalt gesloten tenzij ROUT_SECURITY_TXT_KEY_ID de sleutel van de eigenaar benoemt. Het clearsignt het exacte dist-bestand naar security.txt.asc en verifieert daarna de handtekening en dat de ondertekende body byte-identiek is aan het ongetekende canonieke bestand. Een handtekening van iemand anders, of over andere bytes, is erger dan geen — dus weigert de tooling er een te improviseren.

Tot die ceremonie draait, vermeldt security-status.json artifact_signing: pre-fase0-unsigned. Eerlijk ongetekend verslaat theatraal getekend.

Markdown-twin van https://docs.rout.be/nl/security-txt.html · ROUT / Delplanche · pre-launch, niet gedeployed.
