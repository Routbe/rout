---
title: "security.txt — ROUT-Docs"
description: "RFC-9116-security.txt für routmail.eu und die Clearsign-Zeremonie des Eigentümers: vorbereitet, fail-closed Tooling, nie eine fabrizierte Signatur."
canonical: https://docs.rout.be/de/security-txt.html
lang: de
org_id: https://rout.be/#org
status: Pre-Launch, nicht deployed
---

# security.txt und Clearsigning

Jede statische ROUT-Origin veröffentlicht /.well-known/security.txt (RFC 9116). Die Datei ist unsigniert vorbereitet; die PGP-Clearsign-Signatur ist ein Zeremonie-Schritt des Eigentümers.

## Felder

Contact: mailto:hallo@rout.be · Expires: 2027-06-30T00:00:00.000Z · Preferred-Languages: en, nl, fr, de · Canonical: https://routmail.eu/.well-known/security.txt · Policy: https://routmail.eu/security.html. Encryption zeigt auf diese Seite, bis der Eigentümer einen Produktionsschlüssel veröffentlicht; nie wird ein Platzhalter-Schlüssel gedruckt.

## Clearsign-Zeremonie (Eigentümer)

tools/clearsign-security-txt.sh schlägt geschlossen fehl, außer ROUT_SECURITY_TXT_KEY_ID benennt den Schlüssel des Eigentümers. Es clearsignt die exakte dist-Datei nach security.txt.asc und verifiziert danach die Signatur und dass der signierte Body byte-identisch zur unsignierten kanonischen Datei ist. Eine Signatur von jemand anderem, oder über andere Bytes, ist schlimmer als keine — also weigert sich das Tooling, eine zu improvisieren.

Bis diese Zeremonie läuft, nennt security-status.json artifact_signing: pre-fase0-unsigned. Ehrlich unsigniert schlägt theatralisch signiert.

Markdown-Zwilling von https://docs.rout.be/de/security-txt.html · ROUT / Delplanche · Pre-Launch, nicht deployed.
