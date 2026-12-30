---
title: "Vergleich — ROUT // MAIL"
description: "ROUT // MAIL-Designziele gegenüber konventionellem Webmail, E2EE-Mailbox und Self-Hosted-Archetypen. Keine ungeprüften Claims über benannte Firmen."
canonical: https://routmail.eu/de/compare.html
lang: de
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Vergleich — Archetypen, keine Angriffswerbung

Eine Vergleichsmatrix ist nur ehrlich, wenn jede Zelle prüfbar ist. Diese vergleicht Design-Archetypen, keine benannten Wettbewerber, und die ROUT // MAIL-Spalte ist bis zur Launch-Verifizierung als Designziel gekennzeichnet. Wo ROUT heute verliert — Pre-Launch — sagt die Matrix es.

## Matrix

| Kriterium | ROUT // MAIL (Designziel) | Konventionelles Webmail | E2EE-Mailbox | Self-hosted |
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

## Die Matrix lesen

● = ja · ◐ = teilweise / variiert · ○ = nein. „Typisch“ beschreibt den Archetyp, keinen bestimmten Anbieter.

Der strukturelle Unterschied ist keine Feature-Zählung. Eine Mailbox speichert Mail und vermietet eine Adresse; ROUT // MAIL speichert keinen Mailkörper und bindet die Adresse an einen tombstoned Datensatz, der nie neu vergeben wird.

Markdown twin of https://routmail.eu/de/compare.html · ROUT / Delplanche · pre-launch.
