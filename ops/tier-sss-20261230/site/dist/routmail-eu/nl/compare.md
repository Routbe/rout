---
title: "Vergelijk — ROUT // MAIL"
description: "ROUT // MAIL-ontwerpdoelen versus conventionele webmail, E2EE-mailbox en zelf-gehoste archetypen. Geen ongeverifieerde claims over genoemde bedrijven."
canonical: https://routmail.eu/nl/compare.html
lang: nl
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Vergelijk — archetypen, geen aanvalsadvertenties

Een vergelijkingsmatrix is alleen eerlijk als elke cel controleerbaar is. Deze vergelijkt ontwerparchetypen, geen genoemde concurrenten, en de ROUT // MAIL-kolom is gelabeld als ontwerpdoel tot launch-verificatie. Waar ROUT vandaag verliest — pre-launch — zegt de matrix dat.

## Matrix

| Criterium | ROUT // MAIL (ontwerpdoel) | Conventionele webmail | E2EE-mailbox | Zelf gehost |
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

## De matrix lezen

● = ja · ◐ = gedeeltelijk / varieert · ○ = nee. 'Typisch' beschrijft het archetype, geen specifieke provider.

Het structurele verschil is geen feature-telling. Een mailbox bewaart mail en verhuurt een adres; ROUT // MAIL bewaart geen maillichaam en bindt het adres aan een identiteitsrecord dat getombstoned wordt, nooit heruitgegeven.

Markdown twin of https://routmail.eu/nl/compare.html · ROUT / Delplanche · pre-launch.
