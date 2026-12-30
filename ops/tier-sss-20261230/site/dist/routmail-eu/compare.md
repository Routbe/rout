---
title: "Compare — ROUT // MAIL"
description: "ROUT // MAIL design targets versus conventional webmail, E2EE mailbox and self-hosted archetypes. No unverified claims about named companies."
canonical: https://routmail.eu/compare.html
lang: en
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Compare — archetypes, not attack ads

A comparison matrix is only honest if every cell can be checked. This one compares design archetypes, not named competitors: no unverified claims about other companies, and ROUT // MAIL's own column is labelled design target until launch verification. Where ROUT loses today — it is pre-launch — the matrix says so.

## Matrix

| Criterion | ROUT // MAIL (design target) | Conventional webmail | E2EE mailbox | Self-hosted |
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

## Reading the matrix

● = yes · ◐ = partial / varies · ○ = no. 'Typical' cells describe the archetype, not a specific provider; check any provider's current terms before relying on a cell.

The structural difference is not a feature count. A mailbox stores mail and rents you an address; ROUT // MAIL stores no mail body and binds the address to an identity record that is tombstoned, never reissued. Self-hosting can match several rows — at the cost of running the full stack yourself, which the last row states plainly.

Markdown twin of https://routmail.eu/compare.html · ROUT / Delplanche · pre-launch, not deployed.
