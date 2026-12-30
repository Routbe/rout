---
title: "Architecture — ROUT // MAIL"
description: "SMTP Rust Zero-Disk, quatre tiers d'adresses, répartition sur trois origines et chemin du message. Conception pré-lancement, pas un service en ligne."
canonical: https://routmail.eu/fr/architecture.html
lang: fr
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Architecture — zero-disk par conception

Comment ROUT // MAIL est conçu. Ceci est un document de conception pré-lancement, pas un service en ligne : rien n'est déployé et aucune adresse ne peut être ouverte aujourd'hui.

## Zero-Disk Rust SMTP

The SMTP edge is a memory-safe Rust daemon with one hard rule: plaintext never touches disk. An incoming message is held only in RAM while policy runs, optionally encrypted in RAM, and forwarded to your own inbox. No mailbox, no mail body on disk, no spool to leak, seize, or back up; only a compact locally encrypted delivery receipt (PADME-padded, no mail content) may optionally be kept in the E2EE Delivery Ledger.

The trade-off is honest and deliberate: RAM is finite, so message size and rate limits fail closed with a temporary SMTP error, and a crash before acceptance means the sending server retries — standard SMTP semantics — instead of a silent loss from a half-written spool file.

## The four tiers

One handle, four kinds of address, four different promises. The tier is part of the address itself, so a correspondent can see what kind of record they are writing to.

| Tier | Example | Promise |
|---|---|---|
| 1 | alex.vermeer@routmail.eu | Verified handle bound to a ROUT identity record |
| 2 | kestrel4827@u.routmail.eu | Pseudonymous, unlinkable to Tier 1 by design |
| 3 | reverse-alias (HMAC-derived) | Per-correspondent, revocable without changing the handle |
| 4 | tombstoned | Released and retired; never reissued to anyone |

## Role split: three origins, three jobs

Each origin holds only what its job requires. A compromise of the public site yields no keys; a compromise of the account origin yields no mail.

| Origin | Job | Holds |
|---|---|---|
| routmail.eu | Public archive site (this site) | Static pages, 0 cookies, no keys, no mail |
| app.routmail.eu | Account and settings, isolated origin | OIDC + PKCE + DPoP session; no mail keys |
| rout.be | Identity: passkeys and handle registry | The handle record every tier binds to |

## Message path

SMTP session opens; sender policy runs before DATA (pinning, default-deny, DMARC). Raw bytes are checked for smuggling shapes — bare LF, obs-fold, control bytes — and rejected, not repaired. Accepted mail exists only in RAM, is optionally encrypted in RAM, and is forwarded to your own inbox. No mail body reaches disk. Only an optional PADME-padded encrypted delivery receipt may be stored.

## Honest status

Pre-launch. This site is built and verified locally and is not deployed; addresses are not open; artifact signing is pre-Fase-0 (unsigned). The Inspector page runs the policy model and a real post-quantum envelope locally in your browser so the design can be checked, not just read.

Markdown twin of https://routmail.eu/fr/architecture.html · ROUT / Delplanche · pre-launch.
