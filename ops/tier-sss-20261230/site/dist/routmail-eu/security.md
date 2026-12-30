---
title: "Security — ROUT // MAIL"
description: "Fail-closed SMTP policy, Native-Only Lock, an honest threat model and the RFC matrix. Design commitments, not claims about a running service."
canonical: https://routmail.eu/security.html
lang: en
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# Security — fail closed, or not at all

The security model as designed, including what it does not protect. Pre-launch: these are design commitments to be verified before the first address, not claims about a running service.

## ROUT-POLICY-V2

One versioned policy decides every SMTP session, in a fixed fail-closed order. If a check cannot run, the answer is no — never a silent pass.

Client-signed policy: every policy change is signed locally with a hybrid Ed25519 AND ML-DSA-65 signature (passkey envelope, monotone epoch, Native-Only Policy Lock) — a compromised web server or database cannot silently add a BCC, swap a key, or roll policy back.

Smuggling shape first: bare LF, bare CR, obs-fold or control bytes → 550 5.5.2, before any trust check. Key pinning second: a sender key that does not match the pinned key → 550, even when DMARC passes. Default-deny third: a sender who is not allowlisted → 550 before DATA. DMARC enforced, not observed: alignment failure under p=reject → 550. No plaintext on disk, ever; handles tombstoned forever, never recycled.

## Native-Only Lock

Policy and decryption keys exist only in native apps, in platform secure storage. The browser never holds a policy or mail key: app.routmail.eu is for account and settings on an isolated origin, and there is no webmail key escrow to phish, leak, or be compelled to hand over.

The cost is convenience, stated plainly: reading mail requires a native client, and losing every device means recovery through the ROUT passkey record — not a password reset link in someone else's inbox. The Inspector's browser demo therefore uses ephemeral demo keys only, generated and destroyed in the page; it is a proof of the envelope, not a mail client.

## Honest threat model

A model that claims everything protects nothing. This is the boundary as designed.

| Protects against | Does not protect against |
|---|---|
| Mail at rest: server holds no mail body; at most a PADME-padded encrypted delivery receipt | A compromised endpoint: malware on the device sees plaintext |
| Handle recycling and impersonation by reissue | The correspondent's copy: their server, their rules |
| SMTP smuggling and parser differentials (bare LF) | Metadata: timing and correspondents are visible to the network; PADME blurs size only |
| Phished passwords: passkeys, no shared cookies | Coercion and lawful compulsion directed at the person, not the server |

## RFC matrix

Status is honest: every row is a design target or a locally modelled check until launch verification. Nothing below is claimed live.

| RFC | Area | Status |
|---|---|---|
| 5321 | SMTP | Design target |
| 5322 | Message format, 998-octet lines | Modelled in Inspector |
| 7208 | SPF | Design target |
| 6376 | DKIM | Design target |
| 7489 | DMARC p=reject | Modelled in Inspector |
| 8461 | MTA-STS | Design target |
| 8460 | TLS-RPT | Design target |
| 7672 | DANE for SMTP | Design target |
| 8617 | ARC | Design target |
| 6531 | SMTPUTF8 | Design target |
| 8689 | REQUIRETLS | Design target |
| 8058 | One-click unsubscribe | Design target |

## Status and contact

Pre-launch, not deployed, artifact signing pre-Fase-0 (unsigned) — see security-status.json. Security contact: hallo@rout.be, also in /.well-known/security.txt. The clearsign procedure for that file is prepared and documented; the signature itself is an owner ceremony step, never fabricated.

Markdown twin of https://routmail.eu/security.html · ROUT / Delplanche · pre-launch, not deployed.
