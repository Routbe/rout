---
title: "security.txt — ROUT docs"
description: "RFC 9116 security.txt for routmail.eu and the owner clearsign ceremony: prepared, fail-closed tooling, never a fabricated signature."
canonical: https://docs.rout.be/security-txt.html
lang: en
org_id: https://rout.be/#org
status: pre-launch, not deployed
---

# security.txt and clearsigning

Every ROUT static origin publishes /.well-known/security.txt (RFC 9116). The file is prepared unsigned; the PGP clearsignature is an owner ceremony step.

## Fields

Contact: mailto:hallo@rout.be · Expires: 2027-06-30T00:00:00.000Z · Preferred-Languages: en, nl, fr, de · Canonical: https://routmail.eu/.well-known/security.txt · Policy: https://routmail.eu/security.html. Encryption points to this page until a production key is published by the owner; no placeholder key is ever printed.

## Clearsign ceremony (owner)

tools/clearsign-security-txt.sh fails closed unless ROUT_SECURITY_TXT_KEY_ID names the owner's key. It clearsigns the exact dist file to security.txt.asc, then verifies the signature and that the signed body is byte-identical to the unsigned canonical file. A signature produced by anyone else, or over different bytes, is worse than none — so the tooling refuses to improvise one.

Until that ceremony runs, security-status.json states artifact_signing: pre-fase0-unsigned. Honest unsigned beats theatrical signed.

Markdown twin of https://docs.rout.be/security-txt.html · ROUT / Delplanche · pre-launch, not deployed.
