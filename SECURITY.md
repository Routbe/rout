# Security policy

ROUT handles identities, passkeys and sealed personal data. Reports are
handled privately. This file is the canonical policy; the copy under
`.github/` exists only so GitHub surfaces it in the Security tab.

## Reporting a vulnerability

1. Preferred: open a **private** GitHub report:
   <https://github.com/Routbe/rout/security/advisories/new>
2. If you cannot use GitHub, write to **hallo@rout.be** with the subject
   `SECURITY`.

Do not open a public issue, pull request or discussion for a vulnerability.
Include what you found, how to reproduce it, and what an attacker gains.
Leave real personal data out of the report; use your own test accounts only.

Note on addresses: `hallo@rout.be` is currently the only `rout.be` mailbox.
A dedicated `security@rout.be` is part of the draft five-layer email ADR
(`docs/adr/0002-five-layer-email-architecture.md`) and is **not** live yet;
do not send reports there until this file says otherwise.

## What to expect

| Step | Target |
|---|---|
| Confirmation that we received it | 3 working days |
| First assessment | 10 working days |
| Fix or mitigation for a confirmed high-severity issue | as fast as possible, with progress updates |

Reporters are credited in the advisory unless they prefer otherwise.

## Scope

In scope: this repository, `rout.be` and its live subdomains.

Out of scope: denial of service by volume, social engineering of staff or
members, physical attacks, findings that need a rooted device or a
compromised browser, and scanner output without a working proof.

## Safe harbour

Research in good faith that respects this policy, touches only your own
accounts and test data, and stops at the first proof is welcome; we will not
pursue legal action for it.

## Supported versions

Only the `main` branch, as deployed on `rout.be`, receives security fixes.
There are no maintained release branches.

## How ROUT is built

- Architecture and trust boundaries: [`ARCHITECTURE.md`](ARCHITECTURE.md)
- Threat model, including what is **not** defended: [`THREAT_MODEL.md`](THREAT_MODEL.md)
- Proof-first verification matrix (DNSSEC, DMARC, Ed25519 status, with
  reproduction commands): [`README.md`](README.md#proof-first-security--verification-matrix)
- Draft decisions, not yet accepted:
  [`docs/adr/`](docs/adr/README.md)
