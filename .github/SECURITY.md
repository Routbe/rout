# Security policy

ROUT handles identities, passkeys and sealed personal data. Reports are taken seriously and handled privately.

## Reporting a vulnerability

1. Open a **private** report: [Report a vulnerability](https://github.com/Routbe/rout/security/advisories/new).
2. If you cannot use GitHub, write to **hallo@rout.be** (currently the only `rout.be` mailbox) with the subject `SECURITY`.

Please do **not** open a public issue, pull request or discussion for a vulnerability.

Include what you found, how to reproduce it and what an attacker gains. Leave real personal data out of the report.

## What to expect

| Step | Target |
|---|---|
| Confirmation that we received it | 3 working days |
| First assessment | 10 working days |
| Fix or mitigation for a confirmed high-severity issue | as fast as possible, with progress updates |

We credit reporters in the advisory unless you prefer otherwise. Published advisories are listed at <https://rout.be/safety/security-advisories>.

## Scope

In scope: this repository, `rout.be` and its subdomains.

Out of scope: denial of service by volume, social engineering of staff or members, physical attacks, findings that need a rooted device or a compromised browser, and reports from automated scanners without a working proof.

## Safe harbour

Research in good faith that respects this policy, touches only your own accounts and test data, and stops at the first proof is welcome; we will not pursue legal action for it.

## Supported versions

Only the `main` branch, as deployed on `rout.be`, receives security fixes.

## How ROUT is built

The canonical policy is [`SECURITY.md`](../SECURITY.md) in the repository root. The security model is described in [`ARCHITECTURE.md`](../ARCHITECTURE.md), [`THREAT_MODEL.md`](../THREAT_MODEL.md) and the verification matrix in the [README](../README.md#proof-first-security--verification-matrix).
