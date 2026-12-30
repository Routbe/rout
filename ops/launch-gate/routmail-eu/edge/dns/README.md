# ROUT / Delplanche — DNS Profile A

`routmail.eu.profile-a.zone` is the launch zone. `routpost.eu` is
instantiated from the same file by origin substitution at its own gate
(same records, own SOA serial, own CAA account URIs) — never by copying
live values between zones.

Invariants (enforced by `../tests/run_all.py`, incl. negative mutations):

- apex + www + u each: A/AAAA (documentation ranges in blueprint),
  HTTPS/SVCB `alpn=h2,h3`, Null MX `0 .`, SPF exactly `v=spf1 -all`.
- DMARC at `_dmarc`, `_dmarc.www`, `_dmarc.u`: `p=reject; sp=reject;
  adkim=s; aspf=s; pct=100` — weaker values are rejected by validator.
- Empty wildcard DKIM `*._domainkey "v=DKIM1; p="` (revoked-key signal
  for every selector while no mail is sent).
- No wildcard A/AAAA. MX target is never a CNAME (Null MX has no target).
- CAA 2-phase: phase 1 (active) dual-CA `issue` pin
  (letsencrypt.org + pki.goog), `issuewild ";"`, `iodef`. Phase 2 adds
  `accounturi` + `validationmethods=http-01` per CA once ACME accounts
  exist; phase-2 lines stay commented until then (validator asserts
  they are not half-activated with REPLACE placeholders).
- DANE TLSA toggle OFF: commented `3 1 1` lines. Enabling requires
  validated DNSSEC + stable cert key; with tmpfs ACME state the key
  churns per reboot, so TLSA stays off in Profile A by design.
- `named-checkzone` is in CI; locally the binary is absent, so that
  check is BLOCKED in REPORT.md and the own zone parser covers the file.
