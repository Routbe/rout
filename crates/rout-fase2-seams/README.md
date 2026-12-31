# rout-fase2-seams — Track E Fase2 caller-seam closure (Draft)

Production gen59 frozen; nothing here is wired into production, merged or
deployed. Attribution: ROUT / Delplanche. MPL-2.0, `#![forbid(unsafe_code)]`,
zero dependencies (cargo-vet: "no third-party dependencies").

Closes the caller seams named in Drafts #369 / #367 / #368 as testable
policy code; cryptography and IO stay caller-provided traits so the seam
boundary is explicit, not hidden:

- `policy_store` (#369 persistence + key pinning): append-only hash-chained
  records, rollback/fork/equivocation rejection, pin ceremony (no implicit
  TOFU), rotation only with a hybrid attestation verified under the old pin,
  retired keys never resurrect, atomic file store (tmp+fsync+rename+dir
  fsync), quota-full abort leaves the old file intact.
- `resolver` (#367): DNS policy over a caller transport — DNSSEC AD
  required for security records, TTL clamp 30s..86400s, negative cache,
  SERVFAIL never cached, CNAME loop/hop bound (8), TC-bit TCP retry.
- `openpgp` (#367): RFC 4880/9580 packet parser, v4 (SHA-1) and v6
  (SHA-256) fingerprints, SKESK v4/v6, PKESK v3/v6, SEIPD v1/v2, AEAD v1
  classification, partial lengths and secret-key packets refused, armor
  CRC-24 verified. GnuPG interop: fingerprint byte-exact (scripts).
- `cms_x509` (#368): X.509 path policy (pinned root, CA/pathLen/keyUsage/
  EKU, validity, 300s clock-skew fail-closed), CMS digest+signature
  dispatch over a caller `SigVerifier`, VOPRF endpoint limiter (per-client
  + global token buckets, bounded nullifier replay cache, full = closed).
- `mail_router`: zero-disk in-RAM router; strace gate proves 10,000 mails
  with 0 write-opens and 0 non-std writes.

Gates: `scripts/fase2/{zero_disk_gate,chaos,interop}.sh` + workflow
`rout-fase2-seams.yml` (installs GnuPG, Sequoia `sq`, qpdf, OpenSSL,
Postfix, OpenSMTPD, strace, gitleaks; cargo-vet + cargo-deny).

Honest limits: hybrid/CMS signature cryptography is a caller trait (fake
verifiers in tests are labelled stand-ins, real crypto is #369/#368 code);
OpenPGP is parse/fingerprint only, no decryption; resolver transport is
caller IO; eBPF gate needs bpftrace + /sys/fs/bpf (absent in the build VM,
strace is the executed gate).
