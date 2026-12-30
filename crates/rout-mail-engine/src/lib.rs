//! ROUT MAIL zero-disk engine (ROUT / Delplanche).
//!
//! One isolated crate implementing the mail-engine core for
//! routmail.eu, with no production wiring: production stays frozen
//! and nothing in this crate opens a socket, touches disk, or reads
//! the environment. The caller owns IO, DNS, custody and storage;
//! this crate owns the byte-exact, fail-closed decisions.
//!
//! * [`smtp`] — strict RFC 5321 state machine, CRLF anti-smuggling,
//!   synchronous RAM-only proxy core with zeroize + size cap.
//! * [`firewall`] — default-deny alias firewall: OPEN/DEFAULT-DENY,
//!   `+tag` kill/allow, sender-domain pinning with DMARC alignment,
//!   TTLs, overrides, 4-tier validation, token-bucket quota,
//!   constant-time table lookup.
//! * [`alias`] — reverse aliases: AEAD+HMAC tokens bound to
//!   alias/sender/destination/epoch, deterministic HMAC rewriting of
//!   Message-ID/In-Reply-To/References and MIME boundaries, origin
//!   header stripping, thread preservation.
//! * [`dkim`] — SRS with HMAC+TTL, ARC seal/verify chain, dual
//!   DKIM RSA-2048 + Ed25519 sign/verify, protected-header policy,
//!   byte-exact relaxed `bh=`.
//! * [`worm`] — append-only Merkle tombstone log: inclusion proofs,
//!   non-recycling of deleted aliases, crash rebuild.
//! * [`mime`] — strict header-block parser (bare-LF rejection,
//!   byte-exact round-trip) underpinning the rewrite/signing paths.
//! * [`spf`] — RFC 7208 evaluator, Sans-IO DNS, 10-mechanism /
//!   2-void limits, macro expansion, include/redirect loop guard.
//! * [`dkim_verify`] — RFC 6376/8463 verification, all four
//!   canonicalisations, DNS TXT key parsing, `l=` and duplicate
//!   critical-header rejection.
//! * [`dmarc`] — RFC 7489 record/alignment/policy, organisational
//!   domain, ROUT linked pinning + reverse-alias binding.
//! * [`arc_chain`] — RFC 8617 chain validation/sealing from raw
//!   headers (full §5.1.1 seal scope, oldest-pass).
//! * [`transport`] — DANE TLSA 3 1 1 / 2 1 1 only, MTA-STS
//!   policy/TXT parsing and MX evaluation.
//! * [`openpgp`] — RFC 9580 SKESK v6 / PKESK v6 X25519 / SEIPD v2
//!   AES-256-GCM in RAM, zeroizing, caller-supplied entropy.
//! * [`header_protection`] — RFC 9788 hp="cipher" construction,
//!   HP-Outer receipts, exposure classification.
//!
//! Verification: unit tests per module, an end-to-end test driving
//! SMTP -> firewall -> proxy -> DKIM/ARC, Kani bounded proofs for
//! the parser/firewall/Crockford/token-bucket cores, and cargo-fuzz
//! targets for SMTP, MIME and reverse-alias token parsing.

#![forbid(unsafe_code)]

pub mod alias;
pub mod arc_chain;
pub mod dkim;
pub mod dkim_verify;
pub mod dmarc;
pub mod firewall;
pub mod header_protection;
pub mod mime;
pub mod openpgp;
pub mod smtp;
pub mod spf;
pub mod transport;
pub mod util;
pub mod worm;

#[cfg(kani)]
mod kani_proofs;
