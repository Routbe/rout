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
//!
//! Verification: unit tests per module, an end-to-end test driving
//! SMTP -> firewall -> proxy -> DKIM/ARC, Kani bounded proofs for
//! the parser/firewall/Crockford/token-bucket cores, and cargo-fuzz
//! targets for SMTP, MIME and reverse-alias token parsing.

#![forbid(unsafe_code)]

pub mod alias;
pub mod dkim;
pub mod firewall;
pub mod mime;
pub mod smtp;
pub mod util;
pub mod worm;

#[cfg(kani)]
mod kani_proofs;
