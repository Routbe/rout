//! # rout-post-engine — ROUT POST anti-tracking engine
//!
//! ROUT / Delplanche. MPL-2.0.
//!
//! This crate is the deterministic core of ROUT POST, the newsletter
//! surface that treats tracking as a compile error:
//!
//! - [`compile`] turns author HTML + local image assets into a canonical
//!   edition with **zero external requests**: images become `cid:`
//!   `multipart/related` parts, tracking pixels/scripts/forms/SVG/MSO
//!   conditionals/preloads are stripped, CSS is allowlist-compiled, and
//!   links are unwrapped from redirect wrappers with `utm_*`/`fbclid`/
//!   `gclid`/... parameters removed.
//! - [`compile::edition_hash`] is the canonical SHA-256 of an edition;
//!   [`transparency`] appends it to an RFC 6962 Merkle log with
//!   inclusion and consistency proofs.
//! - [`consent`] implements GDPR double opt-in with signed
//!   (Ed25519 / ML-DSA-65 envelope), minimal-PII consent receipts:
//!   peppered subject hashes, no IP, no user-agent, single-use expiring
//!   tokens stored only as hashes.
//! - [`unsubscribe`] builds and strictly validates RFC 8058 one-click
//!   unsubscribe headers and requests.
//! - [`breaker`] is the spam/bounce circuit breaker: sending halts at a
//!   complaint rate of **0.08 %**, integer arithmetic only, atomic
//!   counters, Kani-proved threshold predicate.
//! - [`feeds`] generates RSS 2.0, Atom and an `ActivityPub` outbox from
//!   the same editions, on the sandbox origin only.
//! - [`origin`] validates the sandbox origin: exactly
//!   `https://routpost.eu`; every subdomain is rejected for archive
//!   serving.
//! - [`mime`] assembles the deterministic `multipart/related` message.
//! - [`verify`] is an independent second scanner: compiled output must
//!   re-scan clean (zero external fetches, scripts, handlers or CSS
//!   fetches; CID images only) and recompile byte-identically.
//!
//! ## Invariants
//!
//! - `#![forbid(unsafe_code)]`, zero dependencies, no I/O, no network,
//!   no clock, no RNG: every nondeterministic input (time, tokens,
//!   peppers, keys) is supplied by the host. Identical input therefore
//!   compiles to identical bytes on every machine.
//! - Signature cryptography is injected ([`consent::Signer`] /
//!   [`consent::Verifier`]); this crate defines canonical bytes and
//!   envelope validation and never fakes a signature.
//! - Fail closed: anything unrecognized in author HTML/CSS/URLs is
//!   dropped and counted in the removal report, never passed through.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
// Pedantic exceptions, each deliberate:
// - unreadable_literal: SHA-256 K/H constants are quoted verbatim from
//   FIPS 180-4; digit separators would invite transcription errors.
// - format_push_string: deterministic serializers build output by
//   appending formatted fragments; write!() churn adds no safety here.
// - too_many_lines: the HTML tokenizer dispatch and attribute filter are
//   single auditable match tables; splitting them hides the allowlist.
#![allow(
    clippy::unreadable_literal,
    clippy::format_push_string,
    clippy::too_many_lines
)]

pub mod breaker;
pub mod compile;
pub mod consent;
pub mod css;
pub mod feeds;
pub mod mime;
pub mod origin;
pub mod sha256;
pub mod transparency;
pub mod unsubscribe;
pub mod url;
pub mod verify;
