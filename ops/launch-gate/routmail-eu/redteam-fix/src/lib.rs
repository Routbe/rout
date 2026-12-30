//! Tier-S redteam harness (ROUT / Delplanche).
//!
//! Every case calls a real engine API from the vendored Draft crates
//! (#362 mail, #359 post, #361 core, WP4 policy/browser) — see
//! `vendor/PROVENANCE.md`. The one exception is `spf`, a new strict
//! evaluator written for this harness because #362 explicitly leaves
//! SPF evaluation to the caller; it is labelled as such everywhere.
//!
//! A case PASSes when the engine meets the stated security
//! expectation. FAILs are real findings, pinned exactly in
//! [`KNOWN_FAILURES`] so CI is green only when the failure set is
//! precisely the documented one — a new failure, or a pinned failure
//! silently starting to pass (stale pin), both break the gate.

#![forbid(unsafe_code)]

pub mod corpus;
pub mod spf;

/// Pinned known failures: real engine gaps found by this corpus.
/// Each entry is a case id; see README for the finding text.
/// The gate asserts the actual failure set equals this set exactly.
///
/// Empty since the launch-gate fix round (2026-12-30): all 58
/// previously pinned failures (SSRF 19, DKIM 15, PDF 14, cookie
/// 10) are fixed in the vendored engine copies in this tree, so
/// the gate now asserts zero failures. The fixes still have to be
/// ported to the upstream Draft PRs (#359/#361/#362 + WP4); this
/// tree is the proof, not the landing.
pub const KNOWN_FAILURES: &[&str] = &[];
