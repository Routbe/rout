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
pub const KNOWN_FAILURES: &[&str] = &[
    "dkim/l-tag-zero",
    "dkim/l-tag-oversize",
    "dkim/duplicate-subject-prepended-oversign",
    "dkim/c-missing-defaults-simple",
    "dkim/i-mismatch",
    "dkim/t-future",
    "dkim/x-expired",
    "dkim/q-evil",
    "dkim/v-zero",
    "dkim/v-two",
    "dkim/v-missing",
    "dkim/duplicate-a-tag",
    "dkim/duplicate-d-tag",
    "dkim/s-traversal",
    "dkim/s-empty",
    "pdf/trailing-nul-padding",
    "pdf/signed-javascript",
    "pdf/signed-openaction",
    "pdf/signed-aa",
    "pdf/signed-launch",
    "pdf/signed-embedded-file",
    "pdf/signed-xfa",
    "pdf/signed-gotor",
    "pdf/signed-uri-action",
    "pdf/signed-objstm",
    "pdf/signed-encrypt",
    "pdf/signed-prev-chain",
    "pdf/signed-docmdp-p2",
    "pdf/hex-encoded-byterange-name",
    "cookie/host-duplicate-path",
    "cookie/host-duplicate-secure",
    "cookie/host-lowercase-prefix",
    "cookie/plain-domain-toss",
    "cookie/plain-session-no-host-prefix",
    "cookie/empty-name",
    "cookie/space-in-name",
    "cookie/crlf-in-value",
    "cookie/domain-leading-dot",
    "cookie/duplicate-samesite",
    "ssrf/loopback-v4",
    "ssrf/loopback-v4-https-port",
    "ssrf/loopback-127-1",
    "ssrf/private-10",
    "ssrf/private-172-16",
    "ssrf/private-192-168",
    "ssrf/metadata-169-254",
    "ssrf/metadata-https",
    "ssrf/unspecified-0",
    "ssrf/loopback-v6",
    "ssrf/linklocal-v6",
    "ssrf/ula-v6",
    "ssrf/v4-mapped-v6-loopback",
    "ssrf/octal-ip",
    "ssrf/hex-dotted-ip",
    "ssrf/localhost-subdomain",
    "ssrf/protocol-relative-loopback",
    "ssrf/wrapper-to-loopback",
    "ssrf/wrapper-to-javascript",
];
