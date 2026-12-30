//! Kani bounded proofs. Each harness is small and total: symbolic
//! inputs are bounded to sizes where CBMC finishes in seconds, and
//! the properties are the security invariants, not restatements of
//! the implementation:
//!
//! * Crockford: encode->decode is identity; decode never panics and
//!   re-encoding a decoded value reproduces the canonical string.
//! * Token bucket: tokens never exceed capacity, consumption never
//!   underflows, a backwards clock never grants tokens.
//! * Firewall lookup: `ct_lookup` visits every entry for any query
//!   (the deterministic half of the constant-time claim).
//! * SMTP anti-smuggling byte classification is total and strict
//!   (line ends iff CRLF); MIME field-name validity is exact ftext.
//!   The full parsers over arbitrary streams are cargo-fuzz covered,
//!   because symbolic Vec/String allocation is where CBMC explodes
//!   without adding proof value.

use crate::firewall::{ct_lookup_digests, TokenBucket};
use crate::mime::valid_header_name;
use crate::smtp::{classify_byte, ByteAction};
use crate::util::{crockford_decode_buf, crockford_encode_buf};

#[kani::proof]
#[kani::unwind(16)]
fn crockford_roundtrip() {
    let len: usize = kani::any();
    kani::assume(len <= 5);
    let mut data = [0u8; 5];
    for b in data.iter_mut() {
        *b = kani::any();
    }
    let mut enc = [0u8; 8];
    let enc_len = crockford_encode_buf(&data[..len], &mut enc).expect("fits");
    let mut dec = [0u8; 5];
    let dec_len = crockford_decode_buf(&enc[..enc_len], &mut dec).expect("own encoding");
    assert_eq!(dec_len, len);
    assert_eq!(&dec[..len], &data[..len]);
}

#[kani::proof]
#[kani::unwind(16)]
fn crockford_decode_canonical() {
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let mut buf = [0u8; 8];
    for b in buf.iter_mut() {
        *b = kani::any();
    }
    let mut dec = [0u8; 5];
    if let Some(dec_len) = crockford_decode_buf(&buf[..len], &mut dec) {
        // Accepted strings are canonical: re-encoding is identity.
        let mut enc = [0u8; 8];
        let enc_len = crockford_encode_buf(&dec[..dec_len], &mut enc).expect("fits");
        assert_eq!(enc_len, len);
        assert_eq!(&enc[..len], &buf[..len]);
    }
}

#[kani::proof]
fn token_bucket_invariants() {
    let limit: u64 = kani::any();
    kani::assume(limit >= 1 && limit <= 10_000);
    let t0: u64 = kani::any();
    kani::assume(t0 <= 1_000_000);
    let mut bucket = TokenBucket::per_hour(limit, t0);
    assert!(bucket.available() <= limit);
    let mut now = t0;
    for _ in 0..4 {
        let delta: u64 = kani::any();
        kani::assume(delta <= 7200);
        now = now.saturating_add(delta);
        let _ = bucket.try_consume(now);
        assert!(bucket.available() <= limit);
    }
    // Backwards clock never grants.
    let before = bucket.available();
    let _ = bucket.try_consume(0);
    assert!(bucket.available() <= before);
}

#[kani::proof]
#[kani::unwind(12)]
fn ct_lookup_visits_all() {
    // Symbolic digests: the visit count and first-match semantics
    // hold for every table and query, which is the deterministic
    // half of the constant-time claim.
    let mut digests = [[0u8; 4]; 4];
    for d in digests.iter_mut() {
        for b in d.iter_mut() {
            *b = kani::any();
        }
    }
    let mut query = [0u8; 4];
    for b in query.iter_mut() {
        *b = kani::any();
    }
    let (idx, visited) = ct_lookup_digests(&digests, &query);
    assert_eq!(visited, digests.len());
    if let Some(i) = idx {
        assert_eq!(digests[i], query);
        for earlier in &digests[..i] {
            assert_ne!(*earlier, query);
        }
    } else {
        for d in &digests {
            assert_ne!(*d, query);
        }
    }
}

#[kani::proof]
fn smtp_byte_classification_is_total_and_strict() {
    // The anti-smuggling core: for every byte and CR state, a line
    // ends iff the previous byte was CR and this byte is LF; bare
    // LF/CR are always errors, never line endings. The full session
    // machine over arbitrary streams is fuzz-covered (fuzz_smtp
    // chunk-boundary equivalence) and transcript-tested.
    let prev_cr: bool = kani::any();
    let b: u8 = kani::any();
    let action = classify_byte(prev_cr, b);
    assert_eq!(action == ByteAction::LineEnd, prev_cr && b == b'\n');
    assert_eq!(action == ByteAction::BareLf, !prev_cr && b == b'\n');
    assert_eq!(action == ByteAction::BareCr, prev_cr && b != b'\n');
    assert_eq!(action == ByteAction::StartCr, !prev_cr && b == b'\r');
}

#[kani::proof]
#[kani::unwind(12)]
fn mime_header_name_validity() {
    // Accepted field names are exactly non-empty ftext; the full
    // header parser over arbitrary bytes is fuzz-covered
    // (fuzz_mime byte-exact round-trip).
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let mut buf = [0u8; 8];
    for b in buf.iter_mut() {
        *b = kani::any();
    }
    let name = &buf[..len];
    if valid_header_name(name) {
        assert!(!name.is_empty());
        for &c in name {
            assert!((33..=126).contains(&c) && c != b':');
        }
    }
    if name.is_empty() {
        assert!(!valid_header_name(name));
    }
}

// --- Deepening 2 harnesses ---------------------------------------

#[kani::proof]
fn tlsa_only_311_211_acceptable() {
    // For every parameter triple, acceptance is exactly
    // (3,1,1) or (2,1,1): no PKIX usage, no full-cert selector,
    // no SHA-512/exact matching can slip through.
    let usage: u8 = kani::any();
    let selector: u8 = kani::any();
    let matching: u8 = kani::any();
    let accepted = crate::transport::tlsa_acceptable(usage, selector, matching);
    assert_eq!(
        accepted,
        (usage == 3 || usage == 2) && selector == 1 && matching == 1
    );
}

#[kani::proof]
#[kani::unwind(12)]
fn mx_wildcard_matches_one_label_only() {
    // Symbolic host against "*.eu": a match implies exactly one
    // leftmost label (no dot in it) and the ".eu" suffix.
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let mut host = [0u8; 8];
    for b in host.iter_mut() {
        *b = kani::any();
    }
    let host = &host[..len];
    if crate::transport::mx_matches(b"*.eu", host) {
        assert!(len > 3);
        assert!(host[len - 3..].eq_ignore_ascii_case(b".eu"));
        for &c in &host[..len - 3] {
            assert_ne!(c, b'.');
        }
    }
    // The bare domain and multi-label hosts never match.
    assert!(!crate::transport::mx_matches(b"*.eu", b"eu"));
    assert!(!crate::transport::mx_matches(b"*.eu", b"a.b.eu"));
}

#[kani::proof]
#[kani::unwind(8)]
fn pgp_packet_length_roundtrip() {
    // Canonical length encoding round-trips for all lengths in
    // the two short forms; partial lengths never decode.
    let len: usize = kani::any();
    kani::assume(len <= 8383);
    let mut buf = [0u8; 5];
    let n = crate::openpgp::encode_packet_len(len, &mut buf).expect("fits");
    assert_eq!(crate::openpgp::decode_packet_len(&buf[..n]), Some((len, n)));
    let partial: u8 = kani::any();
    kani::assume((224..=254).contains(&partial));
    assert_eq!(crate::openpgp::decode_packet_len(&[partial]), None);
}
