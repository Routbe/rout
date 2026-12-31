//! Boundary-exact tests that kill cargo-mutants survivors in the pure
//! core (src/lib.rs + src/x509.rs). Every assertion pins an exact
//! value, error string or boundary, so an off-by-one, swapped
//! comparison or dropped conjunct mutant fails here. Runs under
//! `--no-default-features` (zero dependencies) and under Miri.

use rout_verify::x509::{parse_cert_time, parse_tlv, san_covers};
use rout_verify::{base64_decode, base64_encode, hex_decode, hex_encode, is_sha256_hex};
use rout_verify::{Check, Report, Status};

#[test]
fn report_counts_and_exit_code_are_exact() {
    let report = Report::new(
        "rout.test/v1",
        vec![
            Check::pass("a", "ok"),
            Check::pass("b", "ok"),
            Check::warn("c", "gap"),
            Check::fail("d", "bad"),
        ],
    );
    assert_eq!(report.tool, "rout-verify");
    assert_eq!(report.schema, "rout.test/v1");
    assert_eq!((report.pass, report.warn, report.fail), (2, 1, 1));
    assert_eq!(report.verdict, "fail");
    assert_eq!(report.exit_code(), 1);
    assert_eq!(report.checks[0].status, Status::Pass);
    assert_eq!(report.checks[2].status, Status::Warn);
    assert_eq!(report.checks[3].status, Status::Fail);
    assert_eq!(report.checks[3].id, "d");
    assert_eq!(report.checks[3].detail, "bad");

    // Warn never counts as pass, but only Fail flips the verdict.
    let warn_only = Report::new("s", vec![Check::warn("c", "gap")]);
    assert_eq!((warn_only.pass, warn_only.warn, warn_only.fail), (0, 1, 0));
    assert_eq!(warn_only.verdict, "pass");
    assert_eq!(warn_only.exit_code(), 0);

    let empty = Report::new("s", vec![]);
    assert_eq!((empty.pass, empty.warn, empty.fail), (0, 0, 0));
    assert_eq!(empty.exit_code(), 0);
}

#[test]
fn hex_codec_is_exact() {
    assert_eq!(hex_encode(&[]), "");
    assert_eq!(hex_encode(&[0x00, 0x0f, 0x10, 0xab, 0xff]), "000f10abff");
    assert_eq!(hex_decode("").unwrap(), Vec::<u8>::new());
    assert_eq!(hex_decode("000F10ABff").unwrap(), vec![0, 15, 16, 171, 255]);
    assert_eq!(hex_decode("abc"), Err("odd-length hex"));
    assert_eq!(hex_decode("0g"), Err("invalid hex digit"));
    assert_eq!(hex_decode("g0"), Err("invalid hex digit"));
    assert_eq!(hex_decode("0 "), Err("invalid hex digit"));
    // Every byte value round-trips to its exact two-digit form.
    for b in 0u8..=255 {
        assert_eq!(hex_decode(&hex_encode(&[b])).unwrap(), vec![b]);
    }
    assert_eq!(hex_encode(&[0x9a]), "9a");
    assert_eq!(hex_encode(&[0xa9]), "a9");
}

#[test]
fn sha256_hex_shape_is_exact() {
    assert!(is_sha256_hex(&"0123456789abcdef".repeat(4)));
    assert!(!is_sha256_hex(&"a".repeat(65)));
    assert!(!is_sha256_hex(&"a".repeat(63)));
    assert!(!is_sha256_hex(&format!("{}g", "a".repeat(63))));
    assert!(!is_sha256_hex(&format!("{}F", "a".repeat(63))));
    assert!(!is_sha256_hex(&format!("/{}", "a".repeat(63))));
    assert!(!is_sha256_hex(""));
}

#[test]
fn base64_codec_is_exact() {
    // RFC 4648 vectors.
    assert_eq!(base64_encode(b""), "");
    assert_eq!(base64_encode(b"f"), "Zg==");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    assert_eq!(base64_encode(b"foo"), "Zm9v");
    assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
    assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
    assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64_encode(&[0xfb, 0xff, 0xfe]), "+//+");
    assert_eq!(base64_decode("Zg==").unwrap(), b"f");
    assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
    assert_eq!(base64_decode("Zm9v").unwrap(), b"foo");
    assert_eq!(base64_decode("+//+").unwrap(), vec![0xfb, 0xff, 0xfe]);
    assert_eq!(base64_decode("").unwrap(), Vec::<u8>::new());
    // Whitespace is stripped before validation (PEM bundles).
    assert_eq!(base64_decode("Zm9v\n YmFy").unwrap(), b"foobar");
    assert_eq!(
        base64_decode("YQ"),
        Err("base64 length not a multiple of 4")
    );
    assert_eq!(base64_decode("YQ==YQ=="), Err("bad base64 padding"));
    assert_eq!(base64_decode("Y==="), Err("bad base64 padding"));
    assert_eq!(base64_decode("===="), Err("bad base64 padding"));
    assert_eq!(base64_decode("YQ=A"), Err("bad base64 padding"));
    assert_eq!(base64_decode("Y*=="), Err("invalid base64 byte"));
    assert_eq!(base64_decode("-_=="), Err("invalid base64 byte"));
}

#[test]
fn der_tlv_parser_is_exact() {
    let (tlv, rest) = parse_tlv(&[0x30, 0x03, 1, 2, 3, 0x05, 0x00]).unwrap();
    assert_eq!(tlv.tag, 0x30);
    assert_eq!(tlv.content, &[1, 2, 3]);
    assert_eq!(tlv.full, &[0x30, 0x03, 1, 2, 3]);
    assert_eq!(rest, &[0x05, 0x00]);

    let (tlv, rest) = parse_tlv(&[0x05, 0x00]).unwrap();
    assert_eq!(tlv.content, &[] as &[u8]);
    assert_eq!(rest, &[] as &[u8]);

    // Long form: exactly 128 is the smallest legal long-form length.
    let mut input = vec![0x04, 0x81, 0x80];
    input.extend_from_slice(&[7u8; 128]);
    input.push(0x05);
    let (tlv, rest) = parse_tlv(&input).unwrap();
    assert_eq!(tlv.content.len(), 128);
    assert_eq!(tlv.full.len(), 131);
    assert_eq!(rest, &[0x05]);

    // Two-byte long form.
    let mut input = vec![0x04, 0x82, 0x01, 0x00];
    input.extend_from_slice(&[9u8; 256]);
    let (tlv, rest) = parse_tlv(&input).unwrap();
    assert_eq!(tlv.content.len(), 256);
    assert!(rest.is_empty());

    assert_eq!(parse_tlv(&[]).unwrap_err(), "truncated TLV");
    assert_eq!(parse_tlv(&[0x30]).unwrap_err(), "truncated TLV");
    assert_eq!(
        parse_tlv(&[0x1f, 0x00]).unwrap_err(),
        "multi-byte DER tag not supported"
    );
    assert_eq!(
        parse_tlv(&[0x3f, 0x00]).unwrap_err(),
        "multi-byte DER tag not supported"
    );
    assert_eq!(
        parse_tlv(&[0x30, 0x80, 0, 0]).unwrap_err(),
        "indefinite DER length rejected"
    );
    assert_eq!(
        parse_tlv(&[0x30, 0x85, 1, 2, 3, 4, 5]).unwrap_err(),
        "bad DER long-form length"
    );
    assert_eq!(
        parse_tlv(&[0x30, 0x82, 0x01]).unwrap_err(),
        "bad DER long-form length"
    );
    assert_eq!(
        parse_tlv(&[0x30, 0x81, 0x7f]).unwrap_err(),
        "non-minimal DER length"
    );
    assert_eq!(
        parse_tlv(&[0x30, 0x82, 0x00, 0x80]).unwrap_err(),
        "non-minimal DER length"
    );
    assert_eq!(
        parse_tlv(&[0x30, 0x05, 1, 2]).unwrap_err(),
        "TLV content overruns input"
    );
    // Short-form maximum: 127 content bytes.
    let mut input = vec![0x04, 0x7f];
    input.extend_from_slice(&[3u8; 127]);
    assert_eq!(parse_tlv(&input).unwrap().0.content.len(), 127);
}

#[test]
fn cert_time_is_exact() {
    // Epoch and window boundaries.
    assert_eq!(parse_cert_time(0x17, b"700101000000Z").unwrap(), 0);
    assert_eq!(parse_cert_time(0x18, b"19700101000000Z").unwrap(), 0);
    assert_eq!(parse_cert_time(0x17, b"491231235959Z").unwrap(), 2_524_607_999);
    assert_eq!(parse_cert_time(0x17, b"500101000000Z").unwrap(), -631_152_000);
    // Leap day: 2024-02-29T12:00:00Z.
    assert_eq!(
        parse_cert_time(0x18, b"20240229120000Z").unwrap(),
        1_709_208_000
    );
    // One second of leap-second tolerance is in range, 61 is not.
    assert_eq!(parse_cert_time(0x17, b"261214000060Z").unwrap(), 1_797_206_460);
    assert_eq!(
        parse_cert_time(0x17, b"261214000061Z"),
        Err("certificate time out of range")
    );
    assert_eq!(
        parse_cert_time(0x17, b"260014000000Z"),
        Err("certificate time out of range")
    );
    assert_eq!(
        parse_cert_time(0x17, b"261314000000Z"),
        Err("certificate time out of range")
    );
    assert_eq!(
        parse_cert_time(0x17, b"261200000000Z"),
        Err("certificate time out of range")
    );
    assert_eq!(
        parse_cert_time(0x17, b"261232000000Z"),
        Err("certificate time out of range")
    );
    assert_eq!(
        parse_cert_time(0x17, b"261214240000Z"),
        Err("certificate time out of range")
    );
    assert_eq!(
        parse_cert_time(0x17, b"261214006000Z"),
        Err("certificate time out of range")
    );
    assert_eq!(
        parse_cert_time(0x17, b"261214000000"),
        Err("bad UTCTime length")
    );
    assert_eq!(
        parse_cert_time(0x18, b"20261214000000"),
        Err("bad GeneralizedTime length")
    );
    assert_eq!(
        parse_cert_time(0x16, b"261214000000Z"),
        Err("unexpected time tag")
    );
    assert_eq!(
        parse_cert_time(0x17, b"261214000000X"),
        Err("certificate time is not UTC Z form")
    );
    assert_eq!(
        parse_cert_time(0x17, b"26121a000000Z"),
        Err("non-digit in certificate time")
    );
}

#[test]
fn san_covers_is_exact() {
    let sans = vec!["rout.be".to_string(), "*.rout.be".to_string()];
    assert!(san_covers(&sans, "ROUT.BE"));
    assert!(san_covers(&sans, "U.Rout.Be"));
    assert!(!san_covers(&sans, ".rout.be"));
    assert!(!san_covers(&sans, "rout.be."));
    assert!(!san_covers(&sans, ""));
    assert!(!san_covers(&[], "rout.be"));
    // A bare "*" is not a wildcard; "*rout.be" is an exact string.
    assert!(!san_covers(&["*".to_string()], "rout.be"));
    assert!(san_covers(&["*".to_string()], "*"));
    assert!(!san_covers(&["*rout.be".to_string()], "xrout.be"));
    // Wildcard covers exactly one label, never the apex itself via "*.".
    assert!(!san_covers(&["*.rout.be".to_string()], "rout.be"));
    assert!(san_covers(&["*.rout.be".to_string()], "a.rout.be"));
}

#[test]
fn der_long_form_length_boundaries_are_exact() {
    // n = 4 length bytes is legal long form; the resulting huge
    // length overruns the input (not "bad long-form length").
    assert_eq!(
        parse_tlv(&[0x30, 0x84, 0x01, 0x00, 0x00, 0x80]).unwrap_err(),
        "TLV content overruns input"
    );
    // n = 5 is refused outright.
    assert_eq!(
        parse_tlv(&[0x30, 0x85, 0x01, 0x00, 0x00, 0x00, 0x80]).unwrap_err(),
        "bad DER long-form length"
    );
    // Header truncated inside the length bytes.
    assert_eq!(
        parse_tlv(&[0x30, 0x84, 0x01, 0x00]).unwrap_err(),
        "bad DER long-form length"
    );
}

#[test]
fn cert_time_negative_era_is_exact() {
    assert_eq!(
        parse_cert_time(0x18, b"00010101000000Z").unwrap(),
        -62_135_596_800
    );
    assert_eq!(
        parse_cert_time(0x18, b"00000101000000Z").unwrap(),
        -62_167_219_200
    );
    assert_eq!(
        parse_cert_time(0x18, b"19000101000000Z").unwrap(),
        -2_208_988_800
    );
    assert_eq!(parse_cert_time(0x18, b"20000101000000Z").unwrap(), 946_684_800);
}

#[cfg(not(miri))]
#[test]
fn now_unix_is_a_real_clock() {
    let now = rout_verify::now_unix().unwrap();
    assert!(now > 1_700_000_000, "now_unix {now}");
    assert!(now < 4_000_000_000, "now_unix {now}");
}

/// Minimal DER builder for a synthetic leaf certificate.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else {
        out.push(0x81);
        out.push(content.len() as u8);
    }
    out.extend_from_slice(content);
    out
}

fn atv(oid_content: &[u8], value_tag: u8, value: &[u8]) -> Vec<u8> {
    let mut body = tlv(0x06, oid_content);
    body.extend_from_slice(&tlv(value_tag, value));
    tlv(0x31, &tlv(0x30, &body))
}

fn synthetic_leaf(with_version: bool, san_critical: bool) -> Vec<u8> {
    // Issuer: CN=rout-test, O=ROUT, plus an unrelated OU attribute.
    let mut issuer = atv(&[0x55, 0x04, 0x03], 0x0c, b"rout-test");
    issuer.extend_from_slice(&atv(&[0x55, 0x04, 0x0a], 0x0c, b"ROUT"));
    issuer.extend_from_slice(&atv(&[0x55, 0x04, 0x0b], 0x0c, b"ignored"));
    let issuer = tlv(0x30, &issuer);

    let mut validity = tlv(0x17, b"261214000000Z");
    validity.extend_from_slice(&tlv(0x17, b"271214000000Z"));
    let validity = tlv(0x30, &validity);

    let subject = tlv(0x30, &atv(&[0x55, 0x04, 0x03], 0x0c, b"rout.be"));
    let spki = tlv(0x30, &[0x30, 0x00, 0x03, 0x02, 0x00, 0xaa]);

    // SAN extension: dNSName rout.be + *.rout.be + one IP name (0x87).
    let mut names = tlv(0x82, b"rout.be");
    names.extend_from_slice(&tlv(0x82, b"*.rout.be"));
    names.extend_from_slice(&tlv(0x87, &[127, 0, 0, 1]));
    let san_value = tlv(0x04, &tlv(0x30, &names));
    let mut san_ext = tlv(0x06, &[0x55, 0x1d, 0x11]);
    if san_critical {
        san_ext.extend_from_slice(&tlv(0x01, &[0xff]));
    }
    san_ext.extend_from_slice(&san_value);
    // A non-SAN extension that must be skipped.
    let mut other_ext = tlv(0x06, &[0x55, 0x1d, 0x0f]);
    other_ext.extend_from_slice(&tlv(0x04, &[0x03, 0x02, 0x00, 0x80]));
    let mut extensions = tlv(0x30, &other_ext);
    extensions.extend_from_slice(&tlv(0x30, &san_ext));
    let extensions = tlv(0xa3, &tlv(0x30, &extensions));

    let mut tbs = Vec::new();
    if with_version {
        tbs.extend_from_slice(&tlv(0xa0, &tlv(0x02, &[2])));
    }
    tbs.extend_from_slice(&tlv(0x02, &[0x01])); // serial
    tbs.extend_from_slice(&tlv(0x30, &[])); // signature algorithm
    tbs.extend_from_slice(&issuer);
    tbs.extend_from_slice(&validity);
    tbs.extend_from_slice(&subject);
    tbs.extend_from_slice(&spki);
    tbs.extend_from_slice(&extensions);
    tlv(0x30, &tlv(0x30, &tbs))
}

#[test]
fn inspect_leaf_synthetic_certificate_is_exact() {
    use rout_verify::x509::inspect_leaf;
    for with_version in [true, false] {
        for san_critical in [true, false] {
            let leaf = inspect_leaf(&synthetic_leaf(with_version, san_critical)).unwrap();
            assert_eq!(leaf.not_before_unix, 1_797_206_400);
            assert_eq!(leaf.not_after_unix, 1_828_742_400);
            assert_eq!(leaf.san_dns, vec!["rout.be", "*.rout.be"]);
            assert_eq!(leaf.issuer_cn.as_deref(), Some("rout-test"));
            assert_eq!(leaf.issuer_o.as_deref(), Some("ROUT"));
            assert_eq!(
                leaf.spki_der,
                vec![0x30, 0x06, 0x30, 0x00, 0x03, 0x02, 0x00, 0xaa]
            );
        }
    }
    // Trailing bytes and wrong outer tag are refusals with exact text.
    let mut trailing = synthetic_leaf(true, false);
    trailing.push(0x00);
    assert_eq!(
        inspect_leaf(&trailing).unwrap_err(),
        "trailing bytes after certificate"
    );
    assert_eq!(
        inspect_leaf(&tlv(0x31, &[])).unwrap_err(),
        "expected certificate SEQUENCE (tag 0x30), got 0x31"
    );
    assert!(inspect_leaf(&[]).is_err());
    assert!(inspect_leaf(&tlv(0x30, &[])).is_err());
}
