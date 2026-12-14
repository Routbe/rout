//! Minimal, read-only X.509 leaf inspection: validity window, SAN
//! dNSNames, issuer CN/O and the raw subjectPublicKeyInfo bytes (for
//! DANE TLSA comparison). This is deliberately not a path validator —
//! rustls/webpki already validated the chain before we see the leaf;
//! here we only extract facts to judge. The DER walker is total:
//! every malformed input is an `Err`, never a panic (property-tested
//! and Kani-proved on the TLV header parser).

/// One DER TLV: tag byte, content slice, and the full TLV slice.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub full: &'a [u8],
}

/// Parse one DER TLV at the start of `input`, returning it and the
/// remainder. Only single-byte tags and definite lengths are accepted
/// (that is all X.509 uses); indefinite length and multi-byte tags
/// are rejected instead of being guessed at.
pub fn parse_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), &'static str> {
    if input.len() < 2 {
        return Err("truncated TLV");
    }
    let tag = input[0];
    if tag & 0x1f == 0x1f {
        return Err("multi-byte DER tag not supported");
    }
    let first_len = input[1];
    let (len, header_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 {
            return Err("indefinite DER length rejected");
        }
        if n > 4 || input.len() < 2 + n {
            return Err("bad DER long-form length");
        }
        // DER requires the shortest encoding: a leading zero length
        // byte, or long form for a length < 128, is malformed.
        if input[2] == 0 {
            return Err("non-minimal DER length");
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | b as usize;
        }
        if len < 128 {
            return Err("non-minimal DER length");
        }
        (len, 2 + n)
    };
    let end = header_len.checked_add(len).ok_or("DER length overflow")?;
    if end > input.len() {
        return Err("TLV content overruns input");
    }
    Ok((
        Tlv {
            tag,
            content: &input[header_len..end],
            full: &input[..end],
        },
        &input[end..],
    ))
}

fn expect<'a>(input: &'a [u8], tag: u8, what: &str) -> Result<(Tlv<'a>, &'a [u8]), String> {
    let (tlv, rest) = parse_tlv(input).map_err(|e| e.to_string())?;
    if tlv.tag != tag {
        return Err(format!(
            "expected {what} (tag {tag:#04x}), got {:#04x}",
            tlv.tag
        ));
    }
    Ok((tlv, rest))
}

/// Days from civil date (Howard Hinnant's algorithm), proleptic
/// Gregorian, epoch 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_digits(s: &[u8]) -> Result<i64, &'static str> {
    let mut n: i64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return Err("non-digit in certificate time");
        }
        n = n * 10 + (b - b'0') as i64;
    }
    Ok(n)
}

/// UTCTime (`YYMMDDHHMMSSZ`, RFC 5280 window 1950–2049) or
/// GeneralizedTime (`YYYYMMDDHHMMSSZ`) to unix seconds. Only the Z
/// form is accepted; offsets in a leaf are treated as malformed
/// rather than converted.
pub fn parse_cert_time(tag: u8, content: &[u8]) -> Result<i64, &'static str> {
    let (year, rest) = match tag {
        0x17 => {
            if content.len() != 13 {
                return Err("bad UTCTime length");
            }
            let yy = parse_digits(&content[0..2])?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &content[2..])
        }
        0x18 => {
            if content.len() != 15 {
                return Err("bad GeneralizedTime length");
            }
            (parse_digits(&content[0..4])?, &content[4..])
        }
        _ => return Err("unexpected time tag"),
    };
    if rest[10] != b'Z' {
        return Err("certificate time is not UTC Z form");
    }
    let month = parse_digits(&rest[0..2])? as u32;
    let day = parse_digits(&rest[2..4])? as u32;
    let hour = parse_digits(&rest[4..6])?;
    let min = parse_digits(&rest[6..8])?;
    let sec = parse_digits(&rest[8..10])?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return Err("certificate time out of range");
    }
    Ok(days_from_civil(year, month, day) * 86400 + hour * 3600 + min * 60 + sec)
}

/// Decode an OID content slice to dotted form.
fn oid_string(content: &[u8]) -> Result<String, String> {
    if content.is_empty() {
        return Err("empty OID".to_string());
    }
    let mut parts = vec![(content[0] / 40) as u64, (content[0] % 40) as u64];
    let mut value: u64 = 0;
    let mut in_progress = false;
    for &b in &content[1..] {
        value = value
            .checked_mul(128)
            .and_then(|v| v.checked_add((b & 0x7f) as u64))
            .ok_or("OID arc overflow")?;
        in_progress = true;
        if b & 0x80 == 0 {
            parts.push(value);
            value = 0;
            in_progress = false;
        }
    }
    if in_progress {
        return Err("truncated OID arc".to_string());
    }
    Ok(parts
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join("."))
}

/// Extract CN (2.5.4.3) and O (2.5.4.10) from an RDNSequence content.
fn name_cn_o(content: &[u8]) -> (Option<String>, Option<String>) {
    let (mut cn, mut org) = (None, None);
    let mut rest = content;
    while !rest.is_empty() {
        let Ok((rdn, next)) = parse_tlv(rest) else {
            break;
        };
        rest = next;
        if rdn.tag != 0x31 {
            continue;
        }
        let mut inner = rdn.content;
        while !inner.is_empty() {
            let Ok((atv, next)) = parse_tlv(inner) else {
                break;
            };
            inner = next;
            if atv.tag != 0x30 {
                continue;
            }
            let Ok((oid, after_oid)) = parse_tlv(atv.content) else {
                continue;
            };
            let Ok((value, _)) = parse_tlv(after_oid) else {
                continue;
            };
            let Ok(oid) = oid_string(oid.content) else {
                continue;
            };
            // UTF8String / PrintableString / IA5String / TeletexString:
            // keep only printable ASCII, replace the rest visibly.
            let text: String = value
                .content
                .iter()
                .map(|&b| {
                    if (0x20..0x7f).contains(&b) {
                        b as char
                    } else {
                        '?'
                    }
                })
                .collect();
            match oid.as_str() {
                "2.5.4.3" => cn = Some(text),
                "2.5.4.10" => org = Some(text),
                _ => {}
            }
        }
    }
    (cn, org)
}

#[derive(Debug, Clone)]
pub struct LeafInfo {
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub san_dns: Vec<String>,
    pub issuer_cn: Option<String>,
    pub issuer_o: Option<String>,
    /// Full DER of subjectPublicKeyInfo (TLSA selector 1 input).
    pub spki_der: Vec<u8>,
}

/// Inspect a DER leaf certificate. Total: malformed input is `Err`.
pub fn inspect_leaf(der: &[u8]) -> Result<LeafInfo, String> {
    let (cert, rest) = expect(der, 0x30, "certificate SEQUENCE")?;
    if !rest.is_empty() {
        return Err("trailing bytes after certificate".to_string());
    }
    let (tbs, _) = expect(cert.content, 0x30, "tbsCertificate")?;
    let mut cur = tbs.content;
    // Optional [0] explicit version.
    let (first, after_first) = parse_tlv(cur).map_err(|e| e.to_string())?;
    if first.tag == 0xa0 {
        cur = after_first;
    }
    let (_serial, cur) = expect(cur, 0x02, "serialNumber")?;
    let (_sig_alg, cur) = expect(cur, 0x30, "signature algorithm")?;
    let (issuer, cur) = expect(cur, 0x30, "issuer Name")?;
    let (issuer_cn, issuer_o) = name_cn_o(issuer.content);
    let (validity, cur) = expect(cur, 0x30, "validity")?;
    let (not_before, after_nb) = parse_tlv(validity.content).map_err(|e| e.to_string())?;
    let (not_after, _) = parse_tlv(after_nb).map_err(|e| e.to_string())?;
    let not_before_unix =
        parse_cert_time(not_before.tag, not_before.content).map_err(|e| e.to_string())?;
    let not_after_unix =
        parse_cert_time(not_after.tag, not_after.content).map_err(|e| e.to_string())?;
    let (_subject, cur) = expect(cur, 0x30, "subject Name")?;
    let (spki, mut cur) = expect(cur, 0x30, "subjectPublicKeyInfo")?;
    let spki_der = spki.full.to_vec();

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3].
    let mut san_dns = Vec::new();
    while !cur.is_empty() {
        let (field, next) = parse_tlv(cur).map_err(|e| e.to_string())?;
        cur = next;
        if field.tag != 0xa3 {
            continue;
        }
        let (extensions, _) = expect(field.content, 0x30, "extensions SEQUENCE")?;
        let mut ext_cur = extensions.content;
        while !ext_cur.is_empty() {
            let (ext, next) = expect(ext_cur, 0x30, "extension")?;
            ext_cur = next;
            let (oid, after_oid) = expect(ext.content, 0x06, "extension OID")?;
            if oid_string(oid.content)? != "2.5.29.17" {
                continue;
            }
            // Optional critical BOOLEAN, then the OCTET STRING value.
            let (mut value, _) = parse_tlv(after_oid).map_err(|e| e.to_string())?;
            if value.tag == 0x01 {
                let (v, _) =
                    parse_tlv(&after_oid[value.full.len()..]).map_err(|e| e.to_string())?;
                value = v;
            }
            if value.tag != 0x04 {
                return Err("SAN extension value is not an OCTET STRING".to_string());
            }
            let (names, _) = expect(value.content, 0x30, "GeneralNames")?;
            let mut name_cur = names.content;
            while !name_cur.is_empty() {
                let (name, next) = parse_tlv(name_cur).map_err(|e| e.to_string())?;
                name_cur = next;
                if name.tag == 0x82 {
                    // dNSName IA5String
                    san_dns.push(String::from_utf8_lossy(name.content).into_owned());
                }
            }
        }
    }

    Ok(LeafInfo {
        not_before_unix,
        not_after_unix,
        san_dns,
        issuer_cn,
        issuer_o,
        spki_der,
    })
}

/// Does a SAN list cover `host`? Exact match or one-label wildcard,
/// case-insensitive. No partial-label wildcards.
pub fn san_covers(san_dns: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    san_dns.iter().any(|san| {
        let san = san.to_ascii_lowercase();
        if let Some(suffix) = san.strip_prefix("*.") {
            match host.split_once('.') {
                Some((label, rest)) => !label.is_empty() && rest == suffix,
                None => false,
            }
        } else {
            san == host
        }
    })
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    fn parse_tlv_never_panics() {
        let input: [u8; 8] = kani::any();
        if let Ok((tlv, rest)) = parse_tlv(&input) {
            assert!(tlv.full.len() + rest.len() == input.len());
            assert!(tlv.content.len() <= tlv.full.len());
        }
    }

    #[kani::proof]
    #[kani::unwind(20)]
    fn cert_time_never_panics() {
        let tag: u8 = kani::any();
        let content: [u8; 15] = kani::any();
        let _ = parse_cert_time(tag, &content);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Rng;

    #[test]
    fn der_walker_is_total_on_random_bytes() {
        let mut rng = Rng(0xde12_2026);
        for _ in 0..2000 {
            let len = (rng.next() % 200) as usize;
            let data = rng.bytes(len);
            let _ = inspect_leaf(&data); // must not panic
            let _ = parse_tlv(&data);
        }
    }

    #[test]
    fn rejects_non_minimal_and_indefinite_lengths() {
        assert!(parse_tlv(&[0x30, 0x80, 0x00, 0x00]).is_err()); // indefinite
        assert!(parse_tlv(&[0x30, 0x81, 0x03, 1, 2, 3]).is_err()); // long form < 128
        assert!(parse_tlv(&[0x30, 0x82, 0x00, 0x80]).is_err()); // leading zero
        assert!(parse_tlv(&[0x30, 0x05, 1]).is_err()); // overrun
    }

    #[test]
    fn cert_time_windows() {
        // 2026-12-14T00:00:00Z
        assert_eq!(
            parse_cert_time(0x17, b"261214000000Z").unwrap(),
            1_797_206_400
        );
        assert_eq!(
            parse_cert_time(0x18, b"20261214000000Z").unwrap(),
            1_797_206_400
        );
        // UTCTime 49 -> 2049, 50 -> 1950
        assert!(parse_cert_time(0x17, b"490101000000Z").unwrap() > 0);
        assert!(parse_cert_time(0x17, b"500101000000Z").unwrap() < 0);
        assert!(parse_cert_time(0x17, b"261214000000+0100").is_err());
    }

    #[test]
    fn san_wildcard_rules() {
        let sans = vec!["rout.be".to_string(), "*.rout.be".to_string()];
        assert!(san_covers(&sans, "rout.be"));
        assert!(san_covers(&sans, "u.rout.be"));
        assert!(!san_covers(&sans, "a.b.rout.be"));
        assert!(!san_covers(&sans, "evilrout.be"));
        assert!(!san_covers(&sans, "rout.be.evil.example"));
    }
}
