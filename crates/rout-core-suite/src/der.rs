//! Strict ASN.1 DER reader (X.690) — the only ASN.1 this crate
//! accepts. BER is rejected wherever DER is narrower:
//!
//! - definite lengths only, minimal length-of-length, no
//!   indefinite form, length must fit the enclosing buffer;
//! - single-byte tags only for the universal/context tags CMS
//!   uses (multi-byte tag numbers are rejected, fail-closed,
//!   rather than half-parsed);
//! - BOOLEAN is exactly `00` or `FF`; INTEGER is minimal
//!   two's-complement; OID arcs are minimal base-128; BIT STRING
//!   padding bits are zero; NULL is empty;
//! - constructed encodings of string types are rejected (DER
//!   requires primitive), as are non-minimal UTCTime /
//!   GeneralizedTime forms (fractional seconds, offsets other
//!   than `Z`, missing seconds);
//! - SET / SET OF components must already be in DER canonical
//!   (lexicographic) order — the check that makes signedAttrs
//!   re-encoding for signature verification sound;
//! - hard limits on depth, node count and total input size, so a
//!   hostile CMS blob cannot exhaust memory or stack.
//!
//! The reader is zero-copy: [`Node`] borrows the input and keeps
//! the full TLV slice, which CMS needs verbatim for the
//! signedAttrs signature input and certificate hashing.
//!
//! Attribution: ROUT / Delplanche.

use alloc::vec::Vec;

/// Maximum accepted DER input (a CMS signature blob in a PDF
/// `/Contents` is far below this; the bound exists so limits are
/// explicit, not implicit in allocation failure).
pub const MAX_DER_LEN: usize = 4 * 1024 * 1024;
/// Maximum nesting depth of constructed types.
pub const MAX_DEPTH: usize = 24;
/// Maximum total TLV nodes in one parse.
pub const MAX_NODES: usize = 8192;
/// Maximum children of one constructed node.
pub const MAX_CHILDREN: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input longer than [`MAX_DER_LEN`].
    TooLarge,
    /// Buffer ends inside a TLV.
    Truncated,
    /// Length uses indefinite form or non-minimal encoding, or
    /// overflows / exceeds the enclosing buffer.
    BadLength,
    /// Multi-byte tag number, or reserved tag form.
    BadTag,
    /// Trailing bytes after the top-level value.
    TrailingBytes,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
    /// More than [`MAX_NODES`] nodes or [`MAX_CHILDREN`] children.
    TooManyNodes,
    /// Primitive value violates DER canonical form for its type.
    NonCanonical,
    /// Caller expected a different tag/class/constructed bit.
    UnexpectedTag,
    /// OID content malformed (non-minimal arc, overflow, empty).
    BadOid,
    /// Time value malformed or out of range.
    BadTime,
}

/// ASN.1 tag class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Universal,
    Application,
    Context,
    Private,
}

/// One parsed TLV. `content` is the value octets; `full` is the
/// complete encoding including tag and length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node<'a> {
    pub class: Class,
    pub constructed: bool,
    pub tag: u8,
    pub content: &'a [u8],
    pub full: &'a [u8],
}

impl<'a> Node<'a> {
    pub fn is_universal(&self, tag: u8) -> bool {
        self.class == Class::Universal && self.tag == tag
    }
    pub fn is_context(&self, tag: u8) -> bool {
        self.class == Class::Context && self.tag == tag
    }
    /// Children of a constructed node, each strictly parsed.
    pub fn children(&self) -> Result<Vec<Node<'a>>, Error> {
        if !self.constructed {
            return Err(Error::UnexpectedTag);
        }
        parse_all(self.content, 1)
    }
    /// Exactly `n` children or error.
    pub fn children_exact(&self, n: usize) -> Result<Vec<Node<'a>>, Error> {
        let c = self.children()?;
        if c.len() != n {
            return Err(Error::UnexpectedTag);
        }
        Ok(c)
    }
}

// Universal tags used by CMS / X.509 / RFC 3161.
pub const TAG_BOOLEAN: u8 = 1;
pub const TAG_INTEGER: u8 = 2;
pub const TAG_BIT_STRING: u8 = 3;
pub const TAG_OCTET_STRING: u8 = 4;
pub const TAG_NULL: u8 = 5;
pub const TAG_OID: u8 = 6;
pub const TAG_UTF8_STRING: u8 = 12;
pub const TAG_SEQUENCE: u8 = 16;
pub const TAG_SET: u8 = 17;
pub const TAG_PRINTABLE_STRING: u8 = 19;
pub const TAG_TELETEX_STRING: u8 = 20;
pub const TAG_IA5_STRING: u8 = 22;
pub const TAG_UTC_TIME: u8 = 23;
pub const TAG_GENERALIZED_TIME: u8 = 24;
pub const TAG_BMP_STRING: u8 = 30;

/// Pure length-header decode: given the first length byte and the
/// following bytes, return (content_len, header_len_consumed).
/// Split out as a pure function so Kani can prove the DER
/// minimality rules symbolically. `rest` is the bytes after the
/// first length byte; the caller checks content fits.
pub fn decode_length(first: u8, rest: &[u8]) -> Result<(usize, usize), Error> {
    if first < 0x80 {
        return Ok((first as usize, 1));
    }
    if first == 0x80 {
        // Indefinite form: BER only, never DER.
        return Err(Error::BadLength);
    }
    let n = (first & 0x7f) as usize;
    if n == 0x7f {
        return Err(Error::BadLength); // reserved
    }
    if n > 4 {
        // Lengths above 2^32 are out of scope and rejected, not
        // truncated. MAX_DER_LEN is far below this anyway.
        return Err(Error::BadLength);
    }
    if rest.len() < n {
        return Err(Error::Truncated);
    }
    // Minimal: first length octet must not be zero, and the long
    // form must not encode a value the short form could.
    if rest[0] == 0 {
        return Err(Error::BadLength);
    }
    let mut len: usize = 0;
    for &b in &rest[..n] {
        len = len.checked_shl(8).ok_or(Error::BadLength)? | b as usize;
    }
    if len < 0x80 {
        return Err(Error::BadLength);
    }
    Ok((len, 1 + n))
}

/// Parse exactly one top-level DER value; trailing bytes are an
/// error. This is the entry point for CMS blobs.
pub fn parse_one(input: &[u8]) -> Result<Node<'_>, Error> {
    if input.len() > MAX_DER_LEN {
        return Err(Error::TooLarge);
    }
    let mut budget = MAX_NODES;
    let (node, used) = parse_at(input, 0, &mut budget)?;
    if used != input.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(node)
}

/// Parse a concatenation of DER values (children of a constructed
/// node, SET OF contents, ...). `depth` is the current nesting.
pub fn parse_all(input: &[u8], depth: usize) -> Result<Vec<Node<'_>>, Error> {
    let mut budget = MAX_NODES;
    parse_all_budget(input, depth, &mut budget)
}

fn parse_all_budget<'a>(
    input: &'a [u8],
    depth: usize,
    budget: &mut usize,
) -> Result<Vec<Node<'a>>, Error> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < input.len() {
        if out.len() >= MAX_CHILDREN {
            return Err(Error::TooManyNodes);
        }
        let (node, used) = parse_at(&input[off..], depth, budget)?;
        out.push(node);
        off += used;
    }
    Ok(out)
}

fn parse_at<'a>(
    input: &'a [u8],
    depth: usize,
    budget: &mut usize,
) -> Result<(Node<'a>, usize), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    if *budget == 0 {
        return Err(Error::TooManyNodes);
    }
    *budget -= 1;
    if input.len() < 2 {
        return Err(Error::Truncated);
    }
    let b0 = input[0];
    let class = match b0 >> 6 {
        0 => Class::Universal,
        1 => Class::Application,
        2 => Class::Context,
        _ => Class::Private,
    };
    let constructed = b0 & 0x20 != 0;
    let tag = b0 & 0x1f;
    if tag == 0x1f {
        // Multi-byte tag number: not used by CMS/X.509 profiles
        // we accept; reject instead of misparsing.
        return Err(Error::BadTag);
    }
    if class == Class::Universal && tag == 0 {
        return Err(Error::BadTag); // EOC is indefinite-form only
    }
    let (len, len_hdr) = decode_length(input[1], &input[2..])?;
    let hdr = 1 + len_hdr;
    let end = hdr.checked_add(len).ok_or(Error::BadLength)?;
    if end > input.len() {
        return Err(Error::Truncated);
    }
    let content = &input[hdr..end];
    validate_primitive(class, constructed, tag, content)?;
    if constructed {
        // Recurse to validate children eagerly: a CMS blob that
        // parses at the top but hides garbage inside a constructed
        // node must not reach schema code. Children share the
        // node budget.
        let _ = parse_all_budget(content, depth + 1, budget)?;
        if class == Class::Universal && tag == TAG_SET {
            check_set_order(content)?;
        }
    }
    Ok((
        Node {
            class,
            constructed,
            tag,
            content,
            full: &input[..end],
        },
        end,
    ))
}

/// DER SET / SET OF: components sorted by their full encoding,
/// compared octet-by-octet with shorter-is-smaller on prefix.
/// Pure over the already-validated children.
pub fn check_set_order(content: &[u8]) -> Result<(), Error> {
    let children = parse_all(content, 1)?;
    for w in children.windows(2) {
        if !set_order_pair_ok(w[0].full, w[1].full) {
            return Err(Error::NonCanonical);
        }
    }
    Ok(())
}

/// DER SET OF ordering for one adjacent pair: lexicographic by
/// full encoding. Pure; Kani-proven over symbolic encodings.
pub fn set_order_pair_ok(a: &[u8], b: &[u8]) -> bool {
    a <= b
}

fn validate_primitive(
    class: Class,
    constructed: bool,
    tag: u8,
    content: &[u8],
) -> Result<(), Error> {
    if class != Class::Universal {
        return Ok(());
    }
    match tag {
        TAG_BOOLEAN
            if (constructed || content.len() != 1 || !matches!(content[0], 0x00 | 0xff)) =>
        {
            return Err(Error::NonCanonical);
        }
        TAG_INTEGER => {
            if constructed {
                return Err(Error::NonCanonical);
            }
            check_integer(content)?;
        }
        TAG_BIT_STRING => {
            if constructed || content.is_empty() {
                return Err(Error::NonCanonical);
            }
            let unused = content[0];
            if unused > 7 {
                return Err(Error::NonCanonical);
            }
            if content.len() == 1 && unused != 0 {
                return Err(Error::NonCanonical);
            }
            if unused > 0 {
                let mask = (1u8 << unused) - 1;
                if content[content.len() - 1] & mask != 0 {
                    return Err(Error::NonCanonical);
                }
            }
        }
        TAG_OCTET_STRING | TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_TELETEX_STRING
        | TAG_IA5_STRING | TAG_BMP_STRING => {
            // DER: primitive encoding only for these string types.
            if constructed {
                return Err(Error::NonCanonical);
            }
            match tag {
                TAG_UTF8_STRING => {
                    core::str::from_utf8(content).map_err(|_| Error::NonCanonical)?;
                }
                TAG_PRINTABLE_STRING
                    if !content.iter().all(|&c| {
                        c.is_ascii_alphanumeric()
                            || matches!(
                                c,
                                b' ' | b'\''
                                    | b'('
                                    | b')'
                                    | b'+'
                                    | b','
                                    | b'-'
                                    | b'.'
                                    | b'/'
                                    | b':'
                                    | b'='
                                    | b'?'
                            )
                    }) =>
                {
                    return Err(Error::NonCanonical);
                }
                TAG_IA5_STRING if !content.iter().all(|&c| c < 0x80) => {
                    return Err(Error::NonCanonical);
                }
                TAG_BMP_STRING => {
                    if !content.len().is_multiple_of(2) {
                        return Err(Error::NonCanonical);
                    }
                    // Reject unpaired surrogates (UCS-2 profile).
                    for pair in content.chunks_exact(2) {
                        let u = u16::from_be_bytes([pair[0], pair[1]]);
                        if (0xd800..0xe000).contains(&u) {
                            return Err(Error::NonCanonical);
                        }
                    }
                }
                _ => {}
            }
        }
        TAG_NULL if (constructed || !content.is_empty()) => {
            return Err(Error::NonCanonical);
        }
        TAG_OID => {
            if constructed {
                return Err(Error::NonCanonical);
            }
            let _ = oid_arcs(content)?;
        }
        TAG_SEQUENCE | TAG_SET if !constructed => {
            return Err(Error::NonCanonical);
        }
        TAG_UTC_TIME => {
            if constructed {
                return Err(Error::NonCanonical);
            }
            parse_utc_time(content)?;
        }
        TAG_GENERALIZED_TIME => {
            if constructed {
                return Err(Error::NonCanonical);
            }
            parse_generalized_time(content)?;
        }
        _ => {}
    }
    Ok(())
}

/// Minimal two's-complement INTEGER content check. Pure; Kani
/// proves the redundancy rule over symbolic short inputs.
pub fn check_integer(content: &[u8]) -> Result<(), Error> {
    if content.is_empty() {
        return Err(Error::NonCanonical);
    }
    if content.len() > 1 {
        let (a, b) = (content[0], content[1]);
        // Redundant leading 0x00 (next bit clear) or 0xFF (next
        // bit set) is not minimal DER.
        if (a == 0x00 && b & 0x80 == 0) || (a == 0xff && b & 0x80 != 0) {
            return Err(Error::NonCanonical);
        }
    }
    Ok(())
}

/// INTEGER as i64 if it fits; schema code that needs big serials
/// keeps the raw content instead.
pub fn integer_i64(node: &Node<'_>) -> Result<i64, Error> {
    if !node.is_universal(TAG_INTEGER) || node.constructed {
        return Err(Error::UnexpectedTag);
    }
    let c = node.content;
    if c.len() > 8 {
        return Err(Error::NonCanonical);
    }
    let mut v: i64 = if c[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in c {
        v = (v << 8) | b as i64;
    }
    Ok(v)
}

/// Non-negative INTEGER as u64 (versions, accuracy fields).
pub fn integer_u64(node: &Node<'_>) -> Result<u64, Error> {
    let v = integer_i64(node)?;
    u64::try_from(v).map_err(|_| Error::NonCanonical)
}

/// Decode OID content into arcs. First byte packs arcs 0/1;
/// later arcs are minimal base-128, each fitting u32.
pub fn oid_arcs(content: &[u8]) -> Result<Vec<u32>, Error> {
    if content.is_empty() {
        return Err(Error::BadOid);
    }
    let first = content[0] as u32;
    let (a0, a1) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut arcs = alloc::vec![a0, a1];
    let mut i = 1usize;
    while i < content.len() {
        if content[i] == 0x80 {
            return Err(Error::BadOid); // non-minimal base-128
        }
        let mut arc: u64 = 0;
        loop {
            if i >= content.len() {
                return Err(Error::BadOid);
            }
            let b = content[i];
            i += 1;
            arc = arc
                .checked_shl(7)
                .and_then(|v| v.checked_add((b & 0x7f) as u64))
                .ok_or(Error::BadOid)?;
            if arc > u32::MAX as u64 {
                return Err(Error::BadOid);
            }
            if b & 0x80 == 0 {
                break;
            }
        }
        arcs.push(arc as u32);
        if arcs.len() > 32 {
            return Err(Error::BadOid);
        }
    }
    Ok(arcs)
}

/// Compare an OID node against an arc list without allocating.
pub fn oid_eq(node: &Node<'_>, arcs: &[u32]) -> bool {
    if !node.is_universal(TAG_OID) {
        return false;
    }
    match oid_arcs(node.content) {
        Ok(v) => v.as_slice() == arcs,
        Err(_) => false,
    }
}

/// A validated calendar time. Seconds since the Unix epoch are
/// computed with the civil-date algorithm; no leap-second smear
/// (second = 60 is rejected: DER profiles for CMS/RFC 3161 do
/// not admit it in practice and accepting it would make ordering
/// ambiguous).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    pub unix_seconds: i64,
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    // Howard Hinnant's algorithm, proleptic Gregorian.
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Pure calendar validity + epoch conversion. Kani-proven over
/// bounded symbolic fields.
pub fn civil_to_unix(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Result<i64, Error> {
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return Err(Error::BadTime);
    }
    let dim = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
    };
    if day == 0 || day > dim {
        return Err(Error::BadTime);
    }
    Ok(days_from_civil(year, month, day) * 86_400
        + hour as i64 * 3600
        + min as i64 * 60
        + sec as i64)
}

fn digits(content: &[u8], at: usize, n: usize) -> Result<u32, Error> {
    let mut v: u32 = 0;
    for i in 0..n {
        let c = *content.get(at + i).ok_or(Error::BadTime)?;
        if !c.is_ascii_digit() {
            return Err(Error::BadTime);
        }
        v = v * 10 + (c - b'0') as u32;
    }
    Ok(v)
}

/// UTCTime DER profile: `YYMMDDHHMMSSZ` exactly. RFC 5280
/// windowing: YY < 50 is 20YY, otherwise 19YY.
pub fn parse_utc_time(content: &[u8]) -> Result<Time, Error> {
    if content.len() != 13 || content[12] != b'Z' {
        return Err(Error::BadTime);
    }
    let yy = digits(content, 0, 2)? as i64;
    let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
    Ok(Time {
        unix_seconds: civil_to_unix(
            year,
            digits(content, 2, 2)?,
            digits(content, 4, 2)?,
            digits(content, 6, 2)?,
            digits(content, 8, 2)?,
            digits(content, 10, 2)?,
        )?,
    })
}

/// GeneralizedTime DER profile: `YYYYMMDDHHMMSSZ` exactly.
/// Fractional seconds and numeric offsets are BER-legal but not
/// the DER profile RFC 3161 / RFC 5652 deployments use; they are
/// rejected rather than normalized, so two encodings of one
/// instant cannot both validate.
pub fn parse_generalized_time(content: &[u8]) -> Result<Time, Error> {
    if content.len() != 15 || content[14] != b'Z' {
        return Err(Error::BadTime);
    }
    Ok(Time {
        unix_seconds: civil_to_unix(
            digits(content, 0, 4)? as i64,
            digits(content, 4, 2)?,
            digits(content, 6, 2)?,
            digits(content, 8, 2)?,
            digits(content, 10, 2)?,
            digits(content, 12, 2)?,
        )?,
    })
}

pub fn node_time(node: &Node<'_>) -> Result<Time, Error> {
    if node.is_universal(TAG_UTC_TIME) {
        parse_utc_time(node.content)
    } else if node.is_universal(TAG_GENERALIZED_TIME) {
        parse_generalized_time(node.content)
    } else {
        Err(Error::UnexpectedTag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_minimality() {
        assert_eq!(decode_length(0x7f, &[]), Ok((127, 1)));
        assert_eq!(decode_length(0x80, &[0]), Err(Error::BadLength));
        assert_eq!(decode_length(0x81, &[0x7f]), Err(Error::BadLength));
        assert_eq!(decode_length(0x81, &[0x80]), Ok((128, 2)));
        assert_eq!(decode_length(0x82, &[0x00, 0x80]), Err(Error::BadLength));
        assert_eq!(
            decode_length(0x84, &[0xff, 0xff, 0xff, 0xff]),
            Ok((0xffff_ffff, 5))
        );
        assert_eq!(decode_length(0x85, &[1, 0, 0, 0, 0]), Err(Error::BadLength));
        assert_eq!(decode_length(0xff, &[]), Err(Error::BadLength));
    }

    #[test]
    fn primitive_canonical_forms() {
        // BOOLEAN 0x01 is BER-true, not DER.
        assert_eq!(parse_one(&[0x01, 0x01, 0x01]), Err(Error::NonCanonical));
        assert!(parse_one(&[0x01, 0x01, 0xff]).is_ok());
        // INTEGER redundant sign byte.
        assert_eq!(
            parse_one(&[0x02, 0x02, 0x00, 0x7f]),
            Err(Error::NonCanonical)
        );
        assert!(parse_one(&[0x02, 0x02, 0x00, 0x80]).is_ok());
        assert_eq!(
            parse_one(&[0x02, 0x02, 0xff, 0x80]),
            Err(Error::NonCanonical)
        );
        // BIT STRING padding bits must be zero.
        assert_eq!(
            parse_one(&[0x03, 0x02, 0x04, 0xf1]),
            Err(Error::NonCanonical)
        );
        assert!(parse_one(&[0x03, 0x02, 0x04, 0xf0]).is_ok());
        // NULL with content, constructed OCTET STRING, indefinite.
        assert_eq!(parse_one(&[0x05, 0x01, 0x00]), Err(Error::NonCanonical));
        assert_eq!(parse_one(&[0x24, 0x00]), Err(Error::NonCanonical));
        assert_eq!(parse_one(&[0x30, 0x80, 0x00, 0x00]), Err(Error::BadLength));
        // Trailing bytes.
        assert_eq!(
            parse_one(&[0x05, 0x00, 0x05, 0x00]),
            Err(Error::TrailingBytes)
        );
    }

    #[test]
    fn set_order_enforced() {
        // SET { INTEGER 2, INTEGER 1 } is not DER-sorted.
        assert_eq!(
            parse_one(&[0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01]),
            Err(Error::NonCanonical)
        );
        assert!(parse_one(&[0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]).is_ok());
    }

    #[test]
    fn oid_and_time() {
        // 1.2.840.113549.1.7.2 (signedData)
        let n = parse_one(&[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
        ])
        .unwrap();
        assert!(oid_eq(&n, &[1, 2, 840, 113549, 1, 7, 2]));
        assert_eq!(oid_arcs(&[0x2a, 0x80, 0x01]), Err(Error::BadOid));
        assert_eq!(
            parse_generalized_time(b"20261230010742Z")
                .unwrap()
                .unix_seconds,
            1_798_592_862
        );
        assert_eq!(
            parse_utc_time(b"261230010742Z").unwrap().unix_seconds,
            1_798_592_862
        );
        assert!(parse_generalized_time(b"20260230000000Z").is_err()); // Feb 30
        assert!(parse_generalized_time(b"20261230010742.5Z").is_err());
        assert!(parse_utc_time(b"261230010742+0100").is_err());
        assert!(civil_to_unix(2024, 2, 29, 0, 0, 0).is_ok());
        assert!(civil_to_unix(2026, 2, 29, 0, 0, 0).is_err());
    }

    #[test]
    fn depth_and_node_limits() {
        // 30 nested SEQUENCEs around NULL.
        let mut v = alloc::vec![0x05, 0x00];
        for _ in 0..30 {
            let mut w = alloc::vec![0x30, v.len() as u8];
            w.extend_from_slice(&v);
            v = w;
        }
        assert_eq!(parse_one(&v), Err(Error::TooDeep));
    }
}
