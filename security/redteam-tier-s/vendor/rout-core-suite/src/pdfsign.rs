//! Sovereign Sign PDF ByteRange anti-shadow verifier.
//!
//! A PDF signature covers two byte ranges; everything outside them
//! is unsigned. The shadow attacks (Mladenov et al., "1 Trillion
//! Dollar Refund", CCS 2019; the Hide/Replace/Hide-and-Replace
//! taxonomy) all exploit a verifier that checks the signature over
//! the ByteRange but renders content from outside it:
//!
//! - **Hide**: signed content is hidden by an unsigned incremental
//!   update appended after the signature (new objects, new xref,
//!   new %%EOF) that the viewer renders instead.
//! - **Replace**: the ByteRange does not cover the whole document,
//!   so unsigned regions (before/between/after) can be swapped.
//! - **Hide-and-Replace**: both, typically with overlapping or
//!   nested ranges confusing the parser about what is signed.
//!
//! This verifier is the structural gate that runs *before*
//! cryptographic signature validation: it proves the ByteRange
//! covers the entire file except the `/Contents` hex string itself,
//! that the gap is exactly that hex string, that nothing but
//! whitespace/EOF follows the signed region, and that annotation /
//! AcroForm structures do not live in unsigned territory. Only then
//! does a caller verify the CMS signature over the two ranges
//! (returned in the verdict). It deliberately does not parse the
//! full PDF object graph and does not verify CMS itself — those are
//! separate layers, and conflating them is how shadow attacks get
//! in. Scope v1: exactly one signature. Multi-signature documents
//! are rejected as [`Error::MultipleSignatures`], never partially
//! verified.
//!
//! All range arithmetic is overflow-checked; [`validate_ranges`]
//! is the pure core the Kani harnesses prove over symbolic inputs.

use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// No `/ByteRange` found.
    NoSignature,
    /// More than one `/ByteRange`: out of v1 scope, fail closed.
    MultipleSignatures,
    /// ByteRange array malformed (not 4 non-negative integers).
    MalformedByteRange,
    /// A range extends past end of file or overflows.
    RangeOutOfBounds,
    /// Ranges overlap each other or are out of order
    /// (Hide-and-Replace shape).
    OverlappingRanges,
    /// Signed ranges do not cover the file except the Contents gap:
    /// unsigned bytes exist before, between (beyond the gap), or
    /// after (Replace shape).
    UnsignedRegion,
    /// The gap between the ranges is not exactly a `<hex>` string.
    ContentsGapMismatch,
    /// Non-whitespace content after the signed region: an unsigned
    /// incremental update (Hide shape).
    TrailingContent,
    /// `/Annots`, `/AcroForm` or a `/Widget` annotation appears in
    /// unsigned territory, where it could overlay/replace signed
    /// rendering.
    UnsignedAnnotation,
}

/// What the structural gate established. `signed_ranges` are the
/// two (offset, len) spans the caller must feed to CMS verification;
/// the flags report annotation structures found *inside* the signed
/// region (legitimate, but the renderer policy may still care).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub signed_ranges: [(usize, usize); 2],
    pub contents_gap: (usize, usize),
    pub signed_has_annots: bool,
    pub signed_has_acroform: bool,
}

/// Pure range validation: the four ByteRange numbers against the
/// file length. Returns the gap (start, len) between the ranges.
/// Overflow-safe for any u64 inputs; Kani-proven.
pub fn validate_ranges(a: u64, b: u64, c: u64, d: u64, file_len: u64) -> Result<(u64, u64), Error> {
    // Range 1 must start at 0: anything before it is unsigned.
    if a != 0 {
        return Err(Error::UnsignedRegion);
    }
    let end1 = a.checked_add(b).ok_or(Error::RangeOutOfBounds)?;
    let end2 = c.checked_add(d).ok_or(Error::RangeOutOfBounds)?;
    if end1 > file_len || end2 > file_len {
        return Err(Error::RangeOutOfBounds);
    }
    // Order + non-overlap: range 2 must start at or after range 1
    // ends. c < end1 is the overlap shape.
    if c < end1 {
        return Err(Error::OverlappingRanges);
    }
    if b == 0 || d == 0 {
        return Err(Error::MalformedByteRange);
    }
    Ok((end1, c - end1))
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || haystack.len() < needle.len() {
        return out;
    }
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            out.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    out
}

fn parse_byterange(pdf: &[u8], at: usize) -> Result<[u64; 4], Error> {
    // `/ByteRange [ a b c d ]` with arbitrary PDF whitespace.
    let mut i = at + b"/ByteRange".len();
    let skip_ws = |mut i: usize| {
        while i < pdf.len() && matches!(pdf[i], b' ' | b'\t' | b'\r' | b'\n' | 0 | 0x0c) {
            i += 1;
        }
        i
    };
    i = skip_ws(i);
    if i >= pdf.len() || pdf[i] != b'[' {
        return Err(Error::MalformedByteRange);
    }
    i += 1;
    let mut nums = [0u64; 4];
    for slot in nums.iter_mut() {
        i = skip_ws(i);
        let start = i;
        let mut val: u64 = 0;
        while i < pdf.len() && pdf[i].is_ascii_digit() {
            val = val
                .checked_mul(10)
                .and_then(|v| v.checked_add((pdf[i] - b'0') as u64))
                .ok_or(Error::MalformedByteRange)?;
            i += 1;
        }
        if i == start {
            return Err(Error::MalformedByteRange);
        }
        *slot = val;
    }
    i = skip_ws(i);
    if i >= pdf.len() || pdf[i] != b']' {
        return Err(Error::MalformedByteRange);
    }
    Ok(nums)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !find_all(haystack, needle).is_empty()
}

/// Run the structural anti-shadow gate over a whole PDF file.
pub fn verify_structure(pdf: &[u8]) -> Result<Verdict, Error> {
    let positions = find_all(pdf, b"/ByteRange");
    if positions.is_empty() {
        return Err(Error::NoSignature);
    }
    if positions.len() > 1 {
        return Err(Error::MultipleSignatures);
    }
    let [a, b, c, d] = parse_byterange(pdf, positions[0])?;
    let (gap_start, gap_len) = validate_ranges(a, b, c, d, pdf.len() as u64)?;
    let (gap_start, gap_len) = (gap_start as usize, gap_len as usize);
    let end2 = (c + d) as usize;

    // The gap must be exactly `<hex>`: angle brackets at both ends,
    // hex digits (and PDF whitespace, which hex strings allow)
    // inside, even hex digit count. Anything else in the gap is
    // unsigned content hiding in the one place verifiers skip.
    let gap = &pdf[gap_start..gap_start + gap_len];
    if gap_len < 2 || gap[0] != b'<' || gap[gap_len - 1] != b'>' {
        return Err(Error::ContentsGapMismatch);
    }
    let mut hex_digits = 0usize;
    for &ch in &gap[1..gap_len - 1] {
        if ch.is_ascii_hexdigit() {
            hex_digits += 1;
        } else if !matches!(ch, b' ' | b'\t' | b'\r' | b'\n') {
            return Err(Error::ContentsGapMismatch);
        }
    }
    if hex_digits == 0 || !hex_digits.is_multiple_of(2) {
        return Err(Error::ContentsGapMismatch);
    }

    // Trailing territory: after the signed region only whitespace
    // may follow. A second %%EOF, xref or object here is the Hide
    // attack's incremental update.
    let trailing = &pdf[end2..];
    if contains(trailing, b"/Annots")
        || contains(trailing, b"/AcroForm")
        || contains(trailing, b"/Widget")
    {
        return Err(Error::UnsignedAnnotation);
    }
    if trailing
        .iter()
        .any(|&ch| !matches!(ch, b' ' | b'\t' | b'\r' | b'\n' | 0))
    {
        return Err(Error::TrailingContent);
    }
    // The signed region itself must end the document structure:
    // exactly one %%EOF in the whole file, inside the signed
    // region. A second one anywhere is an incremental update.
    let eofs = find_all(pdf, b"%%EOF");
    if eofs.len() != 1 || eofs[0] >= end2 {
        return Err(Error::TrailingContent);
    }

    // Annotation / form structures: signed ones are reported,
    // unsigned ones (in the gap — already excluded — or trailing —
    // already excluded) cannot exist at this point because the gap
    // is pure hex and trailing is whitespace. The remaining check
    // is therefore about the ByteRange declaration itself living in
    // signed territory: if `/ByteRange` were inside the gap or
    // trailing region an attacker could rewrite the ranges. The
    // gap is hex-only so it cannot be there; assert signed anyway.
    if positions[0] >= gap_start && positions[0] < gap_start + gap_len {
        return Err(Error::UnsignedAnnotation);
    }
    let signed1 = &pdf[..gap_start];
    let signed2 = &pdf[gap_start + gap_len..end2];
    let in_signed = |needle: &[u8]| contains(signed1, needle) || contains(signed2, needle);

    Ok(Verdict {
        signed_ranges: [
            (0, gap_start),
            (gap_start + gap_len, end2 - (gap_start + gap_len)),
        ],
        contents_gap: (gap_start, gap_len),
        signed_has_annots: in_signed(b"/Annots") || in_signed(b"/Widget"),
        signed_has_acroform: in_signed(b"/AcroForm"),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;

    /// Build a structurally valid signed PDF: two-pass, because
    /// the ByteRange numbers' own length shifts the offsets.
    /// `extra_signed` is inserted into the signed region,
    /// `trailing` after the signed region.
    pub(crate) fn build_pdf(extra_signed: &[u8], trailing: &[u8]) -> Vec<u8> {
        let contents = "<00112233445566778899aabbccddeeff>";
        let mut ranges = [0usize; 4];
        loop {
            let mut pdf = Vec::new();
            pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\n");
            pdf.extend_from_slice(extra_signed);
            pdf.extend_from_slice(b"2 0 obj<</Type/Sig/ByteRange[");
            pdf.extend_from_slice(
                alloc::format!("{} {} {} {}", ranges[0], ranges[1], ranges[2], ranges[3])
                    .as_bytes(),
            );
            pdf.extend_from_slice(b"]/Contents");
            let gap_start = pdf.len();
            pdf.extend_from_slice(contents.as_bytes());
            let gap_end = pdf.len();
            pdf.extend_from_slice(b">>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n");
            let end = pdf.len();
            let next = [0, gap_start, gap_end, end - gap_end];
            if next == ranges {
                pdf.extend_from_slice(trailing);
                return pdf;
            }
            ranges = next;
        }
    }

    #[test]
    fn valid_document_passes() {
        let pdf = build_pdf(b"", b"");
        let v = verify_structure(&pdf).unwrap();
        assert_eq!(v.signed_ranges[0].0, 0);
        assert_eq!(v.signed_ranges[1].0 + v.signed_ranges[1].1, pdf.len());
        assert!(!v.signed_has_annots && !v.signed_has_acroform);
    }

    #[test]
    fn signed_annotations_reported_not_rejected() {
        let pdf = build_pdf(
            b"3 0 obj<</Annots[4 0 R]/AcroForm<</Fields[]>>>>endobj\n",
            b"",
        );
        let v = verify_structure(&pdf).unwrap();
        assert!(v.signed_has_annots && v.signed_has_acroform);
    }

    #[test]
    fn hide_trailing_incremental_update_rejected() {
        let pdf = build_pdf(b"", b"5 0 obj<</Type/Catalog/Pages 9 0 R>>endobj\n%%EOF\n");
        assert_eq!(verify_structure(&pdf), Err(Error::TrailingContent));
        // Trailing annotation object alone (overlay attack).
        let pdf = build_pdf(b"", b"6 0 obj<</Subtype/Widget/Rect[0 0 9 9]>>endobj\n");
        assert_eq!(verify_structure(&pdf), Err(Error::UnsignedAnnotation));
    }

    #[test]
    fn replace_and_overlap_shapes_rejected() {
        // Pure range core: unsigned prefix, overlap, out of bounds,
        // overflow.
        assert_eq!(
            validate_ranges(10, 100, 200, 50, 250),
            Err(Error::UnsignedRegion)
        );
        assert_eq!(
            validate_ranges(0, 100, 50, 200, 250),
            Err(Error::OverlappingRanges)
        );
        assert_eq!(
            validate_ranges(0, 100, 150, 200, 250),
            Err(Error::RangeOutOfBounds)
        );
        assert_eq!(
            validate_ranges(0, u64::MAX, 10, 10, 250),
            Err(Error::RangeOutOfBounds)
        );
        assert_eq!(validate_ranges(0, 100, 132, 118, 250), Ok((100, 32)));
    }

    #[test]
    fn gap_must_be_exactly_hex_contents() {
        // Replace the contents hex with an object reference hiding
        // in the gap: same length, not hex.
        let mut pdf = build_pdf(b"", b"");
        let pos = find_all(&pdf, b"<0011")[0];
        pdf[pos + 1] = b'/';
        assert_eq!(verify_structure(&pdf), Err(Error::ContentsGapMismatch));
    }

    #[test]
    fn no_signature_and_multiple_signatures() {
        assert_eq!(
            verify_structure(b"%PDF-1.7\n%%EOF\n"),
            Err(Error::NoSignature)
        );
        let mut pdf = build_pdf(b"", b"");
        pdf.extend_from_slice(b"/ByteRange[0 1 2 3]");
        assert_eq!(verify_structure(&pdf), Err(Error::MultipleSignatures));
        let _ = vec![0u8; 0];
    }
}
