//! Differential fuzz: production strict DER reader
//! (`rout_crypto_core::pades_ers::der_parse`/`der_children`,
//! the PAdES/ERS verification path) vs an independently written
//! X.690 strict-profile reference. Accept/reject must agree
//! exactly, accepted nodes must re-encode via production
//! `der_tlv` to the identical bytes, and constructed children
//! must tile exactly iff the reference tiling succeeds.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::pades_ers::{der_children, der_parse, der_tlv};

/// Reference: one TLV covering all input; tag number < 31;
/// definite minimal length, length-of-length <= 4, long form
/// only for len >= 128, no leading zero length octet.
/// Returns (tag, header_len, content_len).
fn reference(data: &[u8]) -> Option<(u8, usize, usize)> {
    let (&tag, rest) = data.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, header) = if first < 0x80 {
        (first as usize, 2usize)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..n] {
            len = len.checked_mul(256)?.checked_add(b as usize)?;
        }
        if len < 128 {
            return None;
        }
        (len, 2 + n)
    };
    if header.checked_add(len)? != data.len() {
        return None;
    }
    Some((tag, header, len))
}

/// Reference tiling of a constructed node's content.
fn reference_children(data: &[u8], header: usize, len: usize) -> Option<Vec<usize>> {
    let mut sizes = Vec::new();
    let mut at = header;
    let end = header + len;
    while at < end {
        // Reuse the reference on the remaining slice, but only
        // its header/length shape: a child need not cover the
        // rest, so parse its declared total directly.
        let slice = &data[at..end];
        let (&tag, rest) = slice.split_first()?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (&first, rest) = rest.split_first()?;
        let (clen, cheader) = if first < 0x80 {
            (first as usize, 2usize)
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
                return None;
            }
            let mut l = 0usize;
            for &b in &rest[..n] {
                l = l.checked_mul(256)?.checked_add(b as usize)?;
            }
            if l < 128 {
                return None;
            }
            (l, 2 + n)
        };
        let total = cheader.checked_add(clen)?;
        if at + total > end {
            return None;
        }
        sizes.push(total);
        at += total;
        if sizes.len() > 1024 {
            return None;
        }
    }
    if at == end {
        Some(sizes)
    } else {
        None
    }
}

fuzz_target!(|data: &[u8]| {
    let prod = der_parse(data);
    let reference = reference(data);
    assert_eq!(
        prod.is_ok(),
        reference.is_some(),
        "DER divergence prod={:?} ref={:?} input={data:02x?}",
        prod.as_ref().map(|n| (n.tag, n.header_len, n.len)),
        reference
    );
    if let (Ok(node), Some((tag, header, len))) = (&prod, reference) {
        assert_eq!((node.tag, node.header_len, node.len), (tag, header, len));
        assert_eq!(der_tlv(node.tag, node.content(data)), data);
        if node.tag & 0x20 != 0 {
            let prod_children = der_children(data, node);
            let ref_children = reference_children(data, header, len);
            assert_eq!(
                prod_children.is_ok(),
                ref_children.is_some(),
                "DER children tiling divergence input={data:02x?}"
            );
            if let (Ok(children), Some(sizes)) = (prod_children, ref_children) {
                let prod_sizes: Vec<usize> = children.iter().map(|c| c.total_len()).collect();
                assert_eq!(prod_sizes, sizes);
            }
        }
    }
});
