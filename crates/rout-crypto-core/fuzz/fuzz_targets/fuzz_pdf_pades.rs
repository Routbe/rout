//! Differential fuzz: production PAdES PDF gate
//! (`rout_parsers::parse(KIND_PADES_PDF)`, parser-sandbox guest)
//! vs an independently written reference of the same profile:
//! header at 0, %%EOF in tail, startxref + /Root, no active
//! content tokens, >=1 well-formed /ByteRange with /Contents,
//! bounded /Length claims, object/revision budgets.
//! Accept/reject must agree exactly.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_parsers::{parse, ACCEPT, KIND_PADES_PDF};

fn count(h: &[u8], n: &[u8]) -> usize {
    if h.len() < n.len() {
        return 0;
    }
    h.windows(n.len()).filter(|w| *w == n).count()
}
fn has(h: &[u8], n: &[u8]) -> bool {
    count(h, n) > 0
}
fn find_from(h: &[u8], n: &[u8], from: usize) -> Option<usize> {
    h.get(from..)?
        .windows(n.len())
        .position(|w| w == n)
        .map(|p| p + from)
}

fn reference(input: &[u8]) -> bool {
    if input.is_empty() || input.len() > 8 * 1024 * 1024 {
        return false;
    }
    if !input.starts_with(b"%PDF-1.") && !input.starts_with(b"%PDF-2.0") {
        return false;
    }
    let tail = &input[input.len().saturating_sub(2048)..];
    if !has(tail, b"%%EOF") || !has(input, b"startxref") || !has(input, b"/Root") {
        return false;
    }
    if count(input, b"%%EOF") > 8 {
        return false;
    }
    if count(input, b" obj") + count(input, b"\nobj") > 20_000 {
        return false;
    }
    for bad in [
        &b"/JavaScript"[..],
        b"/JS",
        b"/OpenAction",
        b"/EmbeddedFile",
        b"/Launch",
        b"/RichMedia",
        b"/XFA",
        b"/Encrypt",
        b"/AA",
    ] {
        if has(input, bad) {
            return false;
        }
    }
    // Every /ByteRange must parse as [0 b c d], 0<b<c, c+d<=len.
    let mut ranges = 0usize;
    let mut from = 0usize;
    while let Some(at) = find_from(input, b"/ByteRange", from) {
        let rest = &input[at + 10..];
        let Some(open) = rest.iter().position(|c| *c == b'[') else {
            return false;
        };
        if open > 16 {
            return false;
        }
        let Some(close) = rest.iter().position(|c| *c == b']') else {
            return false;
        };
        if close < open {
            return false;
        }
        let inner = &rest[open + 1..close];
        let mut nums: Vec<u64> = Vec::new();
        for tok in inner.split(|c: &u8| c.is_ascii_whitespace()) {
            if tok.is_empty() {
                continue;
            }
            if !tok.iter().all(|c| c.is_ascii_digit()) {
                return false;
            }
            let mut v: u64 = 0;
            for &d in tok {
                match v
                    .checked_mul(10)
                    .and_then(|x| x.checked_add((d - b'0') as u64))
                {
                    Some(x) => v = x,
                    None => return false,
                }
            }
            nums.push(v);
        }
        if nums.len() != 4 {
            return false;
        }
        let (a, b, c, d) = (nums[0], nums[1], nums[2], nums[3]);
        if a != 0 || b == 0 || c <= b || d == 0 || c + d > input.len() as u64 {
            return false;
        }
        ranges += 1;
        if ranges > 16 {
            return false;
        }
        from = at + 10;
    }
    if ranges == 0 || !has(input, b"/Contents") {
        return false;
    }
    // Declared /Length <int> claims bounded by the input cap.
    let mut from = 0usize;
    while let Some(at) = find_from(input, b"/Length", from) {
        let rest = &input[at + 7..];
        let mut i = 0;
        while i < rest.len() && rest[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        let mut v: u64 = 0;
        while i < rest.len() && rest[i].is_ascii_digit() {
            match v
                .checked_mul(10)
                .and_then(|x| x.checked_add((rest[i] - b'0') as u64))
            {
                Some(x) => v = x,
                None => return false,
            }
            i += 1;
        }
        if i > start && v > 8 * 1024 * 1024 {
            return false;
        }
        from = at + 7;
    }
    true
}

fuzz_target!(|data: &[u8]| {
    let guest = parse(KIND_PADES_PDF, data) == ACCEPT;
    let reference = reference(data);
    assert_eq!(
        guest,
        reference,
        "PDF gate divergence guest={guest} reference={reference} len={}",
        data.len()
    );
    if guest {
        // Accepted implies the active-content tokens are absent
        // under a second, case-sensitive scan.
        for bad in [&b"/JavaScript"[..], b"/OpenAction", b"/Encrypt", b"/XFA"] {
            assert!(!has(data, bad));
        }
    }
});
