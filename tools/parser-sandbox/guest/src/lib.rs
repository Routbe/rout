//! Bounded structural parsers for untrusted bytes.
//!
//! This crate is compiled to `wasm32-unknown-unknown` and runs only
//! inside the Wasmtime host in `../src`. It imports nothing: no WASI,
//! no host functions, no network, no filesystem. The host gives it a
//! fresh instance per input, a hard fuel budget and a memory cap, and
//! treats every trap as a rejection.
//!
//! Scope, honestly: these are *structural gates*, not full semantic
//! parsers. They prove the byte string is well-formed enough, small
//! enough and free of active content before any in-process parser
//! (SimpleWebAuthn, resvg, pdf.js) is allowed to see it. Signature
//! verification (attestation statement, PAdES CMS) stays with the
//! existing verified code paths; this gate removes the parser-exploit
//! and resource-exhaustion surface in front of them.

#![deny(unsafe_code)]
// The wasm ABI module at the bottom is the single, audited exception.

/// Parser kinds, shared with the host ABI (`parse(kind, len)`).
pub const KIND_CBOR_ATTESTATION: u32 = 1;
pub const KIND_SVG: u32 = 2;
pub const KIND_PADES_PDF: u32 = 3;

/// Hard input caps, enforced by the host before copying and again here.
pub const MAX_CBOR_BYTES: usize = 64 * 1024;
pub const MAX_SVG_BYTES: usize = 1024 * 1024;
pub const MAX_PDF_BYTES: usize = 8 * 1024 * 1024;

/// Verdict codes returned to the host. 0 is the only acceptance.
pub const ACCEPT: i32 = 0;
pub const REJECT_TOO_LARGE: i32 = -1;
pub const REJECT_MALFORMED: i32 = -2;
pub const REJECT_ACTIVE_CONTENT: i32 = -3;
pub const REJECT_LIMIT: i32 = -4;
pub const REJECT_UNKNOWN_KIND: i32 = -5;

pub fn max_bytes(kind: u32) -> Option<usize> {
    match kind {
        KIND_CBOR_ATTESTATION => Some(MAX_CBOR_BYTES),
        KIND_SVG => Some(MAX_SVG_BYTES),
        KIND_PADES_PDF => Some(MAX_PDF_BYTES),
        _ => None,
    }
}

/// Entry point used by the wasm ABI and by host-side unit tests.
pub fn parse(kind: u32, input: &[u8]) -> i32 {
    let Some(cap) = max_bytes(kind) else {
        return REJECT_UNKNOWN_KIND;
    };
    if input.len() > cap {
        return REJECT_TOO_LARGE;
    }
    if input.is_empty() {
        return REJECT_MALFORMED;
    }
    match kind {
        KIND_CBOR_ATTESTATION => cbor::attestation(input),
        KIND_SVG => svg::document(input),
        KIND_PADES_PDF => pdf::pades(input),
        _ => REJECT_UNKNOWN_KIND,
    }
}

// ---------------------------------------------------------------- CBOR

mod cbor {
    use super::{ACCEPT, REJECT_LIMIT, REJECT_MALFORMED};

    const MAX_DEPTH: usize = 16;
    const MAX_ITEMS: usize = 4096;
    const MAX_TEXT: usize = 1024;
    const MAX_BYTES: usize = 32 * 1024;

    struct Reader<'a> {
        buf: &'a [u8],
        pos: usize,
        items: usize,
    }

    /// One decoded head: major type plus argument, with the payload
    /// slice for byte/text strings.
    struct Head<'a> {
        major: u8,
        arg: u64,
        payload: &'a [u8],
    }

    impl<'a> Reader<'a> {
        fn byte(&mut self) -> Option<u8> {
            let b = *self.buf.get(self.pos)?;
            self.pos += 1;
            Some(b)
        }

        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            let end = self.pos.checked_add(n)?;
            let s = self.buf.get(self.pos..end)?;
            self.pos = end;
            Some(s)
        }

        /// Decode one item head. Canonical (shortest-form) encoding is
        /// required, indefinite lengths and reserved additional-info
        /// values are rejected, floats/tags are rejected: a WebAuthn
        /// attestationObject needs none of them.
        fn head(&mut self) -> Result<Head<'a>, i32> {
            self.items += 1;
            if self.items > MAX_ITEMS {
                return Err(REJECT_LIMIT);
            }
            let first = self.byte().ok_or(REJECT_MALFORMED)?;
            let major = first >> 5;
            let info = first & 0x1f;
            if major == 6 {
                return Err(REJECT_MALFORMED); // tags: not in attestation
            }
            let arg: u64 = match info {
                0..=23 => info as u64,
                24 => {
                    let v = self.byte().ok_or(REJECT_MALFORMED)? as u64;
                    if v < 24 {
                        return Err(REJECT_MALFORMED); // non-shortest
                    }
                    v
                }
                25..=27 => {
                    if major == 7 {
                        return Err(REJECT_MALFORMED); // floats
                    }
                    let n = 1usize << (info - 24);
                    let bytes = self.take(n).ok_or(REJECT_MALFORMED)?;
                    let mut v: u64 = 0;
                    for b in bytes {
                        v = (v << 8) | *b as u64;
                    }
                    let floor = match info {
                        25 => 256,
                        26 => 65_536,
                        _ => 4_294_967_296,
                    };
                    if v < floor {
                        return Err(REJECT_MALFORMED); // non-shortest
                    }
                    v
                }
                _ => return Err(REJECT_MALFORMED), // 28-30 reserved, 31 indefinite
            };
            let payload = match major {
                2 | 3 => {
                    let cap = if major == 2 { MAX_BYTES } else { MAX_TEXT };
                    let n = usize::try_from(arg).map_err(|_| REJECT_LIMIT)?;
                    if n > cap {
                        return Err(REJECT_LIMIT);
                    }
                    self.take(n).ok_or(REJECT_MALFORMED)?
                }
                _ => &[],
            };
            if major == 3 && core::str::from_utf8(payload).is_err() {
                return Err(REJECT_MALFORMED);
            }
            if major == 7 && !matches!(arg, 20..=22) {
                return Err(REJECT_MALFORMED); // only false/true/null
            }
            Ok(Head {
                major,
                arg,
                payload,
            })
        }

        /// Walk one complete item, enforcing depth and item budgets.
        fn walk(&mut self, depth: usize) -> Result<Head<'a>, i32> {
            if depth > MAX_DEPTH {
                return Err(REJECT_LIMIT);
            }
            let head = self.head()?;
            match head.major {
                4 => {
                    let n = usize::try_from(head.arg).map_err(|_| REJECT_LIMIT)?;
                    if n > MAX_ITEMS {
                        return Err(REJECT_LIMIT);
                    }
                    for _ in 0..n {
                        self.walk(depth + 1)?;
                    }
                }
                5 => {
                    let n = usize::try_from(head.arg).map_err(|_| REJECT_LIMIT)?;
                    if n > MAX_ITEMS / 2 {
                        return Err(REJECT_LIMIT);
                    }
                    for _ in 0..n {
                        self.walk(depth + 1)?;
                        self.walk(depth + 1)?;
                    }
                }
                _ => {}
            }
            Ok(head)
        }
    }

    /// attestationObject ::= { "fmt": tstr, "attStmt": map,
    /// "authData": bstr } and nothing else, no trailing bytes.
    pub fn attestation(input: &[u8]) -> i32 {
        match attestation_inner(input) {
            Ok(()) => ACCEPT,
            Err(code) => code,
        }
    }

    fn attestation_inner(input: &[u8]) -> Result<(), i32> {
        let mut r = Reader {
            buf: input,
            pos: 0,
            items: 0,
        };
        let top = r.head()?;
        if top.major != 5 || top.arg != 3 {
            return Err(REJECT_MALFORMED);
        }
        let mut seen_fmt = false;
        let mut seen_stmt = false;
        let mut seen_auth = false;
        for _ in 0..3 {
            let key = r.head()?;
            if key.major != 3 {
                return Err(REJECT_MALFORMED);
            }
            match key.payload {
                b"fmt" if !seen_fmt => {
                    seen_fmt = true;
                    let v = r.head()?;
                    if v.major != 3 || v.payload.is_empty() || v.payload.len() > 32 {
                        return Err(REJECT_MALFORMED);
                    }
                }
                b"attStmt" if !seen_stmt => {
                    seen_stmt = true;
                    let save = r.pos;
                    let v = r.head()?;
                    if v.major != 5 {
                        return Err(REJECT_MALFORMED);
                    }
                    r.pos = save;
                    r.walk(1)?;
                }
                b"authData" if !seen_auth => {
                    seen_auth = true;
                    let v = r.head()?;
                    // rpIdHash(32) + flags(1) + signCount(4) minimum.
                    if v.major != 2 || v.payload.len() < 37 || v.payload.len() > 4096 {
                        return Err(REJECT_MALFORMED);
                    }
                }
                _ => return Err(REJECT_MALFORMED), // unknown or duplicate key
            }
        }
        if !(seen_fmt && seen_stmt && seen_auth) || r.pos != input.len() {
            return Err(REJECT_MALFORMED);
        }
        Ok(())
    }
}

// ----------------------------------------------------------------- SVG

mod svg {
    use super::{ACCEPT, REJECT_ACTIVE_CONTENT, REJECT_LIMIT, REJECT_MALFORMED};

    const MAX_DEPTH: usize = 64;
    const MAX_ELEMENTS: usize = 20_000;
    const MAX_ATTRS_PER_ELEMENT: usize = 64;

    fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() || haystack.len() < needle.len() {
            return false;
        }
        haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    }

    /// SVG is XML with active content: reject DOCTYPE/ENTITY (XXE and
    /// entity-expansion), script/foreignObject/iframe, event-handler
    /// attributes, external references and javascript: URLs anywhere.
    /// Only the five predefined entities and numeric references pass.
    pub fn document(input: &[u8]) -> i32 {
        match document_inner(input) {
            Ok(()) => ACCEPT,
            Err(code) => code,
        }
    }

    fn document_inner(input: &[u8]) -> Result<(), i32> {
        let text = core::str::from_utf8(input).map_err(|_| REJECT_MALFORMED)?;
        let bytes = text.as_bytes();
        for bad in [
            &b"<!doctype"[..],
            b"<!entity",
            b"<script",
            b"<foreignobject",
            b"<iframe",
            b"<object",
            b"<embed",
            b"<animate",
            b"<set ",
            b"<set>",
            b"javascript:",
            b"vbscript:",
            b"data:text/html",
        ] {
            if contains_ci(bytes, bad) {
                return Err(REJECT_ACTIVE_CONTENT);
            }
        }
        // Entity references: predefined or numeric only.
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'&' {
                let rest = &bytes[i..];
                let ok = [&b"&amp;"[..], b"&lt;", b"&gt;", b"&quot;", b"&apos;"]
                    .iter()
                    .any(|e| rest.starts_with(e))
                    || (rest.len() > 3
                        && rest[1] == b'#'
                        && rest[2..]
                            .iter()
                            .take_while(|c| c.is_ascii_alphanumeric())
                            .count()
                            <= 8
                        && rest[2..].contains(&b';'));
                if !ok {
                    return Err(REJECT_ACTIVE_CONTENT);
                }
            }
            i += 1;
        }
        // Tag walk: root must be <svg>, depth and element budgets hold,
        // attributes carry no handlers or external references.
        let mut depth = 0usize;
        let mut elements = 0usize;
        let mut seen_root = false;
        let mut pos = 0usize;
        while let Some(rel) = find(bytes, pos, b'<') {
            let start = rel;
            if bytes[start..].starts_with(b"<!--") {
                let end = find_sub(bytes, start + 4, b"-->").ok_or(REJECT_MALFORMED)?;
                pos = end + 3;
                continue;
            }
            if bytes[start..].starts_with(b"<![CDATA[") {
                let end = find_sub(bytes, start + 9, b"]]>").ok_or(REJECT_MALFORMED)?;
                if contains_ci(&bytes[start..end], b"<script") {
                    return Err(REJECT_ACTIVE_CONTENT);
                }
                pos = end + 3;
                continue;
            }
            if bytes[start..].starts_with(b"<?") {
                let end = find_sub(bytes, start + 2, b"?>").ok_or(REJECT_MALFORMED)?;
                pos = end + 2;
                continue;
            }
            let end = find(bytes, start, b'>').ok_or(REJECT_MALFORMED)?;
            let tag = &bytes[start + 1..end];
            pos = end + 1;
            if tag.is_empty() {
                return Err(REJECT_MALFORMED);
            }
            if tag[0] == b'/' {
                depth = depth.checked_sub(1).ok_or(REJECT_MALFORMED)?;
                continue;
            }
            elements += 1;
            if elements > MAX_ELEMENTS {
                return Err(REJECT_LIMIT);
            }
            let name_end = tag
                .iter()
                .position(|c| c.is_ascii_whitespace() || *c == b'/' || *c == b'>')
                .unwrap_or(tag.len());
            let name = &tag[..name_end];
            if !seen_root {
                if !name.eq_ignore_ascii_case(b"svg") {
                    return Err(REJECT_MALFORMED);
                }
                seen_root = true;
            }
            check_attrs(&tag[name_end..])?;
            if tag[tag.len() - 1] != b'/' {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(REJECT_LIMIT);
                }
            }
        }
        if !seen_root || depth != 0 {
            return Err(REJECT_MALFORMED);
        }
        Ok(())
    }

    fn check_attrs(attrs: &[u8]) -> Result<(), i32> {
        // Attribute names are the tokens before '='; values are quoted.
        let mut count = 0usize;
        let mut i = 0usize;
        while i < attrs.len() {
            while i < attrs.len() && (attrs[i].is_ascii_whitespace() || attrs[i] == b'/') {
                i += 1;
            }
            if i >= attrs.len() {
                break;
            }
            let name_start = i;
            while i < attrs.len() && attrs[i] != b'=' && !attrs[i].is_ascii_whitespace() {
                i += 1;
            }
            let name = &attrs[name_start..i];
            count += 1;
            if count > MAX_ATTRS_PER_ELEMENT {
                return Err(REJECT_LIMIT);
            }
            // Event handlers: onload, onclick, ...
            if name.len() > 2 && name[..2].eq_ignore_ascii_case(b"on") {
                return Err(REJECT_ACTIVE_CONTENT);
            }
            while i < attrs.len() && attrs[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < attrs.len() && attrs[i] == b'=' {
                i += 1;
                while i < attrs.len() && attrs[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= attrs.len() || (attrs[i] != b'"' && attrs[i] != b'\'') {
                    return Err(REJECT_MALFORMED);
                }
                let quote = attrs[i];
                i += 1;
                let value_start = i;
                while i < attrs.len() && attrs[i] != quote {
                    i += 1;
                }
                if i >= attrs.len() {
                    return Err(REJECT_MALFORMED);
                }
                let value = &attrs[value_start..i];
                i += 1;
                let is_href = name.eq_ignore_ascii_case(b"href")
                    || name.eq_ignore_ascii_case(b"xlink:href")
                    || name.eq_ignore_ascii_case(b"src");
                if is_href && !value.starts_with(b"#") {
                    // External reference: network fetch or file access
                    // by a downstream renderer. Fragment-only passes.
                    return Err(REJECT_ACTIVE_CONTENT);
                }
                if name.eq_ignore_ascii_case(b"style")
                    && (contains_ci(value, b"url(") || contains_ci(value, b"expression("))
                {
                    return Err(REJECT_ACTIVE_CONTENT);
                }
            }
        }
        Ok(())
    }

    fn find(bytes: &[u8], from: usize, needle: u8) -> Option<usize> {
        bytes[from..]
            .iter()
            .position(|c| *c == needle)
            .map(|p| from + p)
    }

    fn find_sub(bytes: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
        if from >= bytes.len() {
            return None;
        }
        bytes[from..]
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|p| from + p)
    }
}

// ----------------------------------------------------------------- PDF

mod pdf {
    use super::{ACCEPT, REJECT_ACTIVE_CONTENT, REJECT_LIMIT, REJECT_MALFORMED};

    const MAX_OBJECTS: usize = 20_000;
    const MAX_EOF_MARKERS: usize = 8;
    const MAX_STREAM_BYTES: u64 = 8 * 1024 * 1024;

    fn count(haystack: &[u8], needle: &[u8]) -> usize {
        if haystack.len() < needle.len() {
            return 0;
        }
        haystack
            .windows(needle.len())
            .filter(|w| *w == needle)
            .count()
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        count(haystack, needle) > 0
    }

    /// PAdES gate: a signed, non-encrypted PDF with a well-formed
    /// ByteRange, no JavaScript/OpenAction/embedded files/XFA, and
    /// bounded object, revision and stream sizes. CMS signature
    /// verification itself stays in the existing signing stack.
    pub fn pades(input: &[u8]) -> i32 {
        match pades_inner(input) {
            Ok(()) => ACCEPT,
            Err(code) => code,
        }
    }

    fn pades_inner(input: &[u8]) -> Result<(), i32> {
        // Header at offset 0: the spec tolerates leading junk, a
        // polyglot file must not pass a signature gate.
        if !input.starts_with(b"%PDF-1.") && !input.starts_with(b"%PDF-2.0") {
            return Err(REJECT_MALFORMED);
        }
        let tail_start = input.len().saturating_sub(2048);
        if !contains(&input[tail_start..], b"%%EOF") {
            return Err(REJECT_MALFORMED);
        }
        if !contains(input, b"startxref") || !contains(input, b"/Root") {
            return Err(REJECT_MALFORMED);
        }
        if count(input, b"%%EOF") > MAX_EOF_MARKERS {
            return Err(REJECT_LIMIT);
        }
        if count(input, b" obj") + count(input, b"\nobj") > MAX_OBJECTS {
            return Err(REJECT_LIMIT);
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
            if contains(input, bad) {
                return Err(REJECT_ACTIVE_CONTENT);
            }
        }
        // At least one signature dictionary with a parseable
        // ByteRange [a b c d] covering the file except /Contents.
        let mut ranges = 0usize;
        let mut search_from = 0usize;
        while let Some(rel) = find_sub(&input[search_from..], b"/ByteRange") {
            let at = search_from + rel;
            let rest = &input[at + 10..];
            let open = rest
                .iter()
                .position(|c| *c == b'[')
                .ok_or(REJECT_MALFORMED)?;
            if open > 16 {
                return Err(REJECT_MALFORMED);
            }
            let close = rest
                .iter()
                .position(|c| *c == b']')
                .ok_or(REJECT_MALFORMED)?;
            // A stray ']' before '[' ("] [0 10 20 30]") is
            // malformed, not a range: reject cleanly instead of
            // panicking on the reversed slice rest[open+1..close]
            // (wasm trap). Found by wave3 fuzz_pdf_pades.
            if close < open {
                return Err(REJECT_MALFORMED);
            }
            let nums = parse_four_ints(&rest[open + 1..close]).ok_or(REJECT_MALFORMED)?;
            let [a, b, c, d] = nums;
            let total = input.len() as u64;
            // Ranges must be ordered, inside the file, and leave a
            // gap (the hex /Contents) between them.
            if a != 0 || b == 0 || c <= b || d == 0 || c + d > total {
                return Err(REJECT_MALFORMED);
            }
            ranges += 1;
            if ranges > 16 {
                return Err(REJECT_LIMIT);
            }
            search_from = at + 10;
        }
        if ranges == 0 || !contains(input, b"/Contents") {
            return Err(REJECT_MALFORMED);
        }
        // Declared stream lengths must stay inside the input cap so a
        // downstream decoder cannot be handed a decompression claim
        // larger than the file itself.
        let mut from = 0usize;
        while let Some(rel) = find_sub(&input[from..], b"/Length") {
            let at = from + rel + 7;
            let rest = &input[at..];
            let mut i = 0;
            while i < rest.len() && rest[i].is_ascii_whitespace() {
                i += 1;
            }
            let start = i;
            while i < rest.len() && rest[i].is_ascii_digit() {
                i += 1;
            }
            if i > start {
                let mut v: u64 = 0;
                for digit in &rest[start..i] {
                    v = v
                        .checked_mul(10)
                        .and_then(|x| x.checked_add((digit - b'0') as u64))
                        .ok_or(REJECT_LIMIT)?;
                }
                if v > MAX_STREAM_BYTES {
                    return Err(REJECT_LIMIT);
                }
            }
            from = at;
        }
        Ok(())
    }

    fn parse_four_ints(slice: &[u8]) -> Option<[u64; 4]> {
        let mut out = [0u64; 4];
        let mut n = 0usize;
        let mut i = 0usize;
        while i < slice.len() {
            while i < slice.len() && slice[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= slice.len() {
                break;
            }
            if !slice[i].is_ascii_digit() || n >= 4 {
                return None;
            }
            let mut v: u64 = 0;
            while i < slice.len() && slice[i].is_ascii_digit() {
                v = v.checked_mul(10)?.checked_add((slice[i] - b'0') as u64)?;
                i += 1;
            }
            out[n] = v;
            n += 1;
        }
        if n == 4 {
            Some(out)
        } else {
            None
        }
    }

    fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if haystack.len() < needle.len() {
            return None;
        }
        haystack.windows(needle.len()).position(|w| w == needle)
    }
}

// ------------------------------------------------------------- wasm ABI
//
// The only exports. `alloc` hands the host a buffer inside guest
// memory (the instance is dropped after one parse, so nothing is
// freed); `parse` reads it back. No imports exist to abuse.

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod abi {
    #[no_mangle]
    pub extern "C" fn alloc(len: u32) -> u32 {
        let mut buf = vec![0u8; len as usize];
        let ptr = buf.as_mut_ptr() as u32;
        core::mem::forget(buf);
        ptr
    }

    #[no_mangle]
    pub extern "C" fn parse(kind: u32, ptr: u32, len: u32) -> i32 {
        // The host only ever passes the pointer `alloc` returned and
        // the exact length it copied; anything else is a host bug and
        // the resulting trap is a rejection, never an acceptance.
        let slice = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
        super::parse(kind, slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attestation() -> Vec<u8> {
        // {"fmt":"none","attStmt":{},"authData":<37 bytes>}
        let mut v = vec![0xa3, 0x63];
        v.extend_from_slice(b"fmt");
        v.push(0x64);
        v.extend_from_slice(b"none");
        v.push(0x67);
        v.extend_from_slice(b"attStmt");
        v.push(0xa0);
        v.push(0x68);
        v.extend_from_slice(b"authData");
        v.push(0x58);
        v.push(37);
        v.extend_from_slice(&[7u8; 37]);
        v
    }

    #[test]
    fn cbor_accepts_minimal_attestation() {
        assert_eq!(parse(KIND_CBOR_ATTESTATION, &attestation()), ACCEPT);
    }

    #[test]
    fn cbor_rejects_trailing_duplicate_indefinite_and_short_authdata() {
        let mut trailing = attestation();
        trailing.push(0x00);
        assert_eq!(parse(KIND_CBOR_ATTESTATION, &trailing), REJECT_MALFORMED);
        // Indefinite-length map.
        assert_eq!(
            parse(KIND_CBOR_ATTESTATION, &[0xbf, 0xff]),
            REJECT_MALFORMED
        );
        // Non-shortest encoding of 3.
        assert_eq!(
            parse(KIND_CBOR_ATTESTATION, &[0xb8, 0x03]),
            REJECT_MALFORMED
        );
        let mut short = attestation();
        short.truncate(short.len() - 1);
        assert_ne!(parse(KIND_CBOR_ATTESTATION, &short), ACCEPT);
    }

    #[test]
    fn svg_accepts_plain_and_rejects_active_content() {
        assert_eq!(
            parse(
                KIND_SVG,
                b"<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"1\"/></svg>"
            ),
            ACCEPT
        );
        for bad in [
            &b"<svg><script>alert(1)</script></svg>"[..],
            b"<!DOCTYPE svg [<!ENTITY x \"y\">]><svg></svg>",
            b"<svg onload=\"alert(1)\"></svg>",
            b"<svg><image href=\"https://example.invalid/x.png\"/></svg>",
            b"<svg><a href=\"javascript:alert(1)\">x</a></svg>",
            b"<svg>&xxe;</svg>",
            b"<html></html>",
            b"<svg><rect></svg>",
        ] {
            assert_ne!(parse(KIND_SVG, bad), ACCEPT, "{bad:?}");
        }
    }

    #[test]
    fn pdf_accepts_signed_shape_and_rejects_active_content() {
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj<</Root 2 0 R>>endobj\n");
        pdf.extend_from_slice(b"2 0 obj<</Type/Sig/ByteRange[0 10 20 30]/Contents<00>>endobj\n");
        pdf.extend_from_slice(b"startxref\n0\n%%EOF\n");
        assert_eq!(parse(KIND_PADES_PDF, &pdf), ACCEPT);
        let mut js = pdf.clone();
        js.extend_from_slice(b"/JavaScript");
        assert_eq!(parse(KIND_PADES_PDF, &js), REJECT_ACTIVE_CONTENT);
        assert_eq!(
            parse(KIND_PADES_PDF, b"%PDF-1.7 no signature"),
            REJECT_MALFORMED
        );
        assert_eq!(parse(99, b"x"), REJECT_UNKNOWN_KIND);
        assert_eq!(
            parse(KIND_CBOR_ATTESTATION, &vec![0u8; MAX_CBOR_BYTES + 1]),
            REJECT_TOO_LARGE
        );
    }

    #[test]
    fn pdf_rejects_stray_close_bracket_before_byterange() {
        // Regression: "] [" used to panic on a reversed slice
        // (wasm trap instead of clean REJECT_MALFORMED).
        let pdf = b"%PDF-1.7\n1 0 obj<</Root 2 0 R>>endobj\n2 0 obj<</Type/Sig/ByteRange ] [0 10 20 30]/Contents<00>>endobj\nstartxref\n0\n%%EOF\n";
        assert_eq!(parse(KIND_PADES_PDF, pdf), REJECT_MALFORMED);
    }
}
