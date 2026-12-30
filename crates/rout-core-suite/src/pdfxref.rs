//! Real PDF cross-reference parser: xref tables, xref streams,
//! hybrid files, object streams, incremental revision chains —
//! with hard resource limits and byte-span accounting.
//!
//! This is the layer `pdfsign` v1 deliberately did not have. It
//! parses the document the way a renderer resolves it:
//! `startxref` → newest xref section → `/Prev` chain → object
//! map per revision, where later sections shadow earlier object
//! definitions. Every object a section claims is verified at
//! its claimed offset (`num gen obj` must match the entry), every
//! stream `/Length` must land exactly on `endstream`, object
//! stream headers must be strictly ordered, and every byte of
//! the file is accounted for: header, object definitions, xref
//! sections, trailers, `startxref`/`%%EOF` markers, or pure
//! whitespace. Non-whitespace bytes outside accounted spans are
//! reported as unaccounted — that is where orphan/shadow objects
//! hide, and [`crate::pdfdiff`] classifies them.
//!
//! Stream decoding is FlateDecode only (own bounded DEFLATE
//! inflater, zlib wrapper + Adler-32 verified, PNG/TIFF
//! predictors), because xref/object streams in the wild are
//! Flate; any other filter fails closed instead of being
//! skipped. Encrypted documents (`/Encrypt`) are rejected:
//! decrypting is a separate, explicitly approved layer.
//!
//! Limits are explicit ([`Limits`]) and checked with overflow-
//! safe arithmetic: file size, object count, revision count,
//! decoded-stream size (per stream and total), nesting depth,
//! array/dict/string/name sizes. A hostile PDF hits a named
//! error, never an allocation failure or a panic.
//!
//! Attribution: ROUT / Delplanche.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_file_len: usize,
    pub max_objects: usize,
    pub max_revisions: usize,
    pub max_decoded_stream: usize,
    pub max_total_decoded: usize,
    pub max_depth: usize,
    pub max_array_len: usize,
    pub max_dict_entries: usize,
    pub max_string_len: usize,
    pub max_name_len: usize,
    pub max_objstm_objects: usize,
}

pub const DEFAULT_LIMITS: Limits = Limits {
    max_file_len: 64 * 1024 * 1024,
    max_objects: 100_000,
    max_revisions: 32,
    max_decoded_stream: 16 * 1024 * 1024,
    max_total_decoded: 64 * 1024 * 1024,
    max_depth: 32,
    max_array_len: 8192,
    max_dict_entries: 1024,
    max_string_len: 1024 * 1024,
    max_name_len: 256,
    max_objstm_objects: 4096,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    BadHeader,
    /// No `startxref`/`%%EOF` at the end, or content after the
    /// final `%%EOF`.
    BadEof,
    BadStartxref,
    /// Xref section malformed (table grammar, stream dict, W /
    /// Index fields, entry ranges).
    BadXref,
    /// `/Prev` chain loops or exceeds the revision limit.
    XrefChain,
    BadTrailer,
    /// `/Encrypt` present: encrypted PDFs are out of profile.
    Encrypted,
    /// Object syntax malformed.
    BadObject,
    /// Xref entry offset does not point at the claimed
    /// `num gen obj`.
    XrefOffsetMismatch,
    /// Stream `/Length` does not land on `endstream`, or the
    /// stream dictionary is malformed.
    BadStream,
    /// Filter other than FlateDecode, or bad DecodeParms.
    UnsupportedFilter,
    /// DEFLATE/zlib data corrupt or exceeds decoded limits.
    BadFlate,
    /// Object stream header/contents malformed.
    BadObjectStream,
    /// A named limit was exceeded.
    LimitExceeded,
    /// Duplicate key in a dictionary (renderer ambiguity).
    DuplicateDictKey,
    /// Reference to an object that does not exist (or is free).
    DanglingReference,
}

/// A parsed PDF object value. Stream raw (still-encoded) bytes
/// borrow the file; decode via [`Document::decode_stream`].
#[derive(Debug, Clone, PartialEq)]
pub enum Object<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Name(Vec<u8>),
    Str(Vec<u8>),
    Array(Vec<Object<'a>>),
    Dict(Vec<(Vec<u8>, Object<'a>)>),
    Stream {
        dict: Vec<(Vec<u8>, Object<'a>)>,
        raw: &'a [u8],
    },
    Ref(u32, u16),
}

impl<'a> Object<'a> {
    pub fn as_dict(&self) -> Option<&[(Vec<u8>, Object<'a>)]> {
        match self {
            Object::Dict(d) => Some(d),
            Object::Stream { dict, .. } => Some(dict),
            _ => None,
        }
    }
    pub fn dict_get(&self, key: &[u8]) -> Option<&Object<'a>> {
        self.as_dict()?
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .map(|(_, v)| v)
    }
    pub fn as_ref(&self) -> Option<(u32, u16)> {
        match self {
            Object::Ref(n, g) => Some((*n, *g)),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Object::Int(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_name(&self) -> Option<&[u8]> {
        match self {
            Object::Name(n) => Some(n),
            _ => None,
        }
    }
    pub fn type_name(&self) -> Option<&[u8]> {
        self.dict_get(b"Type")?.as_name()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XrefEntry {
    Free { next: u32, gen: u16 },
    Normal { offset: usize, gen: u16 },
    Compressed { objstm: u32, index: u32 },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Revision<'a> {
    /// Byte offset of this section (xref table or xref stream).
    pub xref_offset: usize,
    pub entries: BTreeMap<u32, XrefEntry>,
    pub trailer: Vec<(Vec<u8>, Object<'a>)>,
    /// Span of the section itself (table+trailer or stream obj).
    pub span: (usize, usize),
}

impl<'a> Revision<'a> {
    pub fn trailer_get(&self, key: &[u8]) -> Option<&Object<'a>> {
        self.trailer
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .map(|(_, v)| v)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectSource {
    Plain { offset: usize },
    Compressed { objstm: u32, index: u32 },
}

/// One object definition as resolved in a revision snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct IndirectObject<'a> {
    pub num: u32,
    pub gen: u16,
    pub object: Object<'a>,
    pub source: ObjectSource,
    /// Revision index (0 = oldest) that introduced this
    /// definition.
    pub introduced_in: usize,
    /// SHA-256 of the raw value bytes (dict+stream for streams,
    /// embedded slice for compressed objects). The diff layer
    /// compares definitions by this hash, so moving an unchanged
    /// object into an object stream is not a change, and any
    /// byte change is.
    pub value_hash: [u8; 32],
    pub value_len: usize,
}

/// Byte range `(start, end)` in the file.
pub type Span = (usize, usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanKind {
    Header,
    ObjectDef,
    XrefSection,
    StartxrefEof,
}

#[derive(Debug)]
pub struct Document<'a> {
    pub pdf: &'a [u8],
    pub version: (u8, u8),
    /// Oldest first.
    pub revisions: Vec<Revision<'a>>,
    /// Object map after each revision (same length as
    /// `revisions`); the last is the rendered document.
    pub snapshots: Vec<BTreeMap<u32, IndirectObject<'a>>>,
    pub accounted: Vec<(usize, usize, SpanKind)>,
    /// Non-whitespace byte ranges outside every accounted span.
    pub unaccounted: Vec<(usize, usize)>,
    pub limits: Limits,
}

impl<'a> Document<'a> {
    pub fn latest(&self) -> &BTreeMap<u32, IndirectObject<'a>> {
        self.snapshots.last().expect("at least one revision")
    }
    pub fn root_ref(&self) -> Option<(u32, u16)> {
        self.revisions.last()?.trailer_get(b"Root")?.as_ref()
    }
    /// Resolve a reference in the latest snapshot.
    pub fn resolve(&self, r: (u32, u16)) -> Option<&IndirectObject<'a>> {
        self.latest().get(&r.0).filter(|o| o.gen == r.1)
    }
    /// Decode a stream object's data under the document limits.
    pub fn decode_stream(&self, obj: &Object<'a>) -> Result<Vec<u8>, Error> {
        match obj {
            Object::Stream { dict, raw } => {
                decode_stream_data(dict, raw, self.limits.max_decoded_stream)
            }
            _ => Err(Error::BadStream),
        }
    }
}

// ----------------------------------------------------------------
// Lexer
// ----------------------------------------------------------------

fn is_ws(b: u8) -> bool {
    matches!(b, 0 | b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}
fn is_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

struct Lexer<'a> {
    data: &'a [u8],
    pos: usize,
    limits: Limits,
}

impl<'a> Lexer<'a> {
    fn skip_ws_comments(&mut self) {
        loop {
            while self.pos < self.data.len() && is_ws(self.data[self.pos]) {
                self.pos += 1;
            }
            if self.pos < self.data.len() && self.data[self.pos] == b'%' {
                while self.pos < self.data.len() && !matches!(self.data[self.pos], b'\r' | b'\n') {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws_comments();
        self.data.get(self.pos).copied()
    }
    fn keyword(&mut self) -> Result<&'a [u8], Error> {
        self.skip_ws_comments();
        let start = self.pos;
        while self.pos < self.data.len()
            && !is_ws(self.data[self.pos])
            && !is_delim(self.data[self.pos])
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(Error::BadObject);
        }
        Ok(&self.data[start..self.pos])
    }
    fn expect_keyword(&mut self, kw: &[u8]) -> Result<(), Error> {
        if self.keyword()? == kw {
            Ok(())
        } else {
            Err(Error::BadObject)
        }
    }
    fn uint(&mut self) -> Result<u64, Error> {
        let kw = self.keyword()?;
        if kw.is_empty() || !kw.iter().all(|b| b.is_ascii_digit()) || kw.len() > 18 {
            return Err(Error::BadObject);
        }
        let mut v: u64 = 0;
        for &b in kw {
            v = v
                .checked_mul(10)
                .and_then(|x| x.checked_add((b - b'0') as u64))
                .ok_or(Error::BadObject)?;
        }
        Ok(v)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Object<'a>, Error> {
        if depth > self.limits.max_depth {
            return Err(Error::LimitExceeded);
        }
        self.skip_ws_comments();
        let start = self.pos;
        let b = *self.data.get(self.pos).ok_or(Error::BadObject)?;
        match b {
            b'<' => {
                if self.data.get(self.pos + 1) == Some(&b'<') {
                    self.pos += 2;
                    self.parse_dict(depth)
                } else {
                    self.parse_hex_string()
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        Some(_) => {
                            if items.len() >= self.limits.max_array_len {
                                return Err(Error::LimitExceeded);
                            }
                            items.push(self.parse_value(depth + 1)?);
                        }
                        None => return Err(Error::BadObject),
                    }
                }
                Ok(Object::Array(items))
            }
            b'/' => Ok(Object::Name(self.parse_name()?)),
            b'(' => Ok(Object::Str(self.parse_literal_string()?)),
            _ => {
                let kw = self.keyword()?;
                match kw {
                    b"true" => Ok(Object::Bool(true)),
                    b"false" => Ok(Object::Bool(false)),
                    b"null" => Ok(Object::Null),
                    _ => {
                        // Number, possibly an indirect reference
                        // `num gen R`: look ahead, backtrack if
                        // the shape does not complete.
                        let first = parse_number(kw)?;
                        if let Object::Int(n) = first {
                            if n >= 0 {
                                let save = self.pos;
                                if let Ok(gen) = self.uint() {
                                    let save2 = self.pos;
                                    if let Ok(r) = self.keyword() {
                                        if r == b"R"
                                            && gen <= u16::MAX as u64
                                            && n <= u32::MAX as i64
                                        {
                                            return Ok(Object::Ref(n as u32, gen as u16));
                                        }
                                    }
                                    self.pos = save2;
                                }
                                self.pos = save;
                            }
                        }
                        let _ = start;
                        Ok(first)
                    }
                }
            }
        }
    }

    fn parse_dict(&mut self, depth: usize) -> Result<Object<'a>, Error> {
        let mut entries: Vec<(Vec<u8>, Object<'a>)> = Vec::new();
        loop {
            self.skip_ws_comments();
            if self.data.get(self.pos) == Some(&b'>') && self.data.get(self.pos + 1) == Some(&b'>')
            {
                self.pos += 2;
                break;
            }
            if entries.len() >= self.limits.max_dict_entries {
                return Err(Error::LimitExceeded);
            }
            if self.peek() != Some(b'/') {
                return Err(Error::BadObject);
            }
            let key = self.parse_name()?;
            if entries.iter().any(|(k, _)| *k == key) {
                return Err(Error::DuplicateDictKey);
            }
            let value = self.parse_value(depth + 1)?;
            entries.push((key, value));
        }
        Ok(Object::Dict(entries))
    }

    fn parse_name(&mut self) -> Result<Vec<u8>, Error> {
        // data[pos] == '/'
        self.pos += 1;
        let mut out = Vec::new();
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            if is_ws(b) || is_delim(b) {
                break;
            }
            if b == b'#' {
                let h = self
                    .data
                    .get(self.pos + 1)
                    .copied()
                    .ok_or(Error::BadObject)?;
                let l = self
                    .data
                    .get(self.pos + 2)
                    .copied()
                    .ok_or(Error::BadObject)?;
                let hv = hex_val(h).ok_or(Error::BadObject)?;
                let lv = hex_val(l).ok_or(Error::BadObject)?;
                out.push((hv << 4) | lv);
                self.pos += 3;
            } else {
                out.push(b);
                self.pos += 1;
            }
            if out.len() > self.limits.max_name_len {
                return Err(Error::LimitExceeded);
            }
        }
        Ok(out)
    }

    fn parse_literal_string(&mut self) -> Result<Vec<u8>, Error> {
        // data[pos] == '('
        self.pos += 1;
        let mut out = Vec::new();
        let mut nesting = 1usize;
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            match b {
                b'\\' => {
                    let e = *self.data.get(self.pos).ok_or(Error::BadObject)?;
                    self.pos += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'(' | b')' | b'\\' => out.push(e),
                        b'\r' => {
                            if self.data.get(self.pos) == Some(&b'\n') {
                                self.pos += 1;
                            }
                        }
                        b'\n' => {}
                        b'0'..=b'7' => {
                            let mut v = (e - b'0') as u32;
                            for _ in 0..2 {
                                match self.data.get(self.pos) {
                                    Some(&d @ b'0'..=b'7') => {
                                        v = v * 8 + (d - b'0') as u32;
                                        self.pos += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push((v & 0xff) as u8);
                        }
                        other => out.push(other),
                    }
                }
                b'(' => {
                    nesting += 1;
                    out.push(b);
                }
                b')' => {
                    nesting -= 1;
                    if nesting == 0 {
                        return Ok(out);
                    }
                    out.push(b);
                }
                b'\r' => {
                    if self.data.get(self.pos) == Some(&b'\n') {
                        self.pos += 1;
                    }
                    out.push(b'\n');
                }
                _ => out.push(b),
            }
            if out.len() > self.limits.max_string_len {
                return Err(Error::LimitExceeded);
            }
        }
        Err(Error::BadObject)
    }

    fn parse_hex_string(&mut self) -> Result<Object<'a>, Error> {
        // data[pos] == '<', not '<<'
        self.pos += 1;
        let mut nibbles: Vec<u8> = Vec::new();
        loop {
            let b = *self.data.get(self.pos).ok_or(Error::BadObject)?;
            self.pos += 1;
            if b == b'>' {
                break;
            }
            if is_ws(b) {
                continue;
            }
            nibbles.push(hex_val(b).ok_or(Error::BadObject)?);
            if nibbles.len() > self.limits.max_string_len * 2 {
                return Err(Error::LimitExceeded);
            }
        }
        if nibbles.len() % 2 == 1 {
            nibbles.push(0);
        }
        Ok(Object::Str(
            nibbles
                .chunks_exact(2)
                .map(|c| (c[0] << 4) | c[1])
                .collect(),
        ))
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strict PDF integer token: optional sign, digits, fits i64.
/// Pure integer arithmetic only — this is the Kani-proven core
/// of [`parse_number`] (the f64 real path is property-tested;
/// symbolic float in CBMC is not feasible).
pub fn parse_integer_token(kw: &[u8]) -> Result<i64, Error> {
    if kw.is_empty() || kw.len() > 32 {
        return Err(Error::BadObject);
    }
    let (neg, digits) = match kw[0] {
        b'-' => (true, &kw[1..]),
        b'+' => (false, &kw[1..]),
        _ => (false, kw),
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(Error::BadObject);
    }
    let mut v: i64 = 0;
    for &b in digits {
        v = v
            .checked_mul(10)
            .and_then(|x| x.checked_add((b - b'0') as i64))
            .ok_or(Error::BadObject)?;
    }
    Ok(if neg { -v } else { v })
}

/// Strict PDF number grammar. Integers must fit i64; reals are
/// decimal with bounded digits (no exponent in PDF).
pub fn parse_number(kw: &[u8]) -> Result<Object<'static>, Error> {
    if kw.is_empty() || kw.len() > 32 {
        return Err(Error::BadObject);
    }
    let mut i = 0usize;
    let neg = match kw[0] {
        b'-' => {
            i = 1;
            true
        }
        b'+' => {
            i = 1;
            false
        }
        _ => false,
    };
    let int_start = i;
    let mut int_val: i64 = 0;
    let mut overflow = false;
    while i < kw.len() && kw[i].is_ascii_digit() {
        let d = (kw[i] - b'0') as i64;
        match int_val.checked_mul(10).and_then(|v| v.checked_add(d)) {
            Some(v) => int_val = v,
            None => overflow = true,
        }
        i += 1;
    }
    let int_digits = i - int_start;
    if i < kw.len() && kw[i] == b'.' {
        i += 1;
        let frac_start = i;
        let mut frac: f64 = 0.0;
        let mut scale: f64 = 1.0;
        while i < kw.len() && kw[i].is_ascii_digit() {
            if scale < 1e18 {
                frac = frac * 10.0 + (kw[i] - b'0') as f64;
                scale *= 10.0;
            }
            i += 1;
        }
        if i != kw.len() || (int_digits == 0 && i == frac_start) {
            return Err(Error::BadObject);
        }
        let mut v = int_val as f64 + frac / scale;
        if neg {
            v = -v;
        }
        return Ok(Object::Real(v));
    }
    if i != kw.len() || int_digits == 0 || overflow {
        return Err(Error::BadObject);
    }
    Ok(Object::Int(parse_integer_token(kw)?))
}

// ----------------------------------------------------------------
// DEFLATE (RFC 1951) + zlib (RFC 1950), bounded output
// ----------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
}
impl<'a> BitReader<'a> {
    fn bits(&mut self, n: u32) -> Result<u32, Error> {
        let mut v: u32 = 0;
        for i in 0..n {
            if self.pos >= self.data.len() {
                return Err(Error::BadFlate);
            }
            let b = (self.data[self.pos] >> self.bit) & 1;
            v |= (b as u32) << i;
            self.bit += 1;
            if self.bit == 8 {
                self.bit = 0;
                self.pos += 1;
            }
        }
        Ok(v)
    }
    fn align_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.pos += 1;
        }
    }
}

/// Canonical Huffman decoder built from code lengths, with
/// over-subscription and incompleteness checks (a single-code
/// alphabet is the one legal incomplete case, RFC 1951 §3.2.2
/// as implemented by zlib).
struct Huffman {
    // (code, len, symbol) sorted by (len, code); decode walks
    // bit by bit with a bounded table lookup per length.
    counts: [u16; 16],
    symbols: Vec<u16>,
}
impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, Error> {
        Self::build(lengths, false)
    }
    /// Distance tables may be incomplete (the fixed table has
    /// 30 of 32 five-bit codes; dynamic tables with a single
    /// used distance are common). Decoding an unassigned code
    /// still errors.
    fn new_dist(lengths: &[u8]) -> Result<Huffman, Error> {
        Self::build(lengths, true)
    }
    fn build(lengths: &[u8], allow_incomplete: bool) -> Result<Huffman, Error> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(Error::BadFlate);
            }
            counts[l as usize] += 1;
        }
        if counts[0] as usize == lengths.len() {
            return Err(Error::BadFlate);
        }
        // Over-subscription check.
        let mut left: i32 = 1;
        for &count in &counts[1..] {
            left <<= 1;
            left -= count as i32;
            if left < 0 {
                return Err(Error::BadFlate);
            }
        }
        // Incomplete is only legal for a single symbol.
        let total: u32 = counts[1..].iter().map(|&c| c as u32).sum();
        if left > 0 && total != 1 && !allow_incomplete {
            return Err(Error::BadFlate);
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + counts[len];
        }
        let mut symbols = alloc::vec![0u16; total as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, Error> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(Error::BadFlate)
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Inflate a raw DEFLATE stream with a hard output bound.
/// Returns (output, input bytes consumed).
pub fn inflate(data: &[u8], max_out: usize) -> Result<(Vec<u8>, usize), Error> {
    let mut br = BitReader {
        data,
        pos: 0,
        bit: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = br.bits(1)?;
        let btype = br.bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                if br.pos + 4 > data.len() {
                    return Err(Error::BadFlate);
                }
                let len = u16::from_le_bytes([data[br.pos], data[br.pos + 1]]) as usize;
                let nlen = u16::from_le_bytes([data[br.pos + 2], data[br.pos + 3]]) as usize;
                if len != (!nlen & 0xffff) {
                    return Err(Error::BadFlate);
                }
                br.pos += 4;
                if br.pos + len > data.len() || out.len() + len > max_out {
                    return Err(Error::BadFlate);
                }
                out.extend_from_slice(&data[br.pos..br.pos + len]);
                br.pos += len;
            }
            1 | 2 => {
                let (lit, dist) = if btype == 1 {
                    let mut lit_len = [0u8; 288];
                    for (i, l) in lit_len.iter_mut().enumerate() {
                        *l = match i {
                            0..=143 => 8,
                            144..=255 => 9,
                            256..=279 => 7,
                            _ => 8,
                        };
                    }
                    (Huffman::new(&lit_len)?, Huffman::new_dist(&[5u8; 30])?)
                } else {
                    let hlit = br.bits(5)? as usize + 257;
                    let hdist = br.bits(5)? as usize + 1;
                    let hclen = br.bits(4)? as usize + 4;
                    if hlit > 288 || hdist > 32 {
                        return Err(Error::BadFlate);
                    }
                    const ORDER: [usize; 19] = [
                        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                    ];
                    let mut clen = [0u8; 19];
                    for &idx in ORDER.iter().take(hclen) {
                        clen[idx] = br.bits(3)? as u8;
                    }
                    let chuff = Huffman::new(&clen)?;
                    let total = hlit + hdist;
                    let mut lengths = alloc::vec![0u8; total];
                    let mut i = 0usize;
                    while i < total {
                        let sym = chuff.decode(&mut br)?;
                        match sym {
                            0..=15 => {
                                lengths[i] = sym as u8;
                                i += 1;
                            }
                            16 => {
                                if i == 0 {
                                    return Err(Error::BadFlate);
                                }
                                let prev = lengths[i - 1];
                                let rep = 3 + br.bits(2)? as usize;
                                if i + rep > total {
                                    return Err(Error::BadFlate);
                                }
                                for _ in 0..rep {
                                    lengths[i] = prev;
                                    i += 1;
                                }
                            }
                            17 => {
                                let rep = 3 + br.bits(3)? as usize;
                                if i + rep > total {
                                    return Err(Error::BadFlate);
                                }
                                i += rep;
                            }
                            18 => {
                                let rep = 11 + br.bits(7)? as usize;
                                if i + rep > total {
                                    return Err(Error::BadFlate);
                                }
                                i += rep;
                            }
                            _ => return Err(Error::BadFlate),
                        }
                    }
                    if lengths[256] == 0 {
                        return Err(Error::BadFlate);
                    }
                    (
                        Huffman::new(&lengths[..hlit])?,
                        Huffman::new_dist(&lengths[hlit..])?,
                    )
                };
                loop {
                    let sym = lit.decode(&mut br)?;
                    match sym {
                        0..=255 => {
                            if out.len() + 1 > max_out {
                                return Err(Error::BadFlate);
                            }
                            out.push(sym as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let li = (sym - 257) as usize;
                            let len =
                                LENGTH_BASE[li] as usize + br.bits(LENGTH_EXTRA[li])? as usize;
                            let dsym = dist.decode(&mut br)? as usize;
                            if dsym >= 30 {
                                return Err(Error::BadFlate);
                            }
                            let distance =
                                DIST_BASE[dsym] as usize + br.bits(DIST_EXTRA[dsym])? as usize;
                            if distance > out.len() || out.len() + len > max_out {
                                return Err(Error::BadFlate);
                            }
                            let start = out.len() - distance;
                            for k in 0..len {
                                let b = out[start + k];
                                out.push(b);
                            }
                        }
                        _ => return Err(Error::BadFlate),
                    }
                }
            }
            _ => return Err(Error::BadFlate),
        }
        if bfinal == 1 {
            break;
        }
    }
    br.align_byte();
    Ok((out, br.pos))
}

fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

/// Decode a zlib stream (PDF FlateDecode): header validated,
/// preset dictionary rejected, Adler-32 verified, exact input
/// consumption required.
pub fn zlib_decode(data: &[u8], max_out: usize) -> Result<Vec<u8>, Error> {
    if data.len() < 6 {
        return Err(Error::BadFlate);
    }
    let (cmf, flg) = (data[0], data[1]);
    if cmf & 0x0f != 8 || cmf >> 4 > 7 || !((cmf as u32) << 8 | flg as u32).is_multiple_of(31) {
        return Err(Error::BadFlate);
    }
    if flg & 0x20 != 0 {
        return Err(Error::BadFlate); // preset dictionary
    }
    let (out, used) = inflate(&data[2..], max_out)?;
    let trailer = &data[2 + used..];
    if trailer.len() != 4 {
        return Err(Error::BadFlate);
    }
    let expected = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if adler32(&out) != expected {
        return Err(Error::BadFlate);
    }
    Ok(out)
}

/// PNG/TIFF predictor reversal for decoded stream data.
/// `row_len` is bytes per row excluding the PNG filter byte;
/// `bpp` bytes per pixel (ceil). Pure over the data; the
/// filter arithmetic is Kani-checked on bounded rows.
pub fn apply_predictor(
    data: &[u8],
    predictor: i64,
    columns: usize,
    colors: usize,
    bits_per_component: usize,
) -> Result<Vec<u8>, Error> {
    if predictor == 1 {
        return Ok(data.to_vec());
    }
    if columns == 0 || colors == 0 || !matches!(bits_per_component, 1 | 2 | 4 | 8 | 16) {
        return Err(Error::UnsupportedFilter);
    }
    let row_len = (colors * columns * bits_per_component).div_ceil(8);
    let bpp = (colors * bits_per_component).div_ceil(8).max(1);
    if predictor == 2 {
        // TIFF horizontal differencing, 8-bit components only in
        // this profile.
        if bits_per_component != 8 || !data.len().is_multiple_of(row_len) {
            return Err(Error::UnsupportedFilter);
        }
        let mut out = data.to_vec();
        for row in out.chunks_exact_mut(row_len) {
            for i in colors..row_len {
                row[i] = row[i].wrapping_add(row[i - colors]);
            }
        }
        return Ok(out);
    }
    if !(10..=15).contains(&predictor) {
        return Err(Error::UnsupportedFilter);
    }
    // PNG: each row prefixed with a filter-type byte. Predictor
    // 10..14 nominally fix the filter, 15 is optimum-per-row;
    // renderers accept the byte as authoritative, so do we,
    // but the byte must be a legal filter.
    if !data.len().is_multiple_of(row_len + 1) {
        return Err(Error::BadFlate);
    }
    let rows = data.len() / (row_len + 1);
    let mut out = Vec::with_capacity(rows * row_len);
    let mut prev = alloc::vec![0u8; row_len];
    for r in 0..rows {
        let src = &data[r * (row_len + 1)..(r + 1) * (row_len + 1)];
        let filter = src[0];
        let raw = &src[1..];
        let mut row = alloc::vec![0u8; row_len];
        for i in 0..row_len {
            let left = if i >= bpp { row[i - bpp] } else { 0 };
            let up = prev[i];
            let up_left = if i >= bpp { prev[i - bpp] } else { 0 };
            let recon = match filter {
                0 => raw[i],
                1 => raw[i].wrapping_add(left),
                2 => raw[i].wrapping_add(up),
                3 => raw[i].wrapping_add(((left as u16 + up as u16) / 2) as u8),
                4 => raw[i].wrapping_add(paeth(left, up, up_left)),
                _ => return Err(Error::BadFlate),
            };
            row[i] = recon;
        }
        out.extend_from_slice(&row);
        prev = row;
    }
    Ok(out)
}

/// PNG Paeth predictor. Pure; Kani-proven to return one of its
/// inputs.
pub fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = a as i32 + b as i32 - c as i32;
    let pa = (p - a as i32).abs();
    let pb = (p - b as i32).abs();
    let pc = (p - c as i32).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn dict_get<'x, 'a>(dict: &'x [(Vec<u8>, Object<'a>)], key: &[u8]) -> Option<&'x Object<'a>> {
    dict.iter()
        .find(|(k, _)| k.as_slice() == key)
        .map(|(_, v)| v)
}

/// Decode stream data given its dictionary: FlateDecode (or
/// none) with optional predictor. Anything else fails closed.
pub fn decode_stream_data<'a>(
    dict: &[(Vec<u8>, Object<'a>)],
    raw: &[u8],
    max_out: usize,
) -> Result<Vec<u8>, Error> {
    let filters: Vec<&[u8]> = match dict_get(dict, b"Filter") {
        None => Vec::new(),
        Some(Object::Name(n)) => alloc::vec![n.as_slice()],
        Some(Object::Array(items)) => {
            let mut v = Vec::new();
            for it in items {
                v.push(it.as_name().ok_or(Error::BadStream)?);
            }
            v
        }
        _ => return Err(Error::BadStream),
    };
    if filters.len() > 1 {
        return Err(Error::UnsupportedFilter);
    }
    let parms = match dict_get(dict, b"DecodeParms").or_else(|| dict_get(dict, b"DP")) {
        None => None,
        Some(Object::Dict(d)) => Some(d.as_slice()),
        Some(Object::Array(items)) => match items.first() {
            Some(Object::Dict(d)) => Some(d.as_slice()),
            Some(Object::Null) | None => None,
            _ => return Err(Error::BadStream),
        },
        _ => return Err(Error::BadStream),
    };
    let mut data = if filters.is_empty() {
        if raw.len() > max_out {
            return Err(Error::LimitExceeded);
        }
        raw.to_vec()
    } else if filters[0] == b"FlateDecode" || filters[0] == b"Fl" {
        zlib_decode(raw, max_out)?
    } else {
        return Err(Error::UnsupportedFilter);
    };
    if let Some(p) = parms {
        let predictor = dict_get(p, b"Predictor")
            .and_then(|o| o.as_int())
            .unwrap_or(1);
        if predictor != 1 {
            let columns = dict_get(p, b"Columns")
                .and_then(|o| o.as_int())
                .unwrap_or(1);
            let colors = dict_get(p, b"Colors").and_then(|o| o.as_int()).unwrap_or(1);
            let bpc = dict_get(p, b"BitsPerComponent")
                .and_then(|o| o.as_int())
                .unwrap_or(8);
            if columns < 1 || colors < 1 || bpc < 1 {
                return Err(Error::UnsupportedFilter);
            }
            data = apply_predictor(
                &data,
                predictor,
                columns as usize,
                colors as usize,
                bpc as usize,
            )?;
            if data.len() > max_out {
                return Err(Error::LimitExceeded);
            }
        }
    }
    Ok(data)
}

// ----------------------------------------------------------------
// Document parsing
// ----------------------------------------------------------------

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len())
        .rev()
        .find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// Parse the indirect object at `offset`, verifying the claimed
/// number/generation. Returns (object, value_span, full_span).
/// `length_of` resolves an indirect /Length reference.
fn parse_indirect<'a>(
    pdf: &'a [u8],
    offset: usize,
    expect_num: u32,
    expect_gen: u16,
    limits: Limits,
    length_of: &dyn Fn(u32, u16) -> Result<usize, Error>,
) -> Result<(Object<'a>, Span, Span), Error> {
    let mut lx = Lexer {
        data: pdf,
        pos: offset,
        limits,
    };
    let num = lx.uint().map_err(|_| Error::XrefOffsetMismatch)?;
    let gen = lx.uint().map_err(|_| Error::XrefOffsetMismatch)?;
    if num != expect_num as u64 || gen != expect_gen as u64 {
        return Err(Error::XrefOffsetMismatch);
    }
    lx.expect_keyword(b"obj")
        .map_err(|_| Error::XrefOffsetMismatch)?;
    lx.skip_ws_comments();
    let value_start = lx.pos;
    let value = lx.parse_value(0)?;
    let mut value_end = lx.pos;
    let object = if let Object::Dict(dict) = &value {
        let save = lx.pos;
        lx.skip_ws_comments();
        if pdf[lx.pos..].starts_with(b"stream")
            && matches!(pdf.get(lx.pos + 6), Some(b'\r') | Some(b'\n'))
        {
            // Stream: EOL after keyword is CRLF or LF, not CR.
            let mut data_start = lx.pos + 6;
            if pdf[data_start] == b'\r' {
                if pdf.get(data_start + 1) != Some(&b'\n') {
                    return Err(Error::BadStream);
                }
                data_start += 2;
            } else {
                data_start += 1;
            }
            let length = match dict_get(dict, b"Length") {
                Some(Object::Int(n)) if *n >= 0 => *n as usize,
                Some(Object::Ref(n, g)) => length_of(*n, *g)?,
                _ => return Err(Error::BadStream),
            };
            let data_end = data_start.checked_add(length).ok_or(Error::BadStream)?;
            if data_end > pdf.len() {
                return Err(Error::BadStream);
            }
            // After exactly Length bytes: optional EOL, then
            // endstream. Anything else means Length lies.
            let mut p = data_end;
            if pdf.get(p) == Some(&b'\r') && pdf.get(p + 1) == Some(&b'\n') {
                p += 2;
            } else if matches!(pdf.get(p), Some(b'\n') | Some(b'\r')) {
                p += 1;
            }
            if !pdf[p..].starts_with(b"endstream") {
                return Err(Error::BadStream);
            }
            let raw = &pdf[data_start..data_end];
            lx.pos = p + b"endstream".len();
            value_end = lx.pos;
            Object::Stream {
                dict: dict.clone(),
                raw,
            }
        } else {
            lx.pos = save;
            value
        }
    } else {
        value
    };
    lx.expect_keyword(b"endobj")?;
    Ok((object, (value_start, value_end), (offset, lx.pos)))
}

/// Parse one xref section at `offset` (table or stream). Returns
/// the revision (entries + trailer) and accounted spans.
fn parse_xref_section<'a>(
    pdf: &'a [u8],
    offset: usize,
    limits: Limits,
    accounted: &mut Vec<(usize, usize, SpanKind)>,
    total_decoded: &mut usize,
) -> Result<(Revision<'a>, Option<u32>), Error> {
    let mut lx = Lexer {
        data: pdf,
        pos: offset,
        limits,
    };
    lx.skip_ws_comments();
    if pdf[lx.pos..].starts_with(b"xref") && matches!(pdf.get(lx.pos + 4), Some(&b) if is_ws(b)) {
        lx.pos += 4;
        let mut entries: BTreeMap<u32, XrefEntry> = BTreeMap::new();
        loop {
            lx.skip_ws_comments();
            if pdf[lx.pos..].starts_with(b"trailer") {
                lx.pos += b"trailer".len();
                break;
            }
            let first = lx.uint().map_err(|_| Error::BadXref)?;
            let count = lx.uint().map_err(|_| Error::BadXref)?;
            if count > limits.max_objects as u64 || first > u32::MAX as u64 {
                return Err(Error::LimitExceeded);
            }
            for i in 0..count {
                // Entry: 10-digit offset, space, 5-digit gen,
                // space, n|f. Widths are part of the format;
                // a generator that cannot pad cannot be trusted
                // to mean the same offsets we read.
                lx.skip_ws_comments();
                let line_start = lx.pos;
                let off_tok = lx.keyword().map_err(|_| Error::BadXref)?;
                if off_tok.len() != 10 || !off_tok.iter().all(|b| b.is_ascii_digit()) {
                    return Err(Error::BadXref);
                }
                let gen_tok = lx.keyword().map_err(|_| Error::BadXref)?;
                if gen_tok.len() != 5 || !gen_tok.iter().all(|b| b.is_ascii_digit()) {
                    return Err(Error::BadXref);
                }
                let kind = lx.keyword().map_err(|_| Error::BadXref)?;
                let _ = line_start;
                let off: usize = core::str::from_utf8(off_tok)
                    .unwrap()
                    .parse()
                    .map_err(|_| Error::BadXref)?;
                let gen: u16 = core::str::from_utf8(gen_tok)
                    .unwrap()
                    .parse()
                    .map_err(|_| Error::BadXref)?;
                let num = (first + i) as u32;
                let entry = match kind {
                    b"n" => XrefEntry::Normal { offset: off, gen },
                    b"f" => XrefEntry::Free {
                        next: off as u32,
                        gen,
                    },
                    _ => return Err(Error::BadXref),
                };
                if entries.insert(num, entry).is_some() {
                    return Err(Error::BadXref);
                }
                if entries.len() > limits.max_objects {
                    return Err(Error::LimitExceeded);
                }
            }
        }
        let trailer_obj = lx.parse_value(0)?;
        let trailer = match trailer_obj {
            Object::Dict(d) => d,
            _ => return Err(Error::BadTrailer),
        };
        accounted.push((offset, lx.pos, SpanKind::XrefSection));
        return Ok((
            Revision {
                xref_offset: offset,
                entries,
                trailer,
                span: (offset, lx.pos),
            },
            None,
        ));
    }
    // Xref stream: an indirect object whose dict is /Type /XRef.
    // Its number/generation are whatever the object claims; read
    // them first, then parse with verification.
    let mut probe = Lexer {
        data: pdf,
        pos: offset,
        limits,
    };
    let num = probe.uint().map_err(|_| Error::BadXref)?;
    let gen = probe.uint().map_err(|_| Error::BadXref)?;
    if num > u32::MAX as u64 || gen > u16::MAX as u64 {
        return Err(Error::BadXref);
    }
    let no_length = |_: u32, _: u16| Err(Error::BadStream);
    let (object, _value_span, full_span) =
        parse_indirect(pdf, offset, num as u32, gen as u16, limits, &no_length)?;
    let (dict, raw) = match &object {
        Object::Stream { dict, raw } => (dict, raw),
        _ => return Err(Error::BadXref),
    };
    if dict_get(dict, b"Type").and_then(|o| o.as_name()) != Some(b"XRef".as_slice()) {
        return Err(Error::BadXref);
    }
    let size = dict_get(dict, b"Size")
        .and_then(|o| o.as_int())
        .ok_or(Error::BadXref)?;
    if size < 0 || size as usize > limits.max_objects + 1 {
        return Err(Error::LimitExceeded);
    }
    let w = match dict_get(dict, b"W") {
        Some(Object::Array(items)) if items.len() == 3 => {
            let mut w = [0usize; 3];
            for (i, it) in items.iter().enumerate() {
                let v = it.as_int().ok_or(Error::BadXref)?;
                if !(0..=8).contains(&v) {
                    return Err(Error::BadXref);
                }
                w[i] = v as usize;
            }
            w
        }
        _ => return Err(Error::BadXref),
    };
    if w[1] == 0 {
        return Err(Error::BadXref);
    }
    let index: Vec<(u64, u64)> = match dict_get(dict, b"Index") {
        None => alloc::vec![(0, size as u64)],
        Some(Object::Array(items)) => {
            if items.len() % 2 != 0 || items.len() > 2048 {
                return Err(Error::BadXref);
            }
            let mut v = Vec::new();
            for pair in items.chunks_exact(2) {
                let a = pair[0].as_int().ok_or(Error::BadXref)?;
                let b = pair[1].as_int().ok_or(Error::BadXref)?;
                if a < 0 || b < 0 {
                    return Err(Error::BadXref);
                }
                v.push((a as u64, b as u64));
            }
            v
        }
        _ => return Err(Error::BadXref),
    };
    let entry_len = w[0] + w[1] + w[2];
    let total_entries: u64 = index.iter().map(|&(_, c)| c).sum();
    if total_entries > limits.max_objects as u64 + 1 {
        return Err(Error::LimitExceeded);
    }
    let decoded = decode_stream_data(dict, raw, limits.max_decoded_stream)?;
    *total_decoded = total_decoded
        .checked_add(decoded.len())
        .ok_or(Error::LimitExceeded)?;
    if *total_decoded > limits.max_total_decoded {
        return Err(Error::LimitExceeded);
    }
    if decoded.len() != total_entries as usize * entry_len {
        return Err(Error::BadXref);
    }
    let field = |bytes: &[u8]| -> u64 { bytes.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64) };
    let mut entries: BTreeMap<u32, XrefEntry> = BTreeMap::new();
    let mut cursor = 0usize;
    for &(first, count) in &index {
        for i in 0..count {
            let e = &decoded[cursor..cursor + entry_len];
            cursor += entry_len;
            let ty = if w[0] == 0 { 1 } else { field(&e[..w[0]]) };
            let f2 = field(&e[w[0]..w[0] + w[1]]);
            let f3 = field(&e[w[0] + w[1]..]);
            let num = first + i;
            if num > u32::MAX as u64 {
                return Err(Error::BadXref);
            }
            let entry = match ty {
                0 => XrefEntry::Free {
                    next: u32::try_from(f2).map_err(|_| Error::BadXref)?,
                    gen: u16::try_from(f3).map_err(|_| Error::BadXref)?,
                },
                1 => XrefEntry::Normal {
                    offset: usize::try_from(f2).map_err(|_| Error::BadXref)?,
                    gen: u16::try_from(f3).map_err(|_| Error::BadXref)?,
                },
                2 => XrefEntry::Compressed {
                    objstm: u32::try_from(f2).map_err(|_| Error::BadXref)?,
                    index: u32::try_from(f3).map_err(|_| Error::BadXref)?,
                },
                _ => return Err(Error::BadXref),
            };
            if entries.insert(num as u32, entry).is_some() {
                return Err(Error::BadXref);
            }
        }
    }
    accounted.push((full_span.0, full_span.1, SpanKind::XrefSection));
    Ok((
        Revision {
            xref_offset: offset,
            entries,
            trailer: dict.clone(),
            span: full_span,
        },
        Some(num as u32),
    ))
}

/// Parse a whole PDF under explicit limits. See module docs.
pub fn parse_document(pdf: &[u8], limits: Limits) -> Result<Document<'_>, Error> {
    if pdf.len() > limits.max_file_len {
        return Err(Error::TooLarge);
    }
    // Header at offset 0 (strict profile: leading garbage is a
    // classic parser-differential; renderers that skip it and
    // verifiers that do not disagree about the document).
    if pdf.len() < 8 || !pdf.starts_with(b"%PDF-") {
        return Err(Error::BadHeader);
    }
    let version = (pdf[5], pdf[7]);
    if !version.0.is_ascii_digit() || pdf[6] != b'.' || !version.1.is_ascii_digit() {
        return Err(Error::BadHeader);
    }
    let version = (version.0 - b'0', version.1 - b'0');
    if version.0 > 2 {
        return Err(Error::BadHeader);
    }
    let mut header_end = pdf
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(Error::BadHeader)?
        + 1;
    // Optional binary-marker comment line (recommended by the
    // spec so tools treat the file as binary) is part of the
    // header, not shadow bytes.
    if pdf.get(header_end) == Some(&b'%') {
        if let Some(rel) = pdf[header_end..].iter().position(|&b| b == b'\n') {
            header_end += rel + 1;
        }
    }

    // Final %%EOF: only whitespace may follow it.
    let tail_start = pdf.len().saturating_sub(4096);
    let eof_rel = find_subslice(&pdf[tail_start..], b"%%EOF").ok_or(Error::BadEof)?;
    let eof_pos = tail_start + eof_rel;
    if pdf[eof_pos + 5..].iter().any(|&b| !is_ws(b)) {
        return Err(Error::BadEof);
    }
    // startxref before it.
    let sx_rel = find_subslice(&pdf[tail_start..eof_pos], b"startxref").ok_or(Error::BadEof)?;
    let sx_pos = tail_start + sx_rel;
    let mut lx = Lexer {
        data: pdf,
        pos: sx_pos + b"startxref".len(),
        limits,
    };
    let startxref = lx.uint().map_err(|_| Error::BadStartxref)? as usize;
    if startxref >= pdf.len() {
        return Err(Error::BadStartxref);
    }

    let mut accounted: Vec<(usize, usize, SpanKind)> =
        alloc::vec![(0, header_end, SpanKind::Header)];
    accounted.push((sx_pos, pdf.len(), SpanKind::StartxrefEof));

    // Walk the Prev chain newest → oldest.
    let mut chain: Vec<Revision<'_>> = Vec::new();
    // Xref stream objects are section machinery, not document
    // objects: they are accounted as spans but never inserted
    // into snapshots (otherwise every incremental update would
    // diff as an unknown-object change).
    let mut xref_stream_objects: Vec<u32> = Vec::new();
    let mut visited: Vec<usize> = Vec::new();
    let mut total_decoded = 0usize;
    let mut offset = startxref;
    loop {
        if visited.contains(&offset) {
            return Err(Error::XrefChain);
        }
        visited.push(offset);
        if chain.len() >= limits.max_revisions {
            return Err(Error::XrefChain);
        }
        let (mut revision, xref_stream_obj) =
            parse_xref_section(pdf, offset, limits, &mut accounted, &mut total_decoded)?;
        if let Some(n) = xref_stream_obj {
            xref_stream_objects.push(n);
        }
        // Hybrid file: /XRefStm points at a companion xref
        // stream holding (compressed) entries the table lacks.
        if let Some(xstm) = revision.trailer_get(b"XRefStm").and_then(|o| o.as_int()) {
            if xstm < 0 || xstm as usize >= pdf.len() || visited.contains(&(xstm as usize)) {
                return Err(Error::BadXref);
            }
            let (companion, companion_obj) = parse_xref_section(
                pdf,
                xstm as usize,
                limits,
                &mut accounted,
                &mut total_decoded,
            )?;
            if let Some(n) = companion_obj {
                xref_stream_objects.push(n);
            }
            for (num, entry) in companion.entries {
                if revision.entries.insert(num, entry).is_some() {
                    return Err(Error::BadXref);
                }
            }
        }
        // Trailer validation.
        if revision.trailer_get(b"Encrypt").is_some() {
            return Err(Error::Encrypted);
        }
        let size = revision
            .trailer_get(b"Size")
            .and_then(|o| o.as_int())
            .ok_or(Error::BadTrailer)?;
        if size < 0 || size as usize > limits.max_objects + 1 {
            return Err(Error::LimitExceeded);
        }
        if let Some(&max_num) = revision.entries.keys().next_back() {
            if max_num as i64 >= size {
                return Err(Error::BadTrailer);
            }
        }
        let prev = revision.trailer_get(b"Prev").and_then(|o| o.as_int());
        chain.push(revision);
        match prev {
            None => break,
            Some(p) if p > 0 && (p as usize) < pdf.len() => offset = p as usize,
            _ => return Err(Error::BadTrailer),
        }
    }
    chain.reverse();
    let revisions = chain;
    // Every revision except the newest is followed in the file
    // by its own startxref/%%EOF marker; account those spans so
    // they are not reported as shadow bytes. (The newest one's
    // marker is already accounted; linearized files also carry
    // one after the first section.)
    for rev in &revisions {
        let mut p = rev.span.1;
        while p < pdf.len() && is_ws(pdf[p]) {
            p += 1;
        }
        if pdf[p..].starts_with(b"startxref") {
            if let Some(rel) = find_subslice(&pdf[p..core::cmp::min(pdf.len(), p + 128)], b"%%EOF")
            {
                accounted.push((p, p + rel + 5, SpanKind::StartxrefEof));
            }
        }
    }

    // Build snapshots oldest → newest.
    let mut snapshots: Vec<BTreeMap<u32, IndirectObject<'_>>> = Vec::new();
    let mut current: BTreeMap<u32, IndirectObject<'_>> = BTreeMap::new();
    // Cache of parsed object streams: objstm num → embedded
    // (num, value bytes) list, keyed also by definition hash so
    // a redefined object stream is re-parsed.
    type ObjStmCacheEntry = ([u8; 32], Vec<(u32, usize, usize)>, Vec<u8>);
    let mut objstm_cache: BTreeMap<u32, ObjStmCacheEntry> = BTreeMap::new();
    for (rev_idx, revision) in revisions.iter().enumerate() {
        // Normal entries first (object streams among them), then
        // compressed, then frees are applied in entry order
        // semantics: an entry is the newest word on its number,
        // so order within the section does not matter except
        // that compressed objects need their stream present.
        let mut deferred_compressed: Vec<(u32, u32, u32)> = Vec::new();
        for (&num, &entry) in &revision.entries {
            match entry {
                XrefEntry::Free { .. } => {
                    current.remove(&num);
                }
                XrefEntry::Normal { offset, gen } => {
                    if xref_stream_objects.contains(&num) && offset == revision.xref_offset {
                        continue;
                    }
                    if offset >= pdf.len() {
                        return Err(Error::XrefOffsetMismatch);
                    }
                    // Indirect /Length resolution against the
                    // state before this revision plus this
                    // section's normal entries is approximated
                    // by the current map; a length object defined
                    // later in the same section is rejected
                    // fail-closed (generators emit it first or
                    // use direct lengths).
                    let current_ref = &current;
                    let length_of = |n: u32, g: u16| -> Result<usize, Error> {
                        match current_ref.get(&n) {
                            Some(o) if o.gen == g => match o.object.as_int() {
                                Some(v) if v >= 0 => Ok(v as usize),
                                _ => Err(Error::BadStream),
                            },
                            _ => Err(Error::BadStream),
                        }
                    };
                    let (object, value_span, full_span) =
                        parse_indirect(pdf, offset, num, gen, limits, &length_of)?;
                    accounted.push((full_span.0, full_span.1, SpanKind::ObjectDef));
                    let value_bytes = &pdf[value_span.0..value_span.1];
                    current.insert(
                        num,
                        IndirectObject {
                            num,
                            gen,
                            object,
                            source: ObjectSource::Plain { offset },
                            introduced_in: rev_idx,
                            value_hash: Sha256::digest(value_bytes).into(),
                            value_len: value_bytes.len(),
                        },
                    );
                }
                XrefEntry::Compressed { objstm, index } => {
                    deferred_compressed.push((num, objstm, index));
                }
            }
        }
        for (num, objstm, index) in deferred_compressed {
            let stream_obj = current.get(&objstm).ok_or(Error::BadObjectStream)?;
            let stream_hash = stream_obj.value_hash;
            if !objstm_cache.contains_key(&objstm) || objstm_cache[&objstm].0 != stream_hash {
                let (dict, raw) = match &stream_obj.object {
                    Object::Stream { dict, raw } => (dict.clone(), *raw),
                    _ => return Err(Error::BadObjectStream),
                };
                if dict_get(&dict, b"Type").and_then(|o| o.as_name()) != Some(b"ObjStm".as_slice())
                {
                    return Err(Error::BadObjectStream);
                }
                if dict_get(&dict, b"Extends").is_some() {
                    return Err(Error::BadObjectStream);
                }
                let n = dict_get(&dict, b"N")
                    .and_then(|o| o.as_int())
                    .ok_or(Error::BadObjectStream)?;
                let first = dict_get(&dict, b"First")
                    .and_then(|o| o.as_int())
                    .ok_or(Error::BadObjectStream)?;
                if n < 0 || n as usize > limits.max_objstm_objects || first < 0 {
                    return Err(Error::LimitExceeded);
                }
                let decoded = decode_stream_data(&dict, raw, limits.max_decoded_stream)?;
                total_decoded = total_decoded
                    .checked_add(decoded.len())
                    .ok_or(Error::LimitExceeded)?;
                if total_decoded > limits.max_total_decoded {
                    return Err(Error::LimitExceeded);
                }
                let first = first as usize;
                if first > decoded.len() {
                    return Err(Error::BadObjectStream);
                }
                // Header: N pairs "num offset", offsets strictly
                // increasing, relative to `first`.
                let header = &decoded[..first];
                let mut hlx = Lexer {
                    data: header,
                    pos: 0,
                    limits,
                };
                let mut embedded: Vec<(u32, usize, usize)> = Vec::new();
                let mut prev_off: Option<usize> = None;
                for _ in 0..n {
                    let onum = hlx.uint().map_err(|_| Error::BadObjectStream)?;
                    let ooff = hlx.uint().map_err(|_| Error::BadObjectStream)? as usize;
                    if onum > u32::MAX as u64 {
                        return Err(Error::BadObjectStream);
                    }
                    if let Some(p) = prev_off {
                        if ooff <= p {
                            return Err(Error::BadObjectStream);
                        }
                    }
                    if first + ooff > decoded.len() {
                        return Err(Error::BadObjectStream);
                    }
                    prev_off = Some(ooff);
                    embedded.push((onum as u32, first + ooff, 0));
                }
                hlx.skip_ws_comments();
                if hlx.pos != header.len() {
                    return Err(Error::BadObjectStream);
                }
                for i in 0..embedded.len() {
                    let end = if i + 1 < embedded.len() {
                        embedded[i + 1].1
                    } else {
                        decoded.len()
                    };
                    embedded[i].2 = end;
                }
                objstm_cache.insert(objstm, (stream_hash, embedded, decoded));
            }
            let (_, embedded, decoded) = &objstm_cache[&objstm];
            let (onum, start, end) = *embedded.get(index as usize).ok_or(Error::BadObjectStream)?;
            if onum != num {
                return Err(Error::BadObjectStream);
            }
            let slice = &decoded[start..end];
            // Embedded objects cannot be streams and must consume
            // their slice exactly (modulo whitespace). The parsed
            // value borrows `pdf`, but the slice lives in the
            // decoded buffer — so re-parse from a leaked-equivalent
            // is not possible in safe borrowed form. Instead the
            // value is parsed with a lexer over the slice and any
            // stream raw reference would point into `decoded`;
            // streams are rejected, and all other Object variants
            // own their data, so the result is 'static-safe to
            // store with the document lifetime via transmute-free
            // reconstruction below.
            let object = parse_embedded(slice, limits)?;
            current.insert(
                num,
                IndirectObject {
                    num,
                    gen: 0,
                    object,
                    source: ObjectSource::Compressed { objstm, index },
                    introduced_in: rev_idx,
                    value_hash: Sha256::digest(slice).into(),
                    value_len: slice.len(),
                },
            );
        }
        if current.len() > limits.max_objects {
            return Err(Error::LimitExceeded);
        }
        snapshots.push(current.clone());
    }

    // Root/catalog sanity on the rendered document.
    let doc_root = revisions
        .last()
        .and_then(|r| r.trailer_get(b"Root"))
        .and_then(|o| o.as_ref())
        .ok_or(Error::BadTrailer)?;
    let catalog = current.get(&doc_root.0).ok_or(Error::DanglingReference)?;
    if catalog.gen != doc_root.1 {
        return Err(Error::DanglingReference);
    }
    if let Some(t) = catalog.object.type_name() {
        if t != b"Catalog" {
            return Err(Error::BadTrailer);
        }
    }
    if catalog
        .object
        .dict_get(b"Pages")
        .and_then(|o| o.as_ref())
        .is_none()
    {
        return Err(Error::BadTrailer);
    }

    // Byte accounting: merge spans, report non-whitespace gaps.
    accounted.sort_by_key(|s| (s.0, s.1));
    let mut unaccounted: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    let mut merged: Vec<(usize, usize, SpanKind)> = Vec::new();
    for span in accounted {
        if span.1 <= cursor {
            continue;
        }
        if span.0 > cursor {
            let gap = &pdf[cursor..span.0];
            if gap.iter().any(|&b| !is_ws(b)) {
                unaccounted.push((cursor, span.0));
            }
        }
        cursor = span.1;
        merged.push(span);
    }
    if cursor < pdf.len() && pdf[cursor..].iter().any(|&b| !is_ws(b)) {
        unaccounted.push((cursor, pdf.len()));
    }

    Ok(Document {
        pdf,
        version,
        revisions,
        snapshots,
        accounted: merged,
        unaccounted,
        limits,
    })
}

/// Parse an embedded (object-stream) value. Streams are illegal
/// inside object streams; every other variant owns its data, so
/// the result can carry any lifetime.
fn parse_embedded<'a>(slice: &[u8], limits: Limits) -> Result<Object<'a>, Error> {
    let mut lx = Lexer {
        data: slice,
        pos: 0,
        limits,
    };
    let value = lx.parse_value(0)?;
    lx.skip_ws_comments();
    if lx.pos != slice.len() {
        return Err(Error::BadObjectStream);
    }
    // Reject stream-shaped content: a dict followed by `stream`
    // would have left trailing bytes above, so reaching here
    // with a Dict is a plain dict. Object::Stream cannot be
    // produced by parse_value.
    debug_assert!(!matches!(value, Object::Stream { .. }));
    // SAFETY of the lifetime claim: parse_value only borrows the
    // input for Object::Stream raw bytes, which it never
    // constructs; all other variants own Vec data. The value is
    // therefore independent of `slice`'s lifetime. This is
    // expressed without unsafe by rebuilding through a helper
    // that maps the (unreachable) stream case to an error.
    fn own<'a>(o: Object<'_>) -> Result<Object<'a>, Error> {
        Ok(match o {
            Object::Null => Object::Null,
            Object::Bool(b) => Object::Bool(b),
            Object::Int(v) => Object::Int(v),
            Object::Real(v) => Object::Real(v),
            Object::Name(n) => Object::Name(n),
            Object::Str(s) => Object::Str(s),
            Object::Array(items) => {
                Object::Array(items.into_iter().map(own).collect::<Result<Vec<_>, _>>()?)
            }
            Object::Dict(d) => Object::Dict(
                d.into_iter()
                    .map(|(k, v)| Ok((k, own(v)?)))
                    .collect::<Result<Vec<_>, Error>>()?,
            ),
            Object::Ref(n, g) => Object::Ref(n, g),
            Object::Stream { .. } => return Err(Error::BadObjectStream),
        })
    }
    own(value)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::format;

    /// Minimal PDF builder for fixtures: objects given as
    /// (num, body) with body the value bytes (dict+stream
    /// prebuilt by caller when needed); emits xref table or
    /// stream, optional Prev chain handled by caller appending
    /// revisions with `build_revision`.
    pub(crate) fn assemble(objs: &[(u32, Vec<u8>)], root: u32) -> Vec<u8> {
        let mut pdf = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
        let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();
        for (num, body) in objs {
            offsets.insert(*num, pdf.len());
            pdf.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        }
        let size = objs.iter().map(|o| o.0).max().unwrap_or(0) + 1;
        let xref_pos = pdf.len();
        pdf.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
        for n in 0..size {
            match offsets.get(&n) {
                Some(off) => pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes()),
                None => pdf.extend_from_slice(b"0000000000 65535 f \n"),
            }
        }
        pdf.extend_from_slice(
            format!("trailer\n<</Size {size}/Root {root} 0 R>>\nstartxref\n{xref_pos}\n%%EOF\n")
                .as_bytes(),
        );
        pdf
    }

    pub(crate) fn stream_obj(dict_extra: &str, data: &[u8]) -> Vec<u8> {
        let mut v = format!("<<{dict_extra}/Length {}>>\nstream\n", data.len()).into_bytes();
        v.extend_from_slice(data);
        v.extend_from_slice(b"\nendstream");
        v
    }

    /// zlib-wrap with stored DEFLATE blocks (fixture encoder).
    pub(crate) fn zlib_stored(data: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![0x78, 0x01];
        for (i, chunk) in data.chunks(65535).enumerate() {
            let last = (i + 1) * 65535 >= data.len();
            out.push(if last { 1 } else { 0 });
            out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        if data.is_empty() {
            out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
        }
        out.extend_from_slice(&adler32(data).to_be_bytes());
        out
    }

    #[test]
    fn xref_table_document_parses_and_accounts() {
        let pdf = assemble(
            &[
                (1, b"<</Type/Catalog/Pages 2 0 R>>".to_vec()),
                (2, b"<</Type/Pages/Kids[3 0 R]/Count 1>>".to_vec()),
                (
                    3,
                    b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>".to_vec(),
                ),
            ],
            1,
        );
        let doc = parse_document(&pdf, DEFAULT_LIMITS).unwrap();
        assert_eq!(doc.revisions.len(), 1);
        assert_eq!(doc.latest().len(), 3);
        assert!(doc.unaccounted.is_empty(), "{:?}", doc.unaccounted);
        assert_eq!(doc.root_ref(), Some((1, 0)));
    }

    #[test]
    fn orphan_bytes_are_unaccounted() {
        let mut pdf = assemble(
            &[
                (1, b"<</Type/Catalog/Pages 2 0 R>>".to_vec()),
                (2, b"<</Type/Pages/Kids[]/Count 0>>".to_vec()),
            ],
            1,
        );
        // Insert an orphan object before xref and fix nothing:
        // startxref/xref offsets shift, so instead append the
        // orphan into a rebuilt file manually.
        let orphan = b"9 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n";
        let xref_at = pdf.windows(6).position(|w| w == b"\nxref\n").unwrap() + 1;
        let mut rebuilt = pdf[..xref_at].to_vec();
        rebuilt.extend_from_slice(orphan);
        let new_xref = rebuilt.len();
        rebuilt.extend_from_slice(&pdf[xref_at..]);
        // Patch startxref number.
        let sx = find_subslice(&rebuilt, b"startxref\n").unwrap() + 10;
        let old_len = rebuilt[sx..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let mut tail = format!("{new_xref}").into_bytes();
        tail.extend_from_slice(&rebuilt[sx + old_len..]);
        rebuilt.truncate(sx);
        rebuilt.extend_from_slice(&tail);
        pdf = rebuilt;
        let doc = parse_document(&pdf, DEFAULT_LIMITS).unwrap();
        assert_eq!(doc.unaccounted.len(), 1);
        let (a, b) = doc.unaccounted[0];
        assert!(pdf[a..b].windows(7).any(|w| w == b"9 0 obj"));
    }

    #[test]
    fn xref_stream_and_object_stream() {
        // Objects: 1 catalog, 2 pages, 3 page (compressed in
        // ObjStm 4), 4 ObjStm, 5 xref stream.
        let embedded = b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 100 100]>>";
        let header = b"3 0 ";
        let mut objstm_data = header.to_vec();
        objstm_data.extend_from_slice(embedded);
        let objstm = stream_obj(
            &format!("/Type/ObjStm/N 1/First {}/Filter/FlateDecode", header.len()),
            &zlib_stored(&objstm_data),
        );
        let mut pdf = b"%PDF-1.5\n".to_vec();
        let mut off = BTreeMap::new();
        for (num, body) in [
            (1u32, b"<</Type/Catalog/Pages 2 0 R>>".to_vec()),
            (2, b"<</Type/Pages/Kids[3 0 R]/Count 1>>".to_vec()),
            (4, objstm),
        ] {
            off.insert(num, pdf.len());
            pdf.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
            pdf.extend_from_slice(&body);
            pdf.extend_from_slice(b"\nendobj\n");
        }
        // Xref stream entries W=[1 4 2], Index [0 6].
        let xref_pos = pdf.len();
        let mut entries = Vec::new();
        let mut push = |ty: u8, f2: u32, f3: u16| {
            entries.push(ty);
            entries.extend_from_slice(&f2.to_be_bytes());
            entries.extend_from_slice(&f3.to_be_bytes());
        };
        push(0, 0, 65535);
        push(1, off[&1] as u32, 0);
        push(1, off[&2] as u32, 0);
        push(2, 4, 0); // object 3 in ObjStm 4 index 0
        push(1, off[&4] as u32, 0);
        push(1, xref_pos as u32, 0);
        let xref_stream = stream_obj(
            "/Type/XRef/Size 6/Root 1 0 R/W[1 4 2]/Filter/FlateDecode",
            &zlib_stored(&entries),
        );
        pdf.extend_from_slice(b"5 0 obj\n");
        pdf.extend_from_slice(&xref_stream);
        pdf.extend_from_slice(format!("\nendobj\nstartxref\n{xref_pos}\n%%EOF\n").as_bytes());
        let doc = parse_document(&pdf, DEFAULT_LIMITS).unwrap();
        assert_eq!(doc.latest().len(), 4);
        let page = &doc.latest()[&3];
        assert_eq!(
            page.source,
            ObjectSource::Compressed {
                objstm: 4,
                index: 0
            }
        );
        assert_eq!(page.object.type_name(), Some(b"Page".as_slice()));
        assert!(doc.unaccounted.is_empty(), "{:?}", doc.unaccounted);
    }

    #[test]
    fn inflate_fixed_and_dynamic_and_predictor() {
        // Vectors produced with Python zlib level 9 (recorded
        // hex; decompression is the check, not the fixture).
        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
        let text_plain = b"The quick brown fox jumps over the lazy dog. ".repeat(40);
        let cases: Vec<(Vec<u8>, Vec<u8>)> = alloc::vec![
            (unhex("78dacb48cdc9c90700062c0215"), b"hello".to_vec()),
            (unhex("78da63601805c40200012c0001"), alloc::vec![0u8; 300]),
            (
                unhex("78da0bc94855282ccd4cce56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb29848c2a1e553caa7854f1a8e251c5c34b3100880a8637"),
                text_plain,
            ),
        ];
        for (comp, plain) in &cases {
            assert_eq!(
                zlib_decode(comp, 1 << 20).unwrap().as_slice(),
                plain.as_slice()
            );
        }
        // Corrupt Adler and truncated input rejected.
        let mut bad = cases[0].0.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(zlib_decode(&bad, 100), Err(Error::BadFlate));
        assert!(zlib_decode(&cases[0].0[..5], 100).is_err());
        // Output limit enforced.
        assert!(zlib_decode(&cases[1].0, 10).is_err());
        // PNG predictor: row filter Sub then Up.
        let data = [1u8, 10, 5, 5, 2, 1, 1, 1];
        let out = apply_predictor(&data, 15, 3, 1, 8).unwrap();
        assert_eq!(out, alloc::vec![10, 15, 20, 11, 16, 21]);
        assert_eq!(paeth(10, 20, 5), 20);
    }

    #[test]
    fn limits_and_malformed() {
        let pdf = assemble(
            &[
                (1, b"<</Type/Catalog/Pages 2 0 R>>".to_vec()),
                (2, b"<</Type/Pages/Kids[]/Count 0>>".to_vec()),
            ],
            1,
        );
        let mut small = DEFAULT_LIMITS;
        small.max_file_len = 10;
        assert_eq!(parse_document(&pdf, small).unwrap_err(), Error::TooLarge);
        assert_eq!(
            parse_document(b"not a pdf", DEFAULT_LIMITS).unwrap_err(),
            Error::BadHeader
        );
        // Duplicate dict key.
        let dup = assemble(
            &[
                (1, b"<</Type/Catalog/Type/Catalog/Pages 2 0 R>>".to_vec()),
                (2, b"<</Type/Pages/Kids[]/Count 0>>".to_vec()),
            ],
            1,
        );
        assert_eq!(
            parse_document(&dup, DEFAULT_LIMITS).unwrap_err(),
            Error::DuplicateDictKey
        );
        // Lying stream Length.
        let lying = assemble(
            &[
                (1, b"<</Type/Catalog/Pages 2 0 R>>".to_vec()),
                (2, b"<</Type/Pages/Kids[]/Count 0>>".to_vec()),
                (3, b"<</Length 2>>\nstream\nhello\nendstream".to_vec()),
            ],
            1,
        );
        assert_eq!(
            parse_document(&lying, DEFAULT_LIMITS).unwrap_err(),
            Error::BadStream
        );
    }
}
