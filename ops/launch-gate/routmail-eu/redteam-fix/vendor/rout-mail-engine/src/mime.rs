//! Strict RFC 5322 header-block parsing for the rewrite and signing
//! paths. This is deliberately not a general MIME library: it splits
//! a message into raw header fields (name, raw value bytes including
//! folding) and the body, rejecting everything that makes header
//! interpretation ambiguous between two parsers:
//!
//! * bare LF or bare CR anywhere in the header block (smuggling),
//! * a header line without a colon, or with whitespace before it,
//! * obs-fold that is not `CRLF` + WSP, empty header names,
//! * control bytes other than HTAB in values, non-ASCII field names,
//! * more than [`MAX_HEADERS`] fields or a field over [`MAX_FIELD`].
//!
//! Values are kept byte-exact so DKIM canonicalisation and the
//! reverse-alias rewrite operate on what was actually received, and
//! re-serialisation of an untouched message is byte-identical.

pub const MAX_HEADERS: usize = 256;
pub const MAX_FIELD: usize = 32 * 1024;
pub const MAX_HEADER_BLOCK: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Field name as received (ASCII, no colon).
    pub name: String,
    /// Raw value bytes after the colon, folding CRLF+WSP preserved,
    /// trailing CRLF removed.
    pub value: Vec<u8>,
}

impl Header {
    #[must_use]
    pub fn name_lc(&self) -> String {
        self.name.to_ascii_lowercase()
    }

    /// Unfolded, trimmed value as text (lossy only for display; all
    /// security decisions compare the raw bytes or ASCII subsets).
    #[must_use]
    pub fn value_text(&self) -> String {
        let mut out = Vec::with_capacity(self.value.len());
        let mut i = 0;
        while i < self.value.len() {
            if self.value[i] == b'\r' && self.value.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                out.push(self.value[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).trim().to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MimeError {
    BareLf,
    BareCr,
    NoHeaderBodySeparator,
    HeaderBlockTooLarge,
    TooManyHeaders,
    FieldTooLarge,
    MalformedLine,
    ControlByte,
}

impl Message {
    pub fn parse(raw: &[u8]) -> Result<Self, MimeError> {
        // Find the empty line. Scan line by line so a bare LF inside
        // the header block is an error, never a separator guess.
        let mut pos = 0usize;
        let mut header_end = None;
        while pos < raw.len() {
            if pos > MAX_HEADER_BLOCK {
                return Err(MimeError::HeaderBlockTooLarge);
            }
            match find_crlf(&raw[pos..]) {
                Some(rel) => {
                    let line = &raw[pos..pos + rel];
                    check_no_bare(line)?;
                    if line.is_empty() {
                        header_end = Some(pos);
                        pos += 2;
                        break;
                    }
                    pos += rel + 2;
                }
                None => {
                    check_no_bare(&raw[pos..])?;
                    return Err(MimeError::NoHeaderBodySeparator);
                }
            }
        }
        let header_end = header_end.ok_or(MimeError::NoHeaderBodySeparator)?;
        // header_end is the start of the empty line, so the block
        // ends with the last header's CRLF; strip it before splitting.
        let block = &raw[..header_end];
        let block = block.strip_suffix(b"\r\n").unwrap_or(block);
        let body = raw[pos..].to_vec();

        let mut headers: Vec<Header> = Vec::new();
        if !block.is_empty() {
            for line in split_crlf(block) {
                if line.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
                    // Continuation of the previous field.
                    let prev = headers.last_mut().ok_or(MimeError::MalformedLine)?;
                    prev.value.extend_from_slice(b"\r\n");
                    prev.value.extend_from_slice(line);
                    if prev.value.len() > MAX_FIELD {
                        return Err(MimeError::FieldTooLarge);
                    }
                    continue;
                }
                let colon = line
                    .iter()
                    .position(|&c| c == b':')
                    .ok_or(MimeError::MalformedLine)?;
                let name = &line[..colon];
                if name.is_empty() || name.iter().any(|&c| !(33..=126).contains(&c) || c == b':') {
                    return Err(MimeError::MalformedLine);
                }
                let value = &line[colon + 1..];
                if value.len() > MAX_FIELD {
                    return Err(MimeError::FieldTooLarge);
                }
                headers.push(Header {
                    name: String::from_utf8_lossy(name).into_owned(),
                    value: value.to_vec(),
                });
                if headers.len() > MAX_HEADERS {
                    return Err(MimeError::TooManyHeaders);
                }
            }
        }
        for h in &headers {
            for &c in &h.value {
                if (c < 0x20 && c != b'\t' && c != b'\r' && c != b'\n') || c == 0x7f {
                    return Err(MimeError::ControlByte);
                }
            }
        }
        Ok(Self { headers, body })
    }

    /// Byte-exact re-serialisation: `parse` then `serialise` is the
    /// identity on every accepted message (asserted in tests/fuzz).
    #[must_use]
    pub fn serialise(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for h in &self.headers {
            out.extend_from_slice(h.name.as_bytes());
            out.push(b':');
            out.extend_from_slice(&h.value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }

    #[must_use]
    pub fn get_all<'a>(&'a self, name_lc: &str) -> Vec<&'a Header> {
        self.headers
            .iter()
            .filter(|h| h.name_lc() == name_lc)
            .collect()
    }

    #[must_use]
    pub fn get_one(&self, name_lc: &str) -> Option<&Header> {
        let all = self.get_all(name_lc);
        if all.len() == 1 {
            all.first().copied()
        } else {
            None
        }
    }

    pub fn remove(&mut self, name_lc: &str) -> usize {
        let before = self.headers.len();
        self.headers.retain(|h| h.name_lc() != name_lc);
        before - self.headers.len()
    }

    pub fn set(&mut self, name: &str, value: &str) {
        self.remove(&name.to_ascii_lowercase());
        self.headers.push(Header {
            name: name.to_string(),
            value: format!(" {value}").into_bytes(),
        });
    }

    pub fn prepend(&mut self, name: &str, value: &str) {
        self.headers.insert(
            0,
            Header {
                name: name.to_string(),
                value: format!(" {value}").into_bytes(),
            },
        );
    }
}

/// Header field-name validity (RFC 5322 ftext): non-empty, printable
/// ASCII except colon. Pure core, Kani-proved; the full parser is
/// fuzz-covered.
#[must_use]
pub fn valid_header_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&c| (33..=126).contains(&c) && c != b':')
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

fn check_no_bare(line: &[u8]) -> Result<(), MimeError> {
    for &c in line {
        if c == b'\n' {
            return Err(MimeError::BareLf);
        }
        if c == b'\r' {
            return Err(MimeError::BareCr);
        }
    }
    Ok(())
}

fn split_crlf(block: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + 1 < block.len() {
        if block[i] == b'\r' && block[i + 1] == b'\n' {
            out.push(&block[start..i]);
            i += 2;
            start = i;
        } else {
            i += 1;
        }
    }
    out.push(&block[start..]);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_byte_exact_with_folding() {
        let raw =
            b"From: a@example.com\r\nSubject: hello\r\n\tworld\r\nX-A: 1\r\n\r\nbody\r\nline2";
        let m = Message::parse(raw).unwrap();
        assert_eq!(m.headers.len(), 3);
        assert_eq!(m.headers[1].value_text(), "hello\tworld");
        assert_eq!(m.serialise(), raw);
    }

    #[test]
    fn rejects_smuggling_shapes() {
        assert_eq!(
            Message::parse(b"From: a@b.co\nSubject: x\r\n\r\nbody"),
            Err(MimeError::BareLf)
        );
        assert_eq!(
            Message::parse(b"From : a@b.co\r\n\r\nbody"),
            Err(MimeError::MalformedLine)
        );
        assert_eq!(
            Message::parse(b" folded-first\r\n\r\nbody"),
            Err(MimeError::MalformedLine)
        );
        assert_eq!(
            Message::parse(b"From: a@b.co\r\nSubject: x"),
            Err(MimeError::NoHeaderBodySeparator)
        );
        assert_eq!(
            Message::parse(b"From: a\x01@b.co\r\n\r\nbody"),
            Err(MimeError::ControlByte)
        );
    }

    #[test]
    fn empty_headers_and_body_only() {
        let m = Message::parse(b"\r\nbody").unwrap();
        assert!(m.headers.is_empty());
        assert_eq!(m.body, b"body");
        assert_eq!(m.serialise(), b"\r\nbody");
    }
}
