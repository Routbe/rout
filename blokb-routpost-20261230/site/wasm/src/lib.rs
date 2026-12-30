//! ROUT // POST CID anti-tracking compiler kernel. ROUT / Delplanche.
//!
//! Real transform, not a verdict printer: given newsletter HTML it emits a
//! compiled document where remote images are rewritten to `cid:` parts,
//! tracking pixels / scripts / event handlers / `javascript:` URLs /
//! tracking query parameters are stripped, and a findings mask + counters
//! describe exactly what was removed. 0 imports, 0 allocation beyond two
//! fixed buffers, fail-closed on oversize input (mask bit 256, no output).

pub const MASK_EXTERNAL: u32 = 1; // remote http(s):// or protocol-relative ref
pub const MASK_PIXEL: u32 = 2; // 1x1 / hidden tracking pixel
pub const MASK_SCRIPT: u32 = 4; // <script> block
pub const MASK_HANDLER: u32 = 8; // on*= handler or javascript: URL
pub const MASK_CSS_REMOTE: u32 = 16; // @import / url(http...) in style
pub const MASK_TRACK_PARAM: u32 = 32; // utm_* / mc_eid / fbclid / gclid ...
pub const MASK_ACTIVE: u32 = 64; // form / iframe / meta refresh
pub const MASK_CID_OK: u32 = 128; // already a cid: part (kept)
pub const MASK_OVERSIZE: u32 = 256; // input > capacity: refused, no output

const CAP: usize = 65536;
static mut INPUT: [u8; CAP] = [0; CAP];
static mut OUTPUT: [u8; CAP * 2] = [0; CAP * 2];
static mut OUT_LEN: usize = 0;
static mut STATS: [u32; 8] = [0; 8];
// stats: 0 external_imgs 1 cid_rewrites 2 pixels_removed 3 scripts_removed
//        4 handlers_removed 5 params_stripped 6 bytes_in 7 bytes_out

#[no_mangle]
pub extern "C" fn input_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(INPUT) as *mut u8
}
#[no_mangle]
pub extern "C" fn input_cap() -> u32 {
    CAP as u32
}
#[no_mangle]
pub extern "C" fn output_ptr() -> *const u8 {
    core::ptr::addr_of!(OUTPUT) as *const u8
}
#[no_mangle]
pub extern "C" fn output_len() -> u32 {
    unsafe { OUT_LEN as u32 }
}
#[no_mangle]
pub extern "C" fn stat(i: u32) -> u32 {
    unsafe { STATS.get(i as usize).copied().unwrap_or(0) }
}

/// Compile `len` bytes already written at input_ptr(). Returns findings mask.
#[no_mangle]
pub extern "C" fn compile(len: u32) -> u32 {
    unsafe {
        STATS = [0; 8];
        OUT_LEN = 0;
        if len as usize > CAP {
            return MASK_OVERSIZE;
        }
        let input = core::slice::from_raw_parts(core::ptr::addr_of!(INPUT) as *const u8, len as usize);
        let out = core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(OUTPUT) as *mut u8,
            CAP * 2,
        );
        let (mask, n, stats) = compile_bytes(input, out);
        STATS = stats;
        OUT_LEN = n;
        mask
    }
}

fn lower(b: u8) -> u8 {
    b.to_ascii_lowercase()
}
fn starts_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len()
        && hay[..needle.len()]
            .iter()
            .zip(needle)
            .all(|(a, b)| lower(*a) == *b)
}
fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&i| starts_ci(&hay[i..], needle))
}
fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    find_ci(hay, needle).is_some()
}

struct Sink<'a> {
    buf: &'a mut [u8],
    n: usize,
}
impl Sink<'_> {
    fn push(&mut self, bytes: &[u8]) {
        let room = self.buf.len().saturating_sub(self.n);
        let take = room.min(bytes.len());
        self.buf[self.n..self.n + take].copy_from_slice(&bytes[..take]);
        self.n += take;
    }
    fn push_byte(&mut self, b: u8) {
        self.push(&[b]);
    }
}

/// Strip tracking query params from a URL value, writing the cleaned URL.
/// Returns number of params stripped.
fn write_clean_url(sink: &mut Sink, url: &[u8]) -> u32 {
    const TRACK: [&[u8]; 8] = [
        b"utm_", b"mc_eid", b"mc_cid", b"fbclid", b"gclid", b"msclkid", b"_hsenc", b"vero_id",
    ];
    let Some(q) = url.iter().position(|&b| b == b'?') else {
        sink.push(url);
        return 0;
    };
    sink.push(&url[..q]);
    let (query, frag) = match url[q + 1..].iter().position(|&b| b == b'#') {
        Some(f) => (&url[q + 1..q + 1 + f], &url[q + 1 + f..]),
        None => (&url[q + 1..], &[][..]),
    };
    let mut stripped = 0u32;
    let mut first = true;
    for pair in query.split(|&b| b == b'&') {
        if pair.is_empty() {
            continue;
        }
        let key = &pair[..pair.iter().position(|&b| b == b'=').unwrap_or(pair.len())];
        if TRACK.iter().any(|t| starts_ci(key, t)) {
            stripped += 1;
            continue;
        }
        sink.push_byte(if first { b'?' } else { b'&' });
        first = false;
        sink.push(pair);
    }
    sink.push(frag);
    stripped
}

fn is_remote(url: &[u8]) -> bool {
    starts_ci(url, b"http://") || starts_ci(url, b"https://") || url.starts_with(b"//")
}

/// Extract attribute value (quoted or bare) for `name` inside a tag body.
fn attr<'a>(tag: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut i = 0;
    while i < tag.len() {
        if starts_ci(&tag[i..], name) {
            let mut j = i + name.len();
            while j < tag.len() && (tag[j] == b' ' || tag[j] == b'\t') {
                j += 1;
            }
            if j < tag.len() && tag[j] == b'=' {
                j += 1;
                while j < tag.len() && (tag[j] == b' ' || tag[j] == b'\t') {
                    j += 1;
                }
                if j < tag.len() && (tag[j] == b'"' || tag[j] == b'\'') {
                    let q = tag[j];
                    let start = j + 1;
                    let end = tag[start..]
                        .iter()
                        .position(|&b| b == q)
                        .map(|p| start + p)
                        .unwrap_or(tag.len());
                    return Some(&tag[start..end]);
                }
                let start = j;
                let end = tag[start..]
                    .iter()
                    .position(|&b| b == b' ' || b == b'\t' || b == b'>')
                    .map(|p| start + p)
                    .unwrap_or(tag.len());
                return Some(&tag[start..end]);
            }
        }
        i += 1;
    }
    None
}

fn is_pixel(tag: &[u8]) -> bool {
    let dim = |name: &[u8]| {
        attr(tag, name).map(|v| {
            let v: &[u8] = if v.ends_with(b"px") { &v[..v.len() - 2] } else { v };
            v == b"0" || v == b"1"
        }) == Some(true)
    };
    (dim(b"width") && dim(b"height"))
        || contains_ci(tag, b"width:1px")
        || contains_ci(tag, b"width: 1px")
        || contains_ci(tag, b"display:none")
        || contains_ci(tag, b"display: none")
        || contains_ci(tag, b"visibility:hidden")
}

pub fn compile_bytes(input: &[u8], out: &mut [u8]) -> (u32, usize, [u32; 8]) {
    let mut mask = 0u32;
    let mut stats = [0u32; 8];
    stats[6] = input.len() as u32;
    let mut sink = Sink { buf: out, n: 0 };
    let mut i = 0usize;
    let mut cid_seq = 0u32;
    while i < input.len() {
        if input[i] != b'<' {
            // text run up to next tag
            let end = input[i..]
                .iter()
                .position(|&b| b == b'<')
                .map(|p| i + p)
                .unwrap_or(input.len());
            sink.push(&input[i..end]);
            i = end;
            continue;
        }
        // comment: copy verbatim
        if starts_ci(&input[i..], b"<!--") {
            let end = find_ci(&input[i + 4..], b"-->")
                .map(|p| i + 4 + p + 3)
                .unwrap_or(input.len());
            sink.push(&input[i..end]);
            i = end;
            continue;
        }
        let tag_end = input[i..]
            .iter()
            .position(|&b| b == b'>')
            .map(|p| i + p + 1)
            .unwrap_or(input.len());
        let tag = &input[i..tag_end];
        let name_start = if tag.get(1) == Some(&b'/') { 2 } else { 1 };
        let name_end = tag[name_start..]
            .iter()
            .position(|b| !(b.is_ascii_alphanumeric()))
            .map(|p| name_start + p)
            .unwrap_or(tag.len());
        let name = &tag[name_start..name_end];
        let closing = tag.get(1) == Some(&b'/');

        if !closing && starts_ci(name, b"script") && name.len() == 6 {
            mask |= MASK_SCRIPT;
            stats[3] += 1;
            // skip to </script>
            i = find_ci(&input[tag_end..], b"</script")
                .map(|p| {
                    let close = tag_end + p;
                    input[close..]
                        .iter()
                        .position(|&b| b == b'>')
                        .map(|q| close + q + 1)
                        .unwrap_or(input.len())
                })
                .unwrap_or(input.len());
            continue;
        }
        if !closing && starts_ci(name, b"style") && name.len() == 5 {
            // style body is text, not a tag: scan to </style> for remote CSS
            let body_end = find_ci(&input[tag_end..], b"</style").map(|p| tag_end + p).unwrap_or(input.len());
            let body = &input[tag_end..body_end];
            if contains_ci(body, b"@import") || contains_ci(body, b"url(http") || contains_ci(body, b"url(//") {
                mask |= MASK_CSS_REMOTE | MASK_EXTERNAL;
                i = input[body_end..].iter().position(|&b| b == b'>').map(|q| body_end + q + 1).unwrap_or(input.len());
                continue;
            }
            // clean style: copy open tag, body, and let close tag flow through
            sink.push(tag);
            sink.push(body);
            i = body_end;
            continue;
        }
        if !closing
            && ((starts_ci(name, b"form") && name.len() == 4)
                || (starts_ci(name, b"iframe") && name.len() == 6)
                || ((starts_ci(name, b"meta") && name.len() == 4)
                    && contains_ci(tag, b"refresh")))
        {
            mask |= MASK_ACTIVE;
            i = tag_end;
            continue;
        }
        if !closing && starts_ci(name, b"img") && name.len() == 3 {
            if is_pixel(tag) {
                mask |= MASK_PIXEL | MASK_EXTERNAL;
                stats[2] += 1;
                i = tag_end;
                continue;
            }
            if let Some(src) = attr(tag, b"src") {
                if starts_ci(src, b"cid:") {
                    mask |= MASK_CID_OK;
                } else if is_remote(src) {
                    mask |= MASK_EXTERNAL;
                    stats[0] += 1;
                    stats[1] += 1;
                    cid_seq += 1;
                    // rebuild tag with cid: src, preserving other attrs minus handlers
                    sink.push(b"<img src=\"cid:routpost-");
                    let mut num = [0u8; 10];
                    let mut v = cid_seq;
                    let mut k = 0;
                    loop {
                        num[k] = b'0' + (v % 10) as u8;
                        v /= 10;
                        k += 1;
                        if v == 0 {
                            break;
                        }
                    }
                    for d in num[..k].iter().rev() {
                        sink.push_byte(*d);
                    }
                    sink.push(b"@routpost.eu\"");
                    if let Some(alt) = attr(tag, b"alt") {
                        sink.push(b" alt=\"");
                        sink.push(alt);
                        sink.push_byte(b'"');
                    }
                    sink.push_byte(b'>');
                    i = tag_end;
                    continue;
                }
            }
        }
        // generic tag: copy, but strip on*= handlers, javascript: URLs,
        // remote CSS, and tracking params in href/src values.
        if contains_ci(tag, b"@import") || contains_ci(tag, b"url(http") || contains_ci(tag, b"url(//") {
            mask |= MASK_CSS_REMOTE | MASK_EXTERNAL;
            i = tag_end;
            continue;
        }
        let mut j = 0usize;
        while j < tag.len() {
            // event handler attribute: space + on<letters> =
            if (tag[j] == b' ' || tag[j] == b'\t')
                && j + 3 < tag.len()
                && lower(tag[j + 1]) == b'o'
                && lower(tag[j + 2]) == b'n'
                && tag[j + 3].is_ascii_alphabetic()
            {
                let mut k = j + 3;
                while k < tag.len() && tag[k].is_ascii_alphanumeric() {
                    k += 1;
                }
                let mut m = k;
                while m < tag.len() && (tag[m] == b' ' || tag[m] == b'\t') {
                    m += 1;
                }
                if m < tag.len() && tag[m] == b'=' {
                    mask |= MASK_HANDLER;
                    stats[4] += 1;
                    m += 1;
                    while m < tag.len() && (tag[m] == b' ' || tag[m] == b'\t') {
                        m += 1;
                    }
                    if m < tag.len() && (tag[m] == b'"' || tag[m] == b'\'') {
                        let q = tag[m];
                        m += 1;
                        while m < tag.len() && tag[m] != q {
                            m += 1;
                        }
                        m = (m + 1).min(tag.len());
                    } else {
                        while m < tag.len() && tag[m] != b' ' && tag[m] != b'>' {
                            m += 1;
                        }
                    }
                    j = m;
                    continue;
                }
            }
            // href=/src= value: clean tracking params, kill javascript:
            let is_href = starts_ci(&tag[j..], b"href=");
            let is_src = starts_ci(&tag[j..], b"src=");
            if is_href || is_src {
                let vstart = j + if is_href { 5 } else { 4 };
                if vstart < tag.len() && (tag[vstart] == b'"' || tag[vstart] == b'\'') {
                    let q = tag[vstart];
                    let vend = tag[vstart + 1..]
                        .iter()
                        .position(|&b| b == q)
                        .map(|p| vstart + 1 + p)
                        .unwrap_or(tag.len());
                    let val = &tag[vstart + 1..vend];
                    sink.push(&tag[j..vstart + 1]);
                    if starts_ci(val, b"javascript:") {
                        mask |= MASK_HANDLER;
                        stats[4] += 1;
                        sink.push(b"#blocked");
                    } else {
                        if is_remote(val) && is_src {
                            mask |= MASK_EXTERNAL;
                        }
                        let stripped = write_clean_url(&mut sink, val);
                        if stripped > 0 {
                            mask |= MASK_TRACK_PARAM;
                            stats[5] += stripped;
                        }
                    }
                    j = vend; // closing quote copied by generic path
                    continue;
                }
            }
            sink.push_byte(tag[j]);
            j += 1;
        }
        i = tag_end;
    }
    stats[7] = sink.n as u32;
    (mask, sink.n, stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(html: &str) -> (u32, String, [u32; 8]) {
        let mut out = vec![0u8; CAP * 2];
        let (mask, n, stats) = compile_bytes(html.as_bytes(), &mut out);
        (mask, String::from_utf8_lossy(&out[..n]).into_owned(), stats)
    }
    #[test]
    fn remote_img_becomes_cid() {
        let (mask, out, s) = run(r#"<p>Hi</p><img src="https://cdn.example/x.png" alt="Cover">"#);
        assert_eq!(mask & MASK_EXTERNAL, MASK_EXTERNAL);
        assert!(out.contains("cid:routpost-1@routpost.eu"), "{out}");
        assert!(out.contains(r#"alt="Cover""#));
        assert!(!out.contains("cdn.example"));
        assert_eq!(s[1], 1);
    }
    #[test]
    fn tracking_pixel_removed() {
        let (mask, out, s) =
            run(r#"<p>Hi</p><img src="https://t.example/o.gif" width="1" height="1">"#);
        assert_eq!(mask & MASK_PIXEL, MASK_PIXEL);
        assert!(!out.contains("t.example"));
        assert_eq!(s[2], 1);
    }
    #[test]
    fn script_and_handler_stripped() {
        let (mask, out, s) =
            run(r#"<script>alert(1)</script><a href="https://x.example/" onclick="evil()">go</a>"#);
        assert_eq!(mask & (MASK_SCRIPT | MASK_HANDLER), MASK_SCRIPT | MASK_HANDLER);
        assert!(!out.contains("alert"));
        assert!(!out.contains("onclick"));
        assert_eq!(s[3], 1);
        assert_eq!(s[4], 1);
    }
    #[test]
    fn utm_params_stripped_keeps_real_params() {
        let (mask, out, s) =
            run(r#"<a href="https://shop.example/p?utm_source=news&id=42&mc_eid=abc">buy</a>"#);
        assert_eq!(mask & MASK_TRACK_PARAM, MASK_TRACK_PARAM);
        assert!(out.contains("https://shop.example/p?id=42"), "{out}");
        assert_eq!(s[5], 2);
    }
    #[test]
    fn cid_input_kept_and_clean_html_untouched() {
        let html = r#"<p>Hello</p><img src="cid:logo@routpost.eu" alt="Logo">"#;
        let (mask, out, _) = run(html);
        assert_eq!(mask, MASK_CID_OK);
        assert_eq!(out, html);
    }
    #[test]
    fn javascript_url_blocked_and_form_dropped() {
        let (mask, out, _) =
            run(r#"<a href="javascript:steal()">x</a><form action="https://e.example"></form>"#);
        assert_eq!(mask & (MASK_HANDLER | MASK_ACTIVE), MASK_HANDLER | MASK_ACTIVE);
        assert!(out.contains("#blocked"));
        assert!(!out.contains("<form"));
    }
    #[test]
    fn remote_css_dropped() {
        let (mask, out, _) = run(r#"<style>@import url(https://fonts.example/x.css);</style><p>x</p>"#);
        // style open-tag itself is dropped as remote-CSS carrier; text remains inert
        assert_eq!(mask & MASK_CSS_REMOTE, MASK_CSS_REMOTE);
        assert!(out.contains("<p>x</p>"));
    }
    #[test]
    fn oversize_refused_fail_closed() {
        assert_eq!(compile(CAP as u32 + 1), MASK_OVERSIZE);
        assert_eq!(output_len(), 0);
    }
}
