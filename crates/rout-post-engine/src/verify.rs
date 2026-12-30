//! Independent second scanner for compiled editions.
//!
//! This is a deliberately separate tokenizer from
//! [`crate::compile`]: it re-reads compiled HTML the way a hostile
//! mail client might and reports every construct that could fetch,
//! execute, handle an event, or re-interpret markup. The differential
//! fuzzer asserts `scan_compiled(compile(x).html).is_clean()` and
//! byte-identical recompilation for every input, so a parser
//! differential between compiler and scanner is a test failure, not a
//! shipped edition.
//!
//! Clean means: only allowlisted elements/attributes, well-nested,
//! every attribute double-quoted exactly once, images only as
//! `cid:<32 hex>@routpost.eu`, links only as sanitized
//! https/http/mailto/fragment with the fixed `rel`, CSS with no
//! at-rule, no `url(`/`image-set(`/fetch function, no escape, no
//! comment, and no comment/CDATA/doctype/processing-instruction or
//! namespaced tag anywhere. Navigation links (`<a href>`) are counted
//! separately from fetch references: a link is not a request until a
//! reader clicks it, and it must already be wrapper-free.

use crate::url::sanitize_link;

/// One violation found by the second scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// Byte offset in the scanned HTML.
    pub offset: usize,
    /// What was found, e.g. `script element`, `event handler attribute`.
    pub kind: &'static str,
    /// The offending fragment, truncated.
    pub fragment: String,
}

/// Second-scan report. All counters except `navigation_links` and
/// `cid_images` must be zero for a compiled edition.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScanReport {
    /// External fetch references (non-CID img src, background, poster,
    /// srcset, ping, form action, ...).
    pub external_fetches: usize,
    /// Script-capable elements (script, iframe, object, embed, form,
    /// svg, math, template, ...).
    pub active_elements: usize,
    /// Event-handler attributes (`on*`).
    pub event_handlers: usize,
    /// CSS fetch references (`url(`, `image-set(`, `@import`, ...).
    pub css_fetches: usize,
    /// Other violations (nesting, quoting, duplicates, bogus markup).
    pub structural: usize,
    /// CID images seen (the only allowed fetch reference).
    pub cid_images: usize,
    /// Sanitized navigation links seen.
    pub navigation_links: usize,
    /// Every violation, in scan order.
    pub violations: Vec<Violation>,
}

impl ScanReport {
    /// True when the scanned HTML is a clean compiled edition.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.external_fetches == 0
            && self.active_elements == 0
            && self.event_handlers == 0
            && self.css_fetches == 0
            && self.structural == 0
            && self.violations.is_empty()
    }

    fn flag(&mut self, offset: usize, kind: &'static str, fragment: &str, counter: Counter) {
        match counter {
            Counter::External => self.external_fetches += 1,
            Counter::Active => self.active_elements += 1,
            Counter::Handler => self.event_handlers += 1,
            Counter::Css => self.css_fetches += 1,
            Counter::Structural => self.structural += 1,
        }
        self.violations.push(Violation {
            offset,
            kind,
            fragment: fragment.chars().take(80).collect(),
        });
    }
}

#[derive(Clone, Copy)]
enum Counter {
    External,
    Active,
    Handler,
    Css,
    Structural,
}

const ALLOWED_ELEMENTS: &[&str] = &[
    "a",
    "article",
    "b",
    "blockquote",
    "br",
    "caption",
    "cite",
    "code",
    "dd",
    "div",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "footer",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "i",
    "img",
    "li",
    "main",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "section",
    "small",
    "span",
    "strong",
    "style",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "u",
    "ul",
];

const VOID_ELEMENTS: &[&str] = &["br", "hr", "img"];

/// Attributes that fetch or navigate by themselves, on any element.
const FETCH_ATTRIBUTES: &[&str] = &[
    "background",
    "poster",
    "ping",
    "srcset",
    "imagesrcset",
    "dynsrc",
    "lowsrc",
    "longdesc",
    "usemap",
    "ismap",
    "action",
    "formaction",
    "data",
    "code",
    "codebase",
    "archive",
    "manifest",
    "cite",
    "xlink:href",
    "xml:base",
    "xmlns",
    "xmlns:xlink",
    "href",
    "src",
];

fn allowed_attribute(element: &str, attr: &str) -> bool {
    matches!(
        (element, attr),
        ("a", "href" | "rel" | "title")
            | (
                "img",
                "src" | "alt" | "title" | "width" | "height" | "class" | "id" | "style"
            )
            | ("td" | "th", "colspan" | "rowspan" | "valign")
            | ("table", "cellpadding" | "cellspacing" | "border" | "width")
            | ("ol", "start" | "type")
            | ("li", "value")
            | (_, "class" | "id" | "lang" | "dir" | "align" | "style")
    )
}

fn cid_is_canonical(src: &str) -> bool {
    let Some(rest) = src.strip_prefix("cid:") else {
        return false;
    };
    let Some((hash, domain)) = rest.split_once('@') else {
        return false;
    };
    domain == "routpost.eu"
        && hash.len() == 32
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Scan CSS text (style element body or style attribute value) for
/// anything that can fetch, execute, hide, or escape its context.
/// Compiled CSS contains no at-rule, escape, comment or fetch function.
fn scan_css(report: &mut ScanReport, offset: usize, css: &str) {
    let lower = css.to_ascii_lowercase();
    for needle in [
        "url(",
        "image-set(",
        "image(",
        "paint(",
        "element(",
        "cross-fade(",
        "expression(",
        "attr(",
        "var(",
        "env(",
        "@import",
        "@font-face",
        "@media",
        "@supports",
        "@layer",
        "@container",
        "@keyframes",
        "@charset",
        "@namespace",
        "@page",
        "behavior:",
        "-moz-binding:",
        "cursor:",
        "javascript:",
        "vbscript:",
        "data:",
        "/*",
        "\\",
        "<",
        "display:none",
        "visibility:hidden",
        "opacity:0",
    ] {
        if lower.contains(needle) {
            report.flag(
                offset,
                "css fetch or active construct",
                needle,
                Counter::Css,
            );
        }
    }
    if lower.contains('@') {
        report.flag(offset, "css at-rule", css, Counter::Css);
    }
}

/// Scan compiled HTML with the independent tokenizer. See module docs.
#[must_use]
pub fn scan_compiled(html: &str) -> ScanReport {
    let mut report = ScanReport::default();
    let bytes = html.as_bytes();
    let mut stack: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            // Text run: no raw controls, bidi overrides or tag chars.
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            for c in html[start..i].chars() {
                if matches!(c as u32, 0x202a..=0x202e | 0x2066..=0x2069 | 0xe0001 | 0xe0020..=0xe007f)
                    || ((c as u32) < 0x20 && !matches!(c, '\n' | '\t' | '\r'))
                {
                    report.flag(
                        start,
                        "invisible control in text",
                        &html[start..i],
                        Counter::Structural,
                    );
                    break;
                }
            }
            continue;
        }
        // Markup. Compiled output contains no comments, CDATA, doctype
        // or processing instructions: any of them is a violation.
        let rest = &html[i..];
        if rest.starts_with("<!--") || rest.starts_with("<!") || rest.starts_with("<?") {
            report.flag(
                i,
                "bogus markup in compiled output",
                rest,
                Counter::Structural,
            );
            let end = rest.find('>').map_or(rest.len(), |e| e + 1);
            i += end;
            continue;
        }
        let Some(tag_end) = find_tag_end(rest) else {
            report.flag(i, "unterminated tag", rest, Counter::Structural);
            break;
        };
        let tag_src = &rest[1..tag_end];
        i += tag_end + 1;
        if let Some(close) = tag_src.strip_prefix('/') {
            let name = close.trim().to_ascii_lowercase();
            match stack.pop() {
                Some(open) if open == name => {}
                _ => report.flag(i, "mismatched closing tag", tag_src, Counter::Structural),
            }
            continue;
        }
        let (name, attrs, attr_problems) = parse_tag_strict(tag_src);
        for problem in attr_problems {
            report.flag(i, problem, tag_src, Counter::Structural);
        }
        if name.contains(':') {
            report.flag(i, "namespaced element", tag_src, Counter::Active);
            continue;
        }
        if !ALLOWED_ELEMENTS.contains(&name.as_str()) {
            report.flag(i, "active or unknown element", tag_src, Counter::Active);
            // Still push non-void unknowns so nesting checks stay sane.
            if !VOID_ELEMENTS.contains(&name.as_str()) && !tag_src.trim_end().ends_with('/') {
                stack.push(name);
            }
            continue;
        }
        // Attribute checks.
        let mut seen: Vec<&str> = Vec::new();
        let mut href: Option<&str> = None;
        let mut rel: Option<&str> = None;
        for (attr, value) in &attrs {
            if seen.contains(&attr.as_str()) {
                report.flag(i, "duplicate attribute", tag_src, Counter::Structural);
            }
            seen.push(attr.as_str());
            if attr.starts_with("on") && attr.len() > 2 {
                report.flag(i, "event handler attribute", tag_src, Counter::Handler);
                continue;
            }
            if FETCH_ATTRIBUTES.contains(&attr.as_str())
                && !matches!(
                    (name.as_str(), attr.as_str()),
                    ("a", "href") | ("img", "src")
                )
            {
                report.flag(i, "fetch attribute", tag_src, Counter::External);
                continue;
            }
            if !allowed_attribute(&name, attr) {
                report.flag(i, "disallowed attribute", tag_src, Counter::Structural);
                continue;
            }
            match (name.as_str(), attr.as_str()) {
                ("img", "src") => {
                    if cid_is_canonical(value) {
                        report.cid_images += 1;
                    } else {
                        report.flag(i, "non-cid image source", tag_src, Counter::External);
                    }
                }
                ("a", "href") => href = Some(value.as_str()),
                ("a", "rel") => rel = Some(value.as_str()),
                (_, "style") => scan_css(&mut report, i, value),
                _ => {}
            }
            if value
                .chars()
                .any(|c| (c as u32) < 0x20 || matches!(c as u32, 0x202a..=0x202e | 0x2066..=0x2069))
            {
                report.flag(
                    i,
                    "control in attribute value",
                    tag_src,
                    Counter::Structural,
                );
            }
        }
        if name == "img" && !attrs.iter().any(|(attr, _)| attr == "src") {
            report.flag(i, "image without cid source", tag_src, Counter::External);
        }
        if name == "a" {
            if let Some(href_value) = href {
                report.navigation_links += 1;
                // The href must already be a fixed point of the link
                // sanitizer (entity-decoded as a browser would), with
                // the fixed rel. A wrapper or tracking parameter that
                // survived compilation fails here.
                let decoded = decode_attr_entities(href_value);
                match sanitize_link(&decoded) {
                    Some((clean, _)) if clean == decoded => {}
                    _ => report.flag(
                        i,
                        "href is not sanitizer fixed point",
                        tag_src,
                        Counter::External,
                    ),
                }
                if rel != Some("noopener noreferrer") {
                    report.flag(i, "link without fixed rel", tag_src, Counter::Structural);
                }
            }
        }
        if name == "style" {
            // Style body is raw text up to the matching close; scan it
            // as CSS and consume the close tag here.
            let body_start = i;
            let lower = html[body_start..].to_ascii_lowercase();
            if let Some(rel_idx) = lower.find("</style") {
                scan_css(
                    &mut report,
                    body_start,
                    &html[body_start..body_start + rel_idx],
                );
                let close_end = html[body_start + rel_idx..]
                    .find('>')
                    .map_or(html.len(), |e| body_start + rel_idx + e + 1);
                i = close_end;
            } else {
                report.flag(
                    i,
                    "unterminated style element",
                    tag_src,
                    Counter::Structural,
                );
                i = html.len();
            }
            continue;
        }
        if !VOID_ELEMENTS.contains(&name.as_str()) {
            if tag_src.trim_end().ends_with('/') {
                report.flag(
                    i,
                    "self-closing non-void element",
                    tag_src,
                    Counter::Structural,
                );
            } else {
                stack.push(name);
            }
        }
    }
    if !stack.is_empty() {
        report.flag(
            html.len(),
            "unclosed elements",
            &stack.join(","),
            Counter::Structural,
        );
    }
    report
}

fn find_tag_end(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut quote: Option<u8> = None;
    for (idx, b) in bytes.iter().enumerate().skip(1) {
        match quote {
            Some(q) => {
                if *b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(*b),
                b'>' => return Some(idx),
                b'<' => return None,
                _ => {}
            },
        }
    }
    None
}

/// Strict tag parse for compiled output: every attribute must be
/// `name="value"` with a plain lowercase name. Returns problems found.
fn parse_tag_strict(src: &str) -> (String, Vec<(String, String)>, Vec<&'static str>) {
    let mut problems = Vec::new();
    let name_len = src
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b':')
        .count();
    let name = src[..name_len].to_ascii_lowercase();
    if src[..name_len] != name {
        problems.push("non-canonical element name case");
    }
    let mut rest = &src[name_len..];
    let mut attrs = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() || rest == "/" {
            break;
        }
        let attr_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b':' || *b == b'_')
            .count();
        if attr_len == 0 {
            problems.push("malformed attribute");
            break;
        }
        let attr = rest[..attr_len].to_ascii_lowercase();
        if rest[..attr_len] != attr {
            problems.push("non-canonical attribute name case");
        }
        rest = &rest[attr_len..];
        if let Some(after_eq) = rest.strip_prefix('=') {
            if let Some(quoted) = after_eq.strip_prefix('"') {
                if let Some(end) = quoted.find('"') {
                    attrs.push((attr, quoted[..end].to_string()));
                    rest = &quoted[end + 1..];
                } else {
                    problems.push("unterminated attribute value");
                    break;
                }
            } else {
                problems.push("unquoted attribute value");
                let vlen = after_eq
                    .bytes()
                    .take_while(|b| !b.is_ascii_whitespace())
                    .count();
                attrs.push((attr, after_eq[..vlen].to_string()));
                rest = &after_eq[vlen..];
            }
        } else {
            problems.push("valueless attribute");
            attrs.push((attr, String::new()));
        }
    }
    (name, attrs, problems)
}

/// Minimal entity decoding for href fixed-point checking: `&amp;` is
/// what compiled output contains; anything else is left literal and
/// will fail the fixed-point check if it changes meaning.
fn decode_attr_entities(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}
