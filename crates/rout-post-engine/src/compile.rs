//! The anti-tracking edition compiler.
//!
//! Input: author HTML plus a map of *local* image assets supplied by the
//! caller (bytes already in hand — this crate performs no I/O and no
//! network access, ever). Output: canonical HTML in which
//!
//! - every image is a `cid:` reference to a `multipart/related` part,
//! - there are zero external requests (no remote img/css/font/iframe),
//! - tracking pixels, scripts, forms, SVG/MathML, MSO conditionals,
//!   preload/prefetch links and event handlers are stripped,
//! - links are unwrapped from redirect/tracking wrappers and stripped of
//!   `utm_*`/`fbclid`/`gclid`/... parameters,
//! - serialization is canonical, so identical input compiles to identical
//!   bytes and therefore an identical edition hash (see [`edition_hash`]).
//!
//! The parser is an allowlist tokenizer, not a browser DOM. Anything it
//! does not explicitly understand is dropped or escaped as text. That is
//! the safe direction for email HTML: a construct we fail to recognize
//! must never reach a mail client as markup.
//!
//! Tier-S strictness: foreign content (SVG/MathML integration points
//! such as `annotation-xml`, `foreignObject`, `mglyph`, `mtext`),
//! namespaced VML/MSO elements (`v:shape`, `o:p`, `w:sdt`), CDATA
//! sections, doctypes with internal subsets, processing instructions,
//! bogus/abrupt comments and downlevel conditional markers are all
//! consumed as dropped subtrees, never re-emitted. Output is
//! re-serialized from the allowlist only, so mutation-XSS parser
//! differentials have no markup to mutate: text and attribute values
//! are entity-decoded once, bidi-control-stripped, then re-escaped.
//! Recompiling compiled output with the same assets is byte-identical
//! (a `cid:` image is accepted only when it exactly matches a supplied
//! asset's content-addressed CID), which the differential fuzzer and
//! the independent second scanner in [`crate::verify`] prove.

use std::collections::BTreeMap;

use crate::css::{sanitize_declarations, sanitize_stylesheet, style_hides_element, CssReport};
use crate::sha256::{hash_domain, sha256, to_hex};
use crate::url::sanitize_link;
use std::collections::BTreeSet;

/// Maximum author HTML accepted (bytes). Editions are newsletters, not
/// archives; a hard bound keeps every downstream proof/memory claim honest.
pub const MAX_INPUT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum single local image asset (bytes).
pub const MAX_ASSET_BYTES: usize = 5 * 1024 * 1024;
/// Maximum number of local image assets per edition.
pub const MAX_ASSETS: usize = 128;
/// Maximum element nesting depth accepted before flattening.
pub const MAX_DEPTH: usize = 64;

/// A local image supplied by the caller. `name` is the exact string the
/// author HTML references in `<img src="name">`.
#[derive(Debug, Clone)]
pub struct LocalAsset {
    /// Reference name used in author HTML (no path separators, no `..`).
    pub name: String,
    /// MIME type; must be an allowlisted raster image type.
    pub content_type: String,
    /// Raw bytes.
    pub bytes: Vec<u8>,
}

/// One `multipart/related` part of the compiled edition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidPart {
    /// Content-ID without angle brackets, e.g. `a1b2...@routpost.eu`.
    pub cid: String,
    /// MIME type of the part.
    pub content_type: String,
    /// Raw bytes.
    pub bytes: Vec<u8>,
    /// SHA-256 of `bytes`, lowercase hex.
    pub sha256_hex: String,
}

/// Everything the compiler stripped, counted. A non-zero report is normal
/// for imported HTML; it is the audit trail that tracking was removed,
/// not silently passed through.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RemovalReport {
    /// `<script>` elements removed (with content).
    pub scripts: usize,
    /// `<form>` and form controls removed.
    pub forms: usize,
    /// External (remote/data/blob) images removed.
    pub external_images: usize,
    /// Tracking pixels removed (1x1 / hidden images).
    pub tracking_pixels: usize,
    /// `<link>` elements removed (stylesheet/preload/prefetch/...).
    pub link_elements: usize,
    /// `<svg>`/`<math>` subtrees removed.
    pub svg_math: usize,
    /// MSO conditional comments / Office markup removed.
    pub mso_conditionals: usize,
    /// Other disallowed elements removed or unwrapped.
    pub disallowed_elements: usize,
    /// Disallowed attributes removed (`on*`, `srcset`, `background`, ...).
    pub disallowed_attributes: usize,
    /// Links dropped entirely (unsafe scheme etc.).
    pub links_dropped: usize,
    /// Tracking query parameters stripped from kept links.
    pub tracking_params: usize,
    /// Redirect wrappers unwrapped to their destination.
    pub wrappers_unwrapped: usize,
    /// CSS removals (declarations, at-rules, urls, hidden content).
    pub css: CssReport,
    /// Foreign-content elements removed (SVG/MathML integration points).
    pub foreign_content: usize,
    /// Namespaced elements removed (`v:shape`, `o:p`, `w:sdt`, ...).
    pub namespaced_elements: usize,
    /// CDATA sections removed.
    pub cdata_sections: usize,
    /// Bogus markup removed (doctype, PI, abrupt/bogus comments).
    pub bogus_markup: usize,
    /// Duplicate attributes removed (first occurrence wins).
    pub duplicate_attributes: usize,
}

/// A compiled edition: canonical HTML, plain-text alternative, CID parts,
/// removal report and the canonical edition hash.
#[derive(Debug, Clone)]
pub struct CompiledEdition {
    /// Canonical HTML; references images only via `cid:`.
    pub html: String,
    /// Plain-text rendering derived from the same parse.
    pub text: String,
    /// CID parts, sorted by CID, deduplicated by content hash.
    pub parts: Vec<CidPart>,
    /// Removal audit trail.
    pub report: RemovalReport,
    /// Canonical SHA-256 edition hash, lowercase hex. See [`edition_hash`].
    pub edition_hash_hex: String,
}

/// Why compilation failed. Compilation is otherwise total: hostile markup
/// is stripped, not an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// Input HTML exceeds [`MAX_INPUT_BYTES`].
    InputTooLarge,
    /// Too many assets.
    TooManyAssets,
    /// An asset exceeds [`MAX_ASSET_BYTES`] or has a forbidden name/type.
    BadAsset(String),
    /// Duplicate asset name.
    DuplicateAsset(String),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InputTooLarge => write!(f, "input HTML exceeds {MAX_INPUT_BYTES} bytes"),
            Self::TooManyAssets => write!(f, "more than {MAX_ASSETS} local assets"),
            Self::BadAsset(name) => write!(f, "asset rejected: {name}"),
            Self::DuplicateAsset(name) => write!(f, "duplicate asset name: {name}"),
        }
    }
}

impl std::error::Error for CompileError {}

/// Raster image types allowed as CID parts. SVG is excluded on purpose:
/// it is an XML document that can carry script and external references.
const ALLOWED_IMAGE_TYPES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/avif",
];

/// Elements kept as markup. Everything else is dropped (with content for
/// [`DROP_WITH_CONTENT`], unwrapped otherwise).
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

/// Elements removed together with their entire subtree.
const DROP_WITH_CONTENT: &[&str] = &[
    "script",
    "form",
    "iframe",
    "object",
    "embed",
    "svg",
    "math",
    "template",
    "noscript",
    "video",
    "audio",
    "canvas",
    "map",
    "select",
    "textarea",
    "button",
    "head",
    "title",
    "frameset",
    "frame",
    "applet",
    "base",
    "link",
    "meta",
    "input",
    "source",
    "track",
    "area",
    "param",
    "portal",
    "slot",
    "shadow",
    // Raw-text / RCDATA / legacy active elements: content parsing
    // differs between browsers and mail clients (mXSS surface).
    "plaintext",
    "xmp",
    "noembed",
    "noframes",
    "listing",
    "isindex",
    "keygen",
    "menuitem",
    "nextid",
    "basefont",
    "bgsound",
    "blink",
    "fencedframe",
    "image",
    // Foreign content and its HTML integration points.
    "annotation-xml",
    "foreignobject",
    "mglyph",
    "mtext",
    "mi",
    "mo",
    "mn",
    "ms",
    "mrow",
    "mfrac",
    "msqrt",
    "mroot",
    "msub",
    "msup",
    "mtable",
    "mtr",
    "mtd",
    "semantics",
    "desc",
    "definition-src",
    "color-profile",
    "font-face",
    "font-face-src",
    "font-face-uri",
    "font-face-format",
    "font-face-name",
    "glyph",
    "glyphref",
    "marker",
    "mask",
    "pattern",
    "symbol",
    "use",
    "animate",
    "animatemotion",
    "animatetransform",
    "set",
    "handler",
    "listener",
    "mpath",
    "view",
    "cursor",
    "switch",
    "textpath",
    "tref",
    "tspan",
    "altglyph",
    // Office / XML islands.
    "xml",
    "o:p",
];

/// Foreign-content elements counted separately in the report.
const FOREIGN_CONTENT: &[&str] = &[
    "svg",
    "math",
    "annotation-xml",
    "foreignobject",
    "mglyph",
    "mtext",
    "mi",
    "mo",
    "mn",
    "ms",
    "mrow",
    "semantics",
    "desc",
    "use",
    "animate",
    "set",
    "symbol",
    "marker",
    "mask",
    "pattern",
    "glyph",
    "textpath",
    "tspan",
];

const VOID_ELEMENTS: &[&str] = &["br", "hr", "img"];

fn asset_name_is_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains(':')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Compile author HTML + local assets into a zero-external-request edition.
///
/// # Errors
/// Only for bound violations (oversized input/assets, bad asset metadata).
/// Hostile markup is stripped and counted in the report, never an error.
pub fn compile(html: &str, assets: &[LocalAsset]) -> Result<CompiledEdition, CompileError> {
    if html.len() > MAX_INPUT_BYTES {
        return Err(CompileError::InputTooLarge);
    }
    if assets.len() > MAX_ASSETS {
        return Err(CompileError::TooManyAssets);
    }
    let mut by_name: BTreeMap<&str, &LocalAsset> = BTreeMap::new();
    for asset in assets {
        if !asset_name_is_valid(&asset.name)
            || asset.bytes.is_empty()
            || asset.bytes.len() > MAX_ASSET_BYTES
            || !ALLOWED_IMAGE_TYPES.contains(&asset.content_type.as_str())
        {
            return Err(CompileError::BadAsset(asset.name.clone()));
        }
        if by_name.insert(asset.name.as_str(), asset).is_some() {
            return Err(CompileError::DuplicateAsset(asset.name.clone()));
        }
    }

    let hidden_selectors = collect_hidden_selectors(html);
    let mut compiler = Compiler {
        assets: by_name,
        parts_by_hash: BTreeMap::new(),
        report: RemovalReport::default(),
        html_out: String::new(),
        text_out: String::new(),
        hidden_selectors,
    };
    compiler.run(html);

    let mut parts: Vec<CidPart> = compiler.parts_by_hash.into_values().collect();
    parts.sort_by(|a, b| a.cid.cmp(&b.cid));
    let html_out = compiler.html_out;
    let text_out = normalize_text(&compiler.text_out);
    let hash = edition_hash(&html_out, &text_out, &parts);
    Ok(CompiledEdition {
        html: html_out,
        text: text_out,
        parts,
        report: compiler.report,
        edition_hash_hex: to_hex(&hash),
    })
}

/// Canonical edition hash:
/// `SHA256("ROUT-POST-EDITION-v1" || 0x00 || len(html)||html ||
///         len(text)||text || for each part sorted by CID:
///         len(cid)||cid || len(type)||type || sha256(bytes))`
/// with all lengths u64 big-endian. This is the value appended to the
/// transparency log; anyone holding the edition can recompute it.
#[must_use]
pub fn edition_hash(html: &str, text: &str, parts: &[CidPart]) -> [u8; 32] {
    let mut sorted: Vec<&CidPart> = parts.iter().collect();
    sorted.sort_by(|a, b| a.cid.cmp(&b.cid));
    let mut fields: Vec<&[u8]> = vec![html.as_bytes(), text.as_bytes()];
    let part_hashes: Vec<[u8; 32]> = sorted.iter().map(|p| sha256(&p.bytes)).collect();
    for (part, hash) in sorted.iter().zip(part_hashes.iter()) {
        fields.push(part.cid.as_bytes());
        fields.push(part.content_type.as_bytes());
        fields.push(hash.as_slice());
    }
    hash_domain("ROUT-POST-EDITION-v1", &fields)
}

/// Deterministic CID for asset bytes: first 32 hex chars of the content
/// hash at the POST domain. Same bytes, same CID, on every machine.
#[must_use]
pub fn cid_for_bytes(bytes: &[u8]) -> String {
    let digest = sha256(bytes);
    format!("{}@routpost.eu", &to_hex(&digest)[..32])
}

struct Compiler<'a> {
    assets: BTreeMap<&'a str, &'a LocalAsset>,
    parts_by_hash: BTreeMap<String, CidPart>,
    report: RemovalReport,
    html_out: String,
    text_out: String,
    /// Simple selectors (`.class`, `#id`, `img.class`) whose stylesheet
    /// rule hides the element; matching images are tracking pixels.
    hidden_selectors: BTreeSet<String>,
}

/// One open element on the stack. `emitted=false` means unwrapped/dropped:
/// children still process (for unwrap) but no tag is serialized.
struct Open {
    name: String,
    emitted: bool,
}

impl Compiler<'_> {
    fn run(&mut self, input: &str) {
        let bytes = input.as_bytes();
        let mut i = 0usize;
        let mut stack: Vec<Open> = Vec::new();
        while i < bytes.len() {
            if bytes[i] == b'<' {
                if let Some(consumed) = self.handle_markup(input, i, &mut stack) {
                    i += consumed;
                    continue;
                }
                // A '<' that does not start valid markup is literal text.
                self.push_text("<");
                i += 1;
            } else {
                let start = i;
                while i < bytes.len() && bytes[i] != b'<' {
                    i += 1;
                }
                let raw = &input[start..i];
                self.push_text(&decode_entities(raw));
            }
        }
        // Close anything left open, innermost first (canonical output is
        // always well-nested even when the input is not).
        while let Some(open) = stack.pop() {
            if open.emitted && !VOID_ELEMENTS.contains(&open.name.as_str()) {
                self.html_out.push_str("</");
                self.html_out.push_str(&open.name);
                self.html_out.push('>');
            }
        }
    }

    fn push_text(&mut self, text: &str) {
        // Canonical text: CRLF/CR -> LF, NUL and C0 controls (except \n,\t)
        // dropped, then HTML-escaped.
        let mut clean = String::with_capacity(text.len());
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    clean.push('\n');
                }
                '\n' | '\t' => clean.push(c),
                c if (c as u32) < 0x20 || c as u32 == 0x7f => {}
                // Bidi embedding/override/isolate controls, BOM, soft
                // hyphen and Unicode tag characters: invisible text that
                // reorders or smuggles content past the reader.
                c if matches!(c as u32, 0x202a..=0x202e | 0x2066..=0x2069 | 0xfeff | 0x00ad | 0xe0001 | 0xe0020..=0xe007f) =>
                    {}
                c => clean.push(c),
            }
        }
        self.text_out.push_str(&clean);
        escape_text_into(&clean, &mut self.html_out);
    }

    /// Handle markup starting at `input[start] == '<'`. Returns bytes
    /// consumed, or `None` if this is not markup at all.
    fn handle_markup(&mut self, input: &str, start: usize, stack: &mut Vec<Open>) -> Option<usize> {
        let rest = &input[start..];
        // Comments, including MSO conditionals: <!--[if mso]>...<![endif]-->
        // Abrupt closings <!--> and <!---> and the --!> bogus close are
        // handled so a conditional cannot leak its body as markup.
        if rest.starts_with("<!--") {
            let end = comment_end(rest);
            let body = &rest[..end.min(rest.len())];
            let lower = body.to_ascii_lowercase();
            if lower.contains("[if") || lower.contains("endif") || lower.contains("mso") {
                self.report.mso_conditionals += 1;
            }
            return Some(end);
        }
        // CDATA: in HTML this is a bogus comment, in foreign content it
        // is character data. Either way the whole section is dropped;
        // consuming only to the first '>' would leak the remainder.
        if rest
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("<![CDATA["))
        {
            self.report.cdata_sections += 1;
            let end = rest[9..].find("]]>").map_or(rest.len(), |e| 9 + e + 3);
            return Some(end);
        }
        // Downlevel conditional markers without comment wrapping:
        // <![if mso]>...<![endif]> hides its body from non-Outlook
        // clients, so we drop it; <![if !mso]> reveals its body, so we
        // keep the body and drop only the markers.
        if rest
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("<![if"))
        {
            let marker_end = rest.find('>').map_or(rest.len(), |e| e + 1);
            let condition = rest[..marker_end].to_ascii_lowercase();
            self.report.mso_conditionals += 1;
            let negated = condition.contains("!mso")
                || condition.contains("!ie")
                || condition.contains("! mso")
                || condition.contains("! ie");
            if negated {
                return Some(marker_end);
            }
            // Skip to the matching <![endif]>, counting nested markers.
            let lower = input[start + marker_end..].to_ascii_lowercase();
            let mut depth: i32 = 1;
            let mut i = 0usize;
            while i < lower.len() {
                let next_if = lower[i..].find("<![if").map(|p| i + p);
                let next_endif = lower[i..].find("<![endif").map(|p| i + p);
                match (next_if, next_endif) {
                    (_, None) => return Some(rest.len()),
                    (Some(o), Some(c)) if o < c => {
                        depth += 1;
                        i = o + 5;
                    }
                    (_, Some(c)) => {
                        depth -= 1;
                        let after = c + 8;
                        if depth == 0 {
                            let end = lower[after..]
                                .find('>')
                                .map_or(lower.len(), |e| after + e + 1);
                            return Some(marker_end + end);
                        }
                        i = after;
                    }
                }
            }
            return Some(rest.len());
        }
        if rest
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("<![endif"))
        {
            self.report.mso_conditionals += 1;
            let end = rest.find('>').map_or(rest.len(), |e| e + 1);
            return Some(end);
        }
        // Doctype (including an internal subset with ENTITY declarations:
        // XXE / billion-laughs surface), other <!...> declarations and
        // <?...> processing instructions / bogus comments.
        if rest.starts_with("<!") || rest.starts_with("<?") {
            self.report.bogus_markup += 1;
            self.report.disallowed_elements += 1;
            return Some(declaration_end(rest));
        }
        // Closing tag. `</>` and `</ x>` are bogus comments in HTML:
        // consume to '>' and drop, never treat as text that a downstream
        // parser could re-interpret.
        if let Some(after) = rest.strip_prefix("</") {
            let name_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b':' || *b == b'.')
                .count();
            if name_len == 0 {
                self.report.bogus_markup += 1;
                let end = rest.find('>').map_or(rest.len(), |e| e + 1);
                return Some(end);
            }
            let name = after[..name_len].to_ascii_lowercase();
            let end = rest.find('>').map_or(rest.len(), |e| e + 1);
            self.close_element(&name, stack);
            return Some(end);
        }
        // Opening tag.
        let after = &rest[1..];
        if !after
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
        {
            return None;
        }
        let Some(tag_end) = find_tag_end(rest) else {
            // Unterminated tag: treat '<' as text, rescan the rest.
            return None;
        };
        let tag_src = &rest[1..tag_end];
        let self_closing = tag_src.trim_end().ends_with('/');
        let (name, attrs, duplicates, invalid_attrs) = parse_tag(tag_src);
        self.report.duplicate_attributes += duplicates;
        self.report.disallowed_attributes += invalid_attrs;
        let consumed = tag_end + 1;

        // Namespaced elements (VML v:shape, Office o:p/w:sdt, xlink:*):
        // drop the whole subtree. Their children are Outlook-only
        // rendering instructions, never edition content.
        if name.contains(':') {
            self.report.namespaced_elements += 1;
            let prefix = name.split(':').next().unwrap_or_default();
            if matches!(prefix, "v" | "o" | "w" | "m" | "x" | "st1") {
                self.report.mso_conditionals += 1;
            }
            if self_closing {
                return Some(consumed);
            }
            let skipped_len = skip_subtree(&input[start + consumed..], &name);
            let skipped = &input[start + consumed..start + consumed + skipped_len];
            self.count_nested_dropped(skipped);
            return Some(consumed + skipped_len);
        }

        if DROP_WITH_CONTENT.contains(&name.as_str()) {
            self.count_dropped(&name);
            if matches!(
                name.as_str(),
                "link"
                    | "meta"
                    | "base"
                    | "input"
                    | "source"
                    | "track"
                    | "area"
                    | "param"
                    | "frame"
                    | "embed"
                    | "isindex"
                    | "keygen"
                    | "basefont"
                    | "bgsound"
                    | "nextid"
                    | "image"
                    | "use"
                    | "mpath"
                    | "set"
                    | "animate"
                    | "animatemotion"
                    | "animatetransform"
            ) || self_closing
            {
                return Some(consumed);
            }
            // Skip the whole subtree, counting nested same-name opens.
            // Hostile elements nested inside (e.g. <script>/<link> inside
            // a dropped <head>) are counted too: the report is an audit
            // trail of everything removed, not just subtree roots.
            let skipped_len = skip_subtree(&input[start + consumed..], &name);
            let skipped = &input[start + consumed..start + consumed + skipped_len];
            self.count_nested_dropped(skipped);
            return Some(consumed + skipped_len);
        }

        if !ALLOWED_ELEMENTS.contains(&name.as_str()) {
            self.report.disallowed_elements += 1;
            if !self_closing && !VOID_ELEMENTS.contains(&name.as_str()) {
                stack.push(Open {
                    name,
                    emitted: false,
                });
            }
            return Some(consumed);
        }

        if stack.len() >= MAX_DEPTH {
            // Flatten beyond the depth bound instead of recursing forever.
            self.report.disallowed_elements += 1;
            if !self_closing && !VOID_ELEMENTS.contains(&name.as_str()) {
                stack.push(Open {
                    name,
                    emitted: false,
                });
            }
            return Some(consumed);
        }

        match name.as_str() {
            "style" => {
                // Raw-text element: content up to </style>, CSS-compiled.
                // A type/media attribute never changes that: output is a
                // plain <style> with allowlist-compiled CSS or nothing.
                for (attr, _) in &attrs {
                    if attr != "type" && attr != "media" {
                        self.report.disallowed_attributes += 1;
                    }
                }
                let content_start = start + consumed;
                let (content, total) = take_raw_text(&input[content_start..], "style");
                let (css, css_report) = sanitize_stylesheet(&decode_entities(content));
                self.report.css.merge(css_report);
                if !css.is_empty() {
                    self.html_out.push_str("<style>");
                    self.html_out.push_str(&css);
                    self.html_out.push_str("</style>");
                }
                Some(consumed + total)
            }
            "img" => {
                self.emit_img(&attrs);
                Some(consumed)
            }
            "br" => {
                self.html_out.push_str("<br>");
                self.text_out.push('\n');
                Some(consumed)
            }
            "hr" => {
                self.html_out.push_str("<hr>");
                self.text_out.push_str("\n---\n");
                Some(consumed)
            }
            _ => {
                let emitted_attrs = self.filter_attrs(&name, &attrs);
                self.html_out.push('<');
                self.html_out.push_str(&name);
                self.html_out.push_str(&emitted_attrs);
                self.html_out.push('>');
                if is_block(&name) {
                    self.text_out.push('\n');
                }
                if self_closing {
                    self.html_out.push_str("</");
                    self.html_out.push_str(&name);
                    self.html_out.push('>');
                } else {
                    stack.push(Open {
                        name,
                        emitted: true,
                    });
                }
                Some(consumed)
            }
        }
    }

    fn count_nested_dropped(&mut self, skipped: &str) {
        let lower = skipped.to_ascii_lowercase();
        for (tag, counter) in [
            ("<script", 0u8),
            ("<link", 1),
            ("<form", 2),
            ("<svg", 3),
            ("<math", 3),
        ] {
            let n = lower.matches(tag).count();
            match counter {
                0 => self.report.scripts += n,
                1 => self.report.link_elements += n,
                2 => self.report.forms += n,
                _ => self.report.svg_math += n,
            }
        }
    }

    fn count_dropped(&mut self, name: &str) {
        match name {
            "script" => self.report.scripts += 1,
            "form" | "input" | "select" | "textarea" | "button" => self.report.forms += 1,
            "link" => self.report.link_elements += 1,
            "svg" | "math" => {
                self.report.svg_math += 1;
                self.report.foreign_content += 1;
            }
            name if FOREIGN_CONTENT.contains(&name) => {
                self.report.foreign_content += 1;
                self.report.svg_math += 1;
            }
            _ => self.report.disallowed_elements += 1,
        }
    }

    fn close_element(&mut self, name: &str, stack: &mut Vec<Open>) {
        // Find the matching open element; close everything above it too.
        let Some(pos) = stack.iter().rposition(|o| o.name == name) else {
            return; // stray closer: ignore
        };
        while stack.len() > pos {
            let open = stack.pop().expect("stack non-empty");
            if open.emitted && !VOID_ELEMENTS.contains(&open.name.as_str()) {
                self.html_out.push_str("</");
                self.html_out.push_str(&open.name);
                self.html_out.push('>');
                if is_block(&open.name) {
                    self.text_out.push('\n');
                }
            }
        }
    }

    /// Attribute allowlist per element. Returns canonical attribute string
    /// (fixed order) and counts removals.
    fn filter_attrs(&mut self, element: &str, attrs: &[(String, String)]) -> String {
        let mut out = String::new();
        let get = |key: &str| -> Option<&str> {
            attrs
                .iter()
                .find(|(n, _)| n == key)
                .map(|(_, v)| v.as_str())
        };
        for (name, _) in attrs {
            // One arm per element keeps the allowlist auditable as a table.
            #[allow(clippy::match_same_arms)]
            let allowed = match (element, name.as_str()) {
                ("a", "href" | "title") => true,
                ("td" | "th", "colspan" | "rowspan" | "align" | "valign") => true,
                ("table", "cellpadding" | "cellspacing" | "border" | "align" | "width") => true,
                ("img", "src" | "alt" | "width" | "height" | "title") => true,
                (_, "class" | "id" | "style" | "lang" | "dir" | "align") => true,
                ("ol", "start" | "type") => true,
                ("li", "value") => true,
                ("blockquote" | "q", "cite") => false, // cite= is a fetch hint in some clients
                _ => false,
            };
            if !allowed {
                self.report.disallowed_attributes += 1;
            }
        }
        if element == "a" {
            if let Some(href) = get("href") {
                match sanitize_link(&decode_entities(href)) {
                    Some((clean, link_report)) => {
                        self.report.tracking_params += link_report.tracking_params_removed;
                        self.report.wrappers_unwrapped += link_report.wrappers_unwrapped;
                        push_attr(&mut out, "href", &clean);
                        // rel is fixed by us, never author-controlled:
                        // no opener, no referrer leak to the destination.
                        out.push_str(" rel=\"noopener noreferrer\"");
                    }
                    None => {
                        self.report.links_dropped += 1;
                    }
                }
            }
            if let Some(title) = get("title") {
                push_attr(&mut out, "title", &clean_attr_text(&decode_entities(title)));
            }
        }
        for key in ["class", "id"] {
            if let Some(value) = get(key) {
                let value = decode_entities(value);
                if value_is_token_list(&value) {
                    push_attr(&mut out, key, value.trim());
                } else {
                    self.report.disallowed_attributes += 1;
                }
            }
        }
        if let Some(value) = get("lang") {
            let value = decode_entities(value);
            if lang_is_valid(value.trim()) {
                push_attr(&mut out, "lang", value.trim());
            } else {
                self.report.disallowed_attributes += 1;
            }
        }
        if let Some(value) = get("dir") {
            let value = decode_entities(value).to_ascii_lowercase();
            if matches!(value.trim(), "ltr" | "rtl" | "auto") {
                push_attr(&mut out, "dir", value.trim());
            } else {
                self.report.disallowed_attributes += 1;
            }
        }
        if let Some(value) = get("align") {
            let value = decode_entities(value).to_ascii_lowercase();
            if matches!(
                value.trim(),
                "left" | "right" | "center" | "justify" | "char"
            ) {
                push_attr(&mut out, "align", value.trim());
            } else {
                self.report.disallowed_attributes += 1;
            }
        }
        if element == "td" || element == "th" {
            for key in ["colspan", "rowspan"] {
                if let Some(value) = get(key) {
                    if let Some(n) = parse_small_uint(value, 100) {
                        push_attr(&mut out, key, &n.to_string());
                    }
                }
            }
            if let Some(value) = get("valign") {
                if matches!(value, "top" | "middle" | "bottom" | "baseline") {
                    push_attr(&mut out, "valign", value);
                }
            }
        }
        if element == "table" {
            for key in ["cellpadding", "cellspacing", "border"] {
                if let Some(value) = get(key) {
                    if let Some(n) = parse_small_uint(value, 100) {
                        push_attr(&mut out, key, &n.to_string());
                    }
                }
            }
            if let Some(value) = get("width") {
                if let Some(n) = parse_dimension(value) {
                    push_attr(&mut out, "width", &n);
                }
            }
        }
        if element == "ol" {
            if let Some(value) = get("start") {
                if let Some(n) = parse_small_uint(value, 100_000) {
                    push_attr(&mut out, "start", &n.to_string());
                }
            }
            if let Some(value) = get("type") {
                if matches!(value, "1" | "a" | "A" | "i" | "I") {
                    push_attr(&mut out, "type", value);
                }
            }
        }
        if element == "li" {
            if let Some(value) = get("value") {
                if let Some(n) = parse_small_uint(value, 100_000) {
                    push_attr(&mut out, "value", &n.to_string());
                }
            }
        }
        if let Some(style) = get("style") {
            let (css, css_report) = sanitize_declarations(&decode_entities(style));
            self.report.css.merge(css_report);
            if !css.is_empty() {
                push_attr(&mut out, "style", &css);
            }
        }
        out
    }

    fn img_hidden_by_rule(&self, attrs: &[(String, String)]) -> bool {
        if self.hidden_selectors.is_empty() {
            return false;
        }
        if self.hidden_selectors.contains("img") {
            return true;
        }
        for (name, value) in attrs {
            let value = decode_entities(value).to_ascii_lowercase();
            match name.as_str() {
                "class" => {
                    for class in value.split_whitespace() {
                        if self.hidden_selectors.contains(&format!(".{class}"))
                            || self.hidden_selectors.contains(&format!("img.{class}"))
                        {
                            return true;
                        }
                    }
                }
                "id" => {
                    let id = value.trim();
                    if self.hidden_selectors.contains(&format!("#{id}"))
                        || self.hidden_selectors.contains(&format!("img#{id}"))
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn emit_img(&mut self, attrs: &[(String, String)]) {
        let get = |key: &str| -> Option<&str> {
            attrs
                .iter()
                .find(|(n, _)| n == key)
                .map(|(_, v)| v.as_str())
        };
        for (name, _) in attrs {
            if !matches!(
                name.as_str(),
                "src" | "alt" | "width" | "height" | "title" | "class" | "id" | "style"
            ) {
                self.report.disallowed_attributes += 1;
            }
        }
        let width = get("width").and_then(|v| parse_small_uint(v, 100_000));
        let height = get("height").and_then(|v| parse_small_uint(v, 100_000));
        let style_raw = get("style").map(decode_entities).unwrap_or_default();
        // Hiding however spelled: display : none, display:\6e one,
        // opacity:0.0, visibility:hidden, off-screen position, ...
        let hidden_style = style_hides_element(&style_raw);
        // Hidden by a stylesheet rule targeting this class/id/element.
        let hidden_by_rule = self.img_hidden_by_rule(attrs);
        // A 1px dimension in either axis is a spacer/tracking pixel.
        let tiny = matches!(width, Some(w) if w <= 1) || matches!(height, Some(h) if h <= 1);
        if tiny || hidden_style || hidden_by_rule {
            self.report.tracking_pixels += 1;
            return;
        }
        let Some(src_raw) = get("src") else {
            self.report.external_images += 1;
            return;
        };
        let src = decode_entities(src_raw);
        let src = src.trim();
        // Only an exact local asset name survives — or, for idempotent
        // recompilation of compiled output, a cid: that exactly matches
        // a supplied asset's content-addressed CID. http:, https:,
        // data:, blob:, //host, /path, ../ and unknown cid: are rejected.
        let asset = if let Some(cid) = src.strip_prefix("cid:") {
            self.assets
                .values()
                .find(|asset| cid_for_bytes(&asset.bytes) == cid)
                .copied()
        } else {
            self.assets.get(src).copied()
        };
        let Some(asset) = asset else {
            self.report.external_images += 1;
            return;
        };
        let cid = cid_for_bytes(&asset.bytes);
        let hash_hex = to_hex(&sha256(&asset.bytes));
        self.parts_by_hash
            .entry(hash_hex.clone())
            .or_insert_with(|| CidPart {
                cid: cid.clone(),
                content_type: asset.content_type.clone(),
                bytes: asset.bytes.clone(),
                sha256_hex: hash_hex,
            });
        let mut out = String::from("<img");
        push_attr(&mut out, "src", &format!("cid:{cid}"));
        let alt = clean_attr_text(&get("alt").map(decode_entities).unwrap_or_default());
        push_attr(&mut out, "alt", alt.trim());
        if let Some(title) = get("title") {
            push_attr(&mut out, "title", &clean_attr_text(&decode_entities(title)));
        }
        if let Some(w) = width {
            push_attr(&mut out, "width", &w.to_string());
        }
        if let Some(h) = height {
            push_attr(&mut out, "height", &h.to_string());
        }
        for key in ["class", "id"] {
            if let Some(value) = get(key) {
                let value = decode_entities(value);
                if value_is_token_list(&value) {
                    push_attr(&mut out, key, value.trim());
                }
            }
        }
        if !style_raw.is_empty() {
            let (css, css_report) = sanitize_declarations(&style_raw);
            self.report.css.merge(css_report);
            if !css.is_empty() {
                push_attr(&mut out, "style", &css);
            }
        }
        out.push('>');
        self.html_out.push_str(&out);
        if !alt.trim().is_empty() {
            self.text_out.push('[');
            self.text_out.push_str(alt.trim());
            self.text_out.push(']');
        }
    }
}

/// Byte length of a comment starting at `rest[..4] == "<!--"`, including
/// abrupt closings `<!-->` / `<!--->` and the bogus `--!>` close.
fn comment_end(rest: &str) -> usize {
    debug_assert!(rest.starts_with("<!--"));
    if rest.starts_with("<!-->") {
        return 5;
    }
    if rest.starts_with("<!--->") {
        return 6;
    }
    let body = &rest[4..];
    let normal = body.find("-->").map(|e| 4 + e + 3);
    let bogus = body.find("--!>").map(|e| 4 + e + 4);
    match (normal, bogus) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => rest.len(),
    }
}

/// Byte length of a `<!...>` declaration or `<?...>` processing
/// instruction. A doctype internal subset `[...]` (ENTITY declarations)
/// is consumed whole, bracket- and quote-aware, so an entity definition
/// cannot leak markup after the first `>`.
fn declaration_end(rest: &str) -> usize {
    let mut quote: Option<u8> = None;
    let mut bracket_depth: i32 = 0;
    for (i, b) in rest.bytes().enumerate().skip(2) {
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'>' if bracket_depth == 0 => return i + 1,
                _ => {}
            },
        }
    }
    rest.len()
}

/// Strip bidi/invisible controls and C0 controls from an attribute text
/// value (title/alt), mirroring the text-node rule.
fn clean_attr_text(value: &str) -> String {
    value
        .chars()
        .filter(|c| {
            !matches!(*c as u32, 0x202a..=0x202e | 0x2066..=0x2069 | 0xfeff | 0x00ad | 0xe0001 | 0xe0020..=0xe007f)
                && ((*c as u32) >= 0x20 || *c == '\t')
                && *c as u32 != 0x7f
        })
        .collect()
}

fn lang_is_valid(value: &str) -> bool {
    // BCP 47 subset: primary subtag 2-3 letters, then 2-8 char subtags.
    let mut parts = value.split('-');
    let Some(primary) = parts.next() else {
        return false;
    };
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    parts.all(|part| {
        (2..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// Pre-scan `<style>` elements for simple selectors whose rule hides the
/// element (`.preheader{display:none}`, `#pixel{opacity:0}`,
/// `img.tracker{width:1px}`). The hiding declarations themselves are
/// dropped by the CSS compiler; this correlation is what stops the
/// *image* they targeted from being emitted as a tracking pixel.
fn collect_hidden_selectors(html: &str) -> BTreeSet<String> {
    let mut hidden = BTreeSet::new();
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("<style") {
        let tag_start = search_from + rel;
        let Some(tag_end_rel) = lower[tag_start..].find('>') else {
            break;
        };
        let content_start = tag_start + tag_end_rel + 1;
        let Some(close_rel) = lower[content_start..].find("</style") else {
            break;
        };
        let content = &html[content_start..content_start + close_rel];
        search_from = content_start + close_rel + 7;
        // Split into selector { body } rules on the raw text; escapes and
        // comments inside are handled by style_hides_element, and only
        // simple selectors are recorded.
        let mut rest = content;
        while let Some(open) = rest.find('{') {
            let selector = rest[..open].trim();
            let Some(close) = rest[open..].find('}') else {
                break;
            };
            let body = &rest[open + 1..open + close];
            if style_hides_element(body) {
                for part in selector.split(',') {
                    let part = part.trim();
                    // Record the last compound of a descendant/child chain
                    // when it is a simple .class/#id/img.class selector.
                    let compound = part
                        .rsplit([' ', '>'])
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase();
                    if is_simple_selector(&compound) {
                        hidden.insert(compound);
                    }
                }
            }
            rest = &rest[open + close + 1..];
        }
    }
    hidden
}

fn is_simple_selector(selector: &str) -> bool {
    if selector.is_empty() || selector.len() > 128 {
        return false;
    }
    let mut chars = selector.chars();
    if let Some('.' | '#') = chars.next() {
        selector[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    } else {
        // element, element.class or element#id
        let (element, rest) = match selector.find(['.', '#']) {
            Some(idx) => (&selector[..idx], &selector[idx..]),
            None => (selector, ""),
        };
        !element.is_empty()
            && element
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && (rest.is_empty()
                || rest[1..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    }
}

fn is_block(name: &str) -> bool {
    matches!(
        name,
        "p" | "div"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "main"
            | "blockquote"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "li"
            | "tr"
            | "figure"
            | "figcaption"
            | "pre"
            | "table"
            | "ul"
            | "ol"
            | "dl"
    )
}

fn value_is_token_list(value: &str) -> bool {
    let v = value.trim();
    !v.is_empty()
        && v.len() <= 256
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" -_".contains(&b))
}

fn parse_small_uint(value: &str, max: u32) -> Option<u32> {
    let v = value.trim();
    if v.is_empty() || v.len() > 6 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = v.parse().ok()?;
    (n <= max).then_some(n)
}

fn parse_dimension(value: &str) -> Option<String> {
    let v = value.trim();
    if let Some(pct) = v.strip_suffix('%') {
        parse_small_uint(pct, 100).map(|n| format!("{n}%"))
    } else {
        parse_small_uint(v, 100_000).map(|n| n.to_string())
    }
}

fn push_attr(out: &mut String, name: &str, value: &str) {
    out.push(' ');
    out.push_str(name);
    out.push_str("=\"");
    escape_attr_into(value, out);
    out.push('"');
}

fn escape_text_into(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
}

fn escape_attr_into(value: &str, out: &mut String) {
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
}

/// Find the index of the `>` ending a tag starting at `rest[0] == '<'`,
/// respecting quoted attribute values.
fn find_tag_end(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut quote: Option<u8> = None;
    for (i, b) in bytes.iter().enumerate().skip(1) {
        match quote {
            Some(q) => {
                if *b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(*b),
                b'>' => return Some(i),
                b'<' => return None, // nested '<' before '>': not a tag
                _ => {}
            },
        }
    }
    None
}

/// Parse `name attr=value attr2='v' attr3="v" flag` (tag source without
/// angle brackets). Returns (name, attrs, `duplicate_count`,
/// `invalid_attr_count`). Attribute names are lowercased and must be plain
/// idents with an optional namespace colon (`xlink:href` parses, then is
/// dropped by the allowlist); names containing quotes, backticks,
/// slashes or controls are invalid and dropped here. First occurrence
/// of a duplicate wins, like browsers; later duplicates are counted.
fn parse_tag(src: &str) -> (String, Vec<(String, String)>, usize, usize) {
    let src = src.trim_end().strip_suffix('/').unwrap_or(src);
    // Tag name: alphanumerics, '-', ':' (namespace), '.' (Office names).
    // Anything else (e.g. the '/' in <a/href=x>) ends the name and the
    // remainder is parsed as attributes, which the allowlist then judges;
    // a name that is not exactly an allowed element is never emitted.
    let name_len = src
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b':' || *b == b'.')
        .count();
    let name = src[..name_len].to_ascii_lowercase();
    let mut rest = &src[name_len..];
    let mut attrs: Vec<(String, String)> = Vec::new();
    let mut duplicates = 0usize;
    let mut invalid = 0usize;
    loop {
        rest = rest.trim_start_matches([' ', '\t', '\n', '\r', '\u{000c}']);
        if rest.is_empty() {
            break;
        }
        // Stray separators between attributes (a lone '/' as in
        // <p / class=x>) are skipped, as browsers do.
        if rest.starts_with('/') && !rest.starts_with("/=") {
            rest = &rest[1..];
            continue;
        }
        let attr_len = rest
            .bytes()
            .take_while(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'=' | b'/' | b'>'))
            .count();
        if attr_len == 0 {
            invalid += 1;
            // Skip one char (UTF-8 safe).
            let step = rest.chars().next().map_or(1, char::len_utf8);
            rest = &rest[step.min(rest.len())..];
            continue;
        }
        let raw_name = &rest[..attr_len];
        let attr_name = raw_name.to_ascii_lowercase();
        rest = rest[attr_len..].trim_start_matches([' ', '\t', '\n', '\r', '\u{000c}']);
        let value = if let Some(after_eq) = rest.strip_prefix('=') {
            let after_eq = after_eq.trim_start_matches([' ', '\t', '\n', '\r', '\u{000c}']);
            if let Some(quoted) = after_eq.strip_prefix('"') {
                if let Some(end) = quoted.find('"') {
                    let v = &quoted[..end];
                    rest = &quoted[end + 1..];
                    v.to_string()
                } else {
                    rest = "";
                    quoted.to_string()
                }
            } else if let Some(quoted) = after_eq.strip_prefix('\'') {
                if let Some(end) = quoted.find('\'') {
                    let v = &quoted[..end];
                    rest = &quoted[end + 1..];
                    v.to_string()
                } else {
                    rest = "";
                    quoted.to_string()
                }
            } else if let Some(backticked) = after_eq.strip_prefix('`') {
                // Backtick-quoted values are an old-IE smuggling spelling;
                // parse the value so it is judged, never emitted raw.
                if let Some(end) = backticked.find('`') {
                    let v = &backticked[..end];
                    rest = &backticked[end + 1..];
                    v.to_string()
                } else {
                    rest = "";
                    backticked.to_string()
                }
            } else {
                let vlen = after_eq
                    .bytes()
                    .take_while(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'>'))
                    .count();
                let v = &after_eq[..vlen];
                rest = &after_eq[vlen..];
                v.to_string()
            }
        } else {
            String::new()
        };
        if !attr_name_is_valid(&attr_name) {
            invalid += 1;
            continue;
        }
        if attrs.iter().any(|(n, _)| *n == attr_name) {
            duplicates += 1;
        } else {
            attrs.push((attr_name, value));
        }
    }
    (name, attrs, duplicates, invalid)
}

fn attr_name_is_valid(name: &str) -> bool {
    // Plain ident, or one namespace colon: href, data-x, xlink:href,
    // xml:base, xmlns:xlink. Quotes/backticks/controls/unicode in a name
    // are parser-differential bait and are dropped.
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    let mut parts = name.split(':');
    let first = parts.next().unwrap_or_default();
    let second = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let part_ok = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    part_ok(first) && second.is_none_or(part_ok)
}

/// Skip a dropped subtree: scan for matching close tags, counting nested
/// opens of the same name. Comments and CDATA sections inside are
/// skipped whole so a fake `</script>` inside them cannot end the
/// subtree early and leak the remainder as markup; self-closing nested
/// opens do not increase depth. Returns bytes consumed from `input`.
fn skip_subtree(input: &str, name: &str) -> usize {
    let lower = input.to_ascii_lowercase();
    let open_pat = format!("<{name}");
    let close_pat = format!("</{name}");
    let mut depth: i32 = 1;
    let mut i = 0usize;
    while i < lower.len() {
        // Earliest of: comment, CDATA, nested open, close.
        let candidates = [
            lower[i..].find("<!--").map(|p| (i + p, 0u8)),
            lower[i..].find("<![cdata[").map(|p| (i + p, 1u8)),
            lower[i..].find(&open_pat).map(|p| (i + p, 2u8)),
            lower[i..].find(&close_pat).map(|p| (i + p, 3u8)),
        ];
        let Some((pos, kind)) = candidates.into_iter().flatten().min_by_key(|(p, _)| *p) else {
            return input.len();
        };
        match kind {
            0 => {
                i = pos + comment_end(&input[pos..]);
            }
            1 => {
                i = lower[pos..]
                    .find("]]>")
                    .map_or(lower.len(), |e| pos + e + 3);
            }
            2 => {
                let after = pos + open_pat.len();
                let boundary = lower[after..].bytes().next().is_some_and(|b| {
                    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'>' | b'/')
                });
                if boundary {
                    // Self-closing nested open does not increase depth.
                    let tag_end = lower[after..].find('>').map_or(lower.len(), |e| after + e);
                    if !lower[after..tag_end].trim_end().ends_with('/') {
                        depth += 1;
                    }
                    i = tag_end.saturating_add(1).min(lower.len());
                } else {
                    i = after;
                }
            }
            _ => {
                let after = pos + close_pat.len();
                let boundary = lower[after..]
                    .bytes()
                    .next()
                    .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'>' | b'/'));
                if !boundary {
                    i = after;
                    continue;
                }
                depth -= 1;
                if depth == 0 {
                    let end = input[after..]
                        .find('>')
                        .map_or(input.len(), |e| after + e + 1);
                    return end;
                }
                i = after;
            }
        }
    }
    input.len()
}

/// Take raw text up to a real `</name ...>` close (name boundary
/// required, so `</stylex>` does not close a style element); returns
/// (content, bytes consumed including the close tag).
fn take_raw_text<'a>(input: &'a str, name: &str) -> (&'a str, usize) {
    let lower = input.to_ascii_lowercase();
    let close_pat = format!("</{name}");
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&close_pat) {
        let idx = search_from + rel;
        let after = idx + close_pat.len();
        let boundary = lower[after..]
            .bytes()
            .next()
            .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'>' | b'/'));
        if boundary {
            let end = input[after..]
                .find('>')
                .map_or(input.len(), |e| after + e + 1);
            return (&input[..idx], end);
        }
        search_from = after;
    }
    (input, input.len())
}

/// Named character references recognised by the decoder: the XML five,
/// whitespace/colon/slash spellings used in scheme smuggling, and common
/// typographic entities. Unknown entities stay literal (and are then
/// escaped on output, so they cannot become markup).
fn named_entity(entity: &str) -> Option<char> {
    Some(match entity {
        "amp" | "AMP" => '&',
        "lt" | "LT" => '<',
        "gt" | "GT" => '>',
        "quot" | "QUOT" => '"',
        "apos" => '\'',
        "nbsp" => '\u{00a0}',
        "Tab" => '\t',
        "NewLine" => '\n',
        "colon" => ':',
        "sol" => '/',
        "bsol" => '\\',
        "lpar" => '(',
        "rpar" => ')',
        "lsqb" => '[',
        "rsqb" => ']',
        "lcub" => '{',
        "rcub" => '}',
        "semi" => ';',
        "equals" => '=',
        "quest" => '?',
        "commat" => '@',
        "dollar" => '$',
        "percnt" => '%',
        "plus" => '+',
        "comma" => ',',
        "period" => '.',
        "hyphen" => '\u{2010}',
        "lowbar" => '_',
        "verbar" => '|',
        "ast" => '*',
        "excl" => '!',
        "num" => '#',
        "grave" => '`',
        "copy" => '\u{00a9}',
        "reg" => '\u{00ae}',
        "trade" => '\u{2122}',
        "hellip" => '\u{2026}',
        "mdash" => '\u{2014}',
        "ndash" => '\u{2013}',
        "lsquo" => '\u{2018}',
        "rsquo" => '\u{2019}',
        "ldquo" => '\u{201c}',
        "rdquo" => '\u{201d}',
        "laquo" => '\u{00ab}',
        "raquo" => '\u{00bb}',
        "times" => '\u{00d7}',
        "divide" => '\u{00f7}',
        "plusmn" => '\u{00b1}',
        "deg" => '\u{00b0}',
        "micro" => '\u{00b5}',
        "para" => '\u{00b6}',
        "sect" => '\u{00a7}',
        "middot" => '\u{00b7}',
        "bull" => '\u{2022}',
        "dagger" => '\u{2020}',
        "euro" => '\u{20ac}',
        "pound" => '\u{00a3}',
        "yen" => '\u{00a5}',
        "cent" => '\u{00a2}',
        "curren" => '\u{00a4}',
        "eacute" => '\u{00e9}',
        "egrave" => '\u{00e8}',
        "agrave" => '\u{00e0}',
        "ccedil" => '\u{00e7}',
        "uuml" => '\u{00fc}',
        "ouml" => '\u{00f6}',
        "auml" => '\u{00e4}',
        "szlig" => '\u{00df}',
        _ => return None,
    })
}

/// Map a numeric character reference the way the HTML standard does:
/// NUL, surrogates and out-of-range become U+FFFD, and the C1 range
/// 0x80..=0x9F maps through the Windows-1252 table.
fn numeric_entity(n: u32) -> char {
    match n {
        0 => '\u{fffd}',
        0x80 => '\u{20ac}',
        0x82 => '\u{201a}',
        0x83 => '\u{0192}',
        0x84 => '\u{201e}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02c6}',
        0x89 => '\u{2030}',
        0x8a => '\u{0160}',
        0x8b => '\u{2039}',
        0x8c => '\u{0152}',
        0x8e => '\u{017d}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201c}',
        0x94 => '\u{201d}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02dc}',
        0x99 => '\u{2122}',
        0x9a => '\u{0161}',
        0x9b => '\u{203a}',
        0x9c => '\u{0153}',
        0x9e => '\u{017e}',
        0x9f => '\u{0178}',
        _ => char::from_u32(n).unwrap_or('\u{fffd}'),
    }
}

/// Decode HTML entities. Numeric references decode with or without the
/// trailing semicolon (`&#106avascript:` is `javascript:` to a browser,
/// so it must be to us); named references require the semicolon, except
/// the legacy `&amp`/`&lt`/`&gt`/`&quot`/`&nbsp`/`&copy` spellings when
/// not followed by an alphanumeric or `=`. Unknown entities stay literal
/// (and are then escaped on output, so they cannot become markup).
#[must_use]
pub fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let after_amp = &tail[1..];
        // Numeric reference, semicolon optional.
        if let Some(num) = after_amp.strip_prefix('#') {
            let (digits, radix) =
                if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                    let len = hex.bytes().take_while(u8::is_ascii_hexdigit).count();
                    (&hex[..len], 16)
                } else {
                    let len = num.bytes().take_while(u8::is_ascii_digit).count();
                    (&num[..len], 10)
                };
            if !digits.is_empty() && digits.len() <= 8 {
                if let Ok(n) = u32::from_str_radix(digits, radix) {
                    out.push(numeric_entity(n));
                    let mut consumed = 1 + 1 + digits.len();
                    if radix == 16 {
                        consumed += 1;
                    }
                    if tail[consumed..].starts_with(';') {
                        consumed += 1;
                    }
                    rest = &tail[consumed..];
                    continue;
                }
            }
            out.push('&');
            rest = after_amp;
            continue;
        }
        // Named reference with semicolon.
        let name_len = after_amp
            .bytes()
            .take_while(u8::is_ascii_alphanumeric)
            .count();
        if name_len > 0 && after_amp[name_len..].starts_with(';') {
            if let Some(c) = named_entity(&after_amp[..name_len]) {
                out.push(c);
                rest = &after_amp[name_len + 1..];
                continue;
            }
        }
        // Legacy named reference without semicolon.
        let mut legacy: Option<(&str, char)> = None;
        for name in ["amp", "lt", "gt", "quot", "nbsp", "copy"] {
            if let Some(tail_after) = after_amp.strip_prefix(name) {
                let next_ok = tail_after
                    .bytes()
                    .next()
                    .is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'=');
                if next_ok {
                    legacy = named_entity(name).map(|c| (name, c));
                }
                break;
            }
        }
        if let Some((name, c)) = legacy {
            out.push(c);
            rest = &after_amp[name.len()..];
            continue;
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
}

fn normalize_text(text: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let trimmed = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if trimmed.is_empty() {
            if lines.last().is_some_and(|l: &String| !l.is_empty()) {
                lines.push(String::new());
            }
        } else {
            lines.push(trimmed);
        }
    }
    while lines.last().is_some_and(std::string::String::is_empty) {
        lines.pop();
    }
    while lines.first().is_some_and(std::string::String::is_empty) {
        lines.remove(0);
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}
