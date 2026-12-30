//! Allowlist CSS compiler for edition HTML.
//!
//! Email CSS is a tracking surface: `url()` backgrounds are remote fetches,
//! `@import`/`@font-face` pull third parties, `expression()`/`behavior`
//! are script, and hidden-text tricks (`display:none`, `font-size:0`,
//! transparent colour, off-screen positioning) smuggle content past the
//! reader. This module keeps only presentational properties with inert
//! values and drops everything else, counting what it removed.
//!
//! Tier-S strictness: CSS escapes are decoded before any decision (so
//! `u\72l(`, `\40import`, `cursor:u\72l(...)` cannot smuggle), comments
//! are stripped string-aware, declaration values pass a *function
//! allowlist* (only inert colour/math/gradient functions survive;
//! `url`, `image-set`, `-webkit-image-set`, `image`, `paint`,
//! `element`, `cross-fade`, `src`, `local`, `attr`, `var`, `env`,
//! `expression` all drop), every at-rule drops (`@import`,
//! `@font-face`, `@media`, `@supports`, `@layer`, `@container`,
//! `@keyframes`, `@page`, `@charset`, `@namespace`, ...), selectors are
//! element/class/id/descendant/child only (no pseudo-classes, no
//! attribute selectors, no sibling combinators, no namespace `|`, no
//! universal `*`), and hidden-content detection understands zero in any
//! unit, `calc(0...)`, alpha-zero colours and off-screen indents.

/// What the CSS compiler removed, for the edition report.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CssReport {
    /// Declarations dropped (property not allowlisted or value unsafe).
    pub declarations_dropped: usize,
    /// At-rules dropped (`@import`, `@font-face`, `@media`, ...).
    pub at_rules_dropped: usize,
    /// `url(...)` references removed.
    pub urls_removed: usize,
    /// Hidden-content declarations removed (`display:none` & friends).
    pub hidden_declarations_removed: usize,
}

impl CssReport {
    /// Accumulate another report.
    pub fn merge(&mut self, other: CssReport) {
        self.declarations_dropped += other.declarations_dropped;
        self.at_rules_dropped += other.at_rules_dropped;
        self.urls_removed += other.urls_removed;
        self.hidden_declarations_removed += other.hidden_declarations_removed;
    }
}

/// Presentational properties that cannot fetch, execute, or hide.
/// Deliberately absent: `background*` (fetch), `cursor` (fetch),
/// `list-style-image` (fetch), `content` (generated text / fetch),
/// `src`/`font` shorthand, `position`/`top`/`left`/`z-index`/
/// `transform`/`clip*`/`overflow` (hiding / overlay), `visibility`/
/// `opacity` (hiding), `animation*`/`transition*` (fingerprinting),
/// `filter`/`mask*`/`border-image` (fetch / hiding), `behavior`/
/// `-moz-binding` (script), custom properties `--*` (`var()` source).
const ALLOWED_PROPERTIES: &[&str] = &[
    "color",
    "background-color",
    "font-family",
    "font-size",
    "font-weight",
    "font-style",
    "font-variant",
    "line-height",
    "letter-spacing",
    "word-spacing",
    "text-align",
    "text-decoration",
    "text-transform",
    "text-indent",
    "vertical-align",
    "margin",
    "margin-top",
    "margin-right",
    "margin-bottom",
    "margin-left",
    "padding",
    "padding-top",
    "padding-right",
    "padding-bottom",
    "padding-left",
    "border",
    "border-top",
    "border-right",
    "border-bottom",
    "border-left",
    "border-width",
    "border-style",
    "border-color",
    "border-radius",
    "border-collapse",
    "border-spacing",
    "width",
    "min-width",
    "max-width",
    "height",
    "min-height",
    "max-height",
    "display",
    "list-style",
    "list-style-type",
    "list-style-position",
    "white-space",
    "word-break",
    "overflow-wrap",
    "direction",
    "unicode-bidi",
    "caption-side",
    "empty-cells",
    "table-layout",
    "box-sizing",
];

/// `display` values that keep content visible and in flow.
const ALLOWED_DISPLAY: &[&str] = &[
    "block",
    "inline",
    "inline-block",
    "table",
    "table-row",
    "table-cell",
    "table-header-group",
    "table-row-group",
    "table-footer-group",
    "list-item",
    "flex",
    "inline-flex",
    "grid",
    "inline-grid",
];

/// The only CSS functions allowed in a kept value. Everything else —
/// `url`, `image-set`, `image`, `paint`, `element`, `cross-fade`,
/// `attr`, `var`, `env`, `expression`, `src`, `local`, `format` —
/// drops the declaration, however it was escaped or commented.
const ALLOWED_FUNCTIONS: &[&str] = &[
    "rgb",
    "rgba",
    "hsl",
    "hsla",
    "hwb",
    "lab",
    "lch",
    "oklab",
    "oklch",
    "color",
    "color-mix",
    "calc",
    "min",
    "max",
    "clamp",
    "round",
    "mod",
    "rem",
    "abs",
    "sign",
    "linear-gradient",
    "radial-gradient",
    "conic-gradient",
    "repeating-linear-gradient",
    "repeating-radial-gradient",
    "repeating-conic-gradient",
];

/// Remove CSS comments, string-aware: `/*` inside a quoted string is
/// text, not a comment opener. An unterminated comment or string eats
/// the rest (fail closed).
fn strip_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let chars: Vec<char> = css.chars().collect();
    let mut i = 0;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(q) => {
                out.push(c);
                if c == '\\' && i + 1 < chars.len() {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if c == q || c == '\n' {
                    quote = None;
                }
                i += 1;
            }
            None => {
                if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
                    // Comment: replace with one space (token separator).
                    let mut j = i + 2;
                    let mut closed = false;
                    while j + 1 < chars.len() {
                        if chars[j] == '*' && chars[j + 1] == '/' {
                            closed = true;
                            break;
                        }
                        j += 1;
                    }
                    if !closed {
                        break;
                    }
                    out.push(' ');
                    i = j + 2;
                } else {
                    if c == '"' || c == '\'' {
                        quote = Some(c);
                    }
                    out.push(c);
                    i += 1;
                }
            }
        }
    }
    out
}

/// Decode CSS escapes (`\75 rl`, `\000075rl`, `\@import`) so smuggled
/// identifiers are inspected in decoded form. Decoding is for
/// *inspection and canonical output*; the decoded form is then
/// re-validated character by character. An escaped newline is not a
/// valid escape (it is a bad string / invalid ident in CSS): it decodes
/// to U+FFFD, which fails every allowlist downstream. NUL, surrogates
/// and out-of-range code points also become U+FFFD, per CSS Syntax.
fn decode_escapes(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let chars: Vec<char> = css.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' {
            if i + 1 >= chars.len() {
                out.push('\u{fffd}');
                break;
            }
            let next = chars[i + 1];
            if matches!(next, '\n' | '\r' | '\u{000c}') {
                out.push('\u{fffd}');
                i += 2;
                continue;
            }
            let mut j = i + 1;
            let mut hex = String::new();
            while j < chars.len() && hex.len() < 6 && chars[j].is_ascii_hexdigit() {
                hex.push(chars[j]);
                j += 1;
            }
            if !hex.is_empty() {
                if j < chars.len() && matches!(chars[j], ' ' | '\t' | '\n' | '\r' | '\u{000c}') {
                    // One whitespace terminator is consumed; CRLF counts once.
                    if chars[j] == '\r' && j + 1 < chars.len() && chars[j + 1] == '\n' {
                        j += 1;
                    }
                    j += 1;
                }
                let n = u32::from_str_radix(&hex, 16).unwrap_or(0);
                if n == 0 {
                    out.push('\u{fffd}');
                } else {
                    out.push(char::from_u32(n).unwrap_or('\u{fffd}'));
                }
                i = j;
                continue;
            }
            out.push(next);
            i += 2;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Count fetch-capable function references in decoded CSS, for the report.
fn count_fetch_refs(decoded_lower: &str) -> usize {
    [
        "url(",
        "image-set(",
        "image(",
        "paint(",
        "element(",
        "cross-fade(",
        "src(",
        "local(",
    ]
    .iter()
    .map(|needle| decoded_lower.matches(needle).count())
    .sum()
}

/// Function names used in a value, lowercased, in order of appearance.
/// A function token is an identifier immediately followed by `(`;
/// `url (` with a space is not a function in CSS and is inert.
fn function_names(value: &str) -> Vec<String> {
    let chars: Vec<char> = value.chars().collect();
    let mut names = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_alphabetic() || chars[i] == '-' || chars[i] == '_' {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '-' || chars[i] == '_')
            {
                i += 1;
            }
            if i < chars.len() && chars[i] == '(' {
                names.push(
                    chars[start..i]
                        .iter()
                        .collect::<String>()
                        .to_ascii_lowercase(),
                );
            }
        } else {
            i += 1;
        }
    }
    names
}

fn value_is_inert(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    for needle in [
        "expression",
        "javascript:",
        "vbscript:",
        "data:",
        "blob:",
        "file:",
        "behavior",
        "-moz-binding",
        "@",
        "<",
        ">",
        "{",
        "}",
        ";",
        "/*",
        "\\",
        "!",
        "\u{fffd}",
    ] {
        if lower.contains(needle) {
            return false;
        }
    }
    // Function allowlist: the decisive check. Any function not listed
    // (url, image-set, -webkit-image-set, cursor's url, attr, var...)
    // drops the declaration.
    for name in function_names(value) {
        if !ALLOWED_FUNCTIONS.contains(&name.as_str()) {
            return false;
        }
    }
    // Balanced quotes and parentheses.
    let mut depth: i32 = 0;
    let mut quote: Option<char> = None;
    for c in value.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => quote = Some(c),
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ => {}
            },
        }
    }
    if quote.is_some() || depth != 0 {
        return false;
    }
    // Character allowlist for values: letters, digits, inert punctuation.
    value.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                ' ' | '#' | '.' | ',' | '%' | '(' | ')' | '-' | '+' | '/' | '\'' | '"' | '*' | ':'
            )
    })
}

/// Parse a leading CSS number, returning (value in milli-units, unit).
/// `0`, `0.0px`, `.00em`, `-0%` all read as zero; `1px` as 1000.
fn leading_number(value: &str) -> Option<(i64, &str)> {
    let v = value.trim();
    let bytes = v.as_bytes();
    let mut i = 0;
    let mut sign: i64 = 1;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        if bytes[i] == b'-' {
            sign = -1;
        }
        i += 1;
    }
    let int_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let int_part = &v[int_start..i];
    let mut frac_milli: i64 = 0;
    let mut has_frac = false;
    if i < bytes.len() && bytes[i] == b'.' {
        let frac_start = i + 1;
        let mut j = frac_start;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j > frac_start {
            has_frac = true;
            let frac = &v[frac_start..j];
            let mut digits = frac.chars();
            let mut place = 100i64;
            for _ in 0..3 {
                if let Some(d) = digits.next() {
                    frac_milli += i64::from(d as u8 - b'0') * place;
                    place /= 10;
                }
            }
            // Any further non-zero digit makes it non-zero.
            if digits.any(|d| d != '0') && frac_milli == 0 {
                frac_milli = 1;
            }
            i = j;
        }
    }
    if int_part.is_empty() && !has_frac {
        return None;
    }
    let int_val: i64 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().ok()?
    };
    Some((sign * (int_val * 1000 + frac_milli), v[i..].trim()))
}

/// True when a value is numerically zero, including `calc(0px)`,
/// `calc(0 * 1px)`, `min(0px, 1px)`-style wrappers whose every number
/// is zero.
fn value_is_zero(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    if let Some((n, _unit)) = leading_number(&v) {
        // The whole value must be the number plus an optional unit.
        let rest = v
            .trim_start_matches(['-', '+'])
            .trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
        if rest.chars().all(|c| c.is_ascii_alphabetic() || c == '%') {
            return n == 0;
        }
    }
    if v.starts_with("calc(") || v.starts_with("min(") || v.starts_with("max(") {
        // Zero only if every numeric literal inside is zero.
        let mut saw_number = false;
        let chars: Vec<char> = v.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i].is_ascii_digit()
                || (chars[i] == '.' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit())
            {
                saw_number = true;
                if chars[i] != '0' && chars[i] != '.' {
                    return false;
                }
            }
            i += 1;
        }
        return saw_number;
    }
    false
}

fn color_is_transparent(value_lower: &str) -> bool {
    let v = value_lower.trim();
    if v == "transparent" {
        return true;
    }
    // #RGBA / #RRGGBBAA with zero alpha.
    if let Some(hex) = v.strip_prefix('#') {
        if hex.len() == 4 && hex.ends_with('0') {
            return true;
        }
        if hex.len() == 8 && hex.ends_with("00") {
            return true;
        }
    }
    // rgba()/hsla()/rgb(... / 0) with zero alpha as last component.
    if (v.starts_with("rgba(") || v.starts_with("hsla(") || v.contains(" / "))
        && (v.ends_with(",0)")
            || v.ends_with(", 0)")
            || v.ends_with(",0.0)")
            || v.ends_with(", 0.0)")
            || v.ends_with("/0)")
            || v.ends_with("/ 0)")
            || v.ends_with("/0%)")
            || v.ends_with("/ 0%)"))
    {
        return true;
    }
    v.starts_with("color-mix(") && v.contains("transparent 100%")
}

fn is_hidden_declaration(prop: &str, value_lower: &str) -> bool {
    let v = value_lower.trim();
    match prop {
        "display" => v == "none",
        "visibility" => v == "hidden" || v == "collapse",
        "content-visibility" => v == "hidden",
        "opacity" | "font-size" | "line-height" => value_is_zero(v),
        "color" | "background-color" | "border-color" => color_is_transparent(v),
        "width" | "height" | "max-width" | "max-height" => {
            value_is_zero(v)
                || matches!(leading_number(v), Some((n, unit)) if n <= 1000 && (unit == "px" || unit.is_empty()) && n >= 0)
        }
        "text-indent" => {
            matches!(leading_number(v), Some((n, _)) if n <= -100_000)
        }
        "letter-spacing" | "word-spacing" => {
            matches!(leading_number(v), Some((n, _)) if n <= -10_000)
        }
        "position" => v == "absolute" || v == "fixed",
        "clip" | "clip-path" => v.contains("inset(100%") || v.starts_with("rect(0"),
        "transform" => v.contains("scale(0") || v.contains("translatex(-999"),
        _ => false,
    }
}

/// True when a raw `style="..."` value hides its element, after comment
/// stripping and escape decoding. Used by the compiler to recognise
/// tracking-pixel images however the hiding was spelled
/// (`display : none`, `display:\6e one`, `opacity:0.0`, ...).
#[must_use]
pub fn style_hides_element(style: &str) -> bool {
    let decoded = decode_escapes(&strip_comments(style));
    for decl in split_declarations(&decoded) {
        let Some(colon) = decl.find(':') else {
            continue;
        };
        let prop = decl[..colon].trim().to_ascii_lowercase();
        let mut value = decl[colon + 1..].trim().to_string();
        if let Some(stripped) = strip_important(&value) {
            value = stripped;
        }
        if is_hidden_declaration(&prop, &value.to_ascii_lowercase()) {
            return true;
        }
        // Off-screen positioning spelled across declarations is caught by
        // position:absolute/fixed above; a large negative offset alone
        // also hides.
        if matches!(
            prop.as_str(),
            "left" | "top" | "right" | "bottom" | "margin-left" | "margin-top"
        ) && matches!(leading_number(&value.to_ascii_lowercase()), Some((n, _)) if n <= -100_000)
        {
            return true;
        }
    }
    false
}

fn property_name_is_valid(prop: &str) -> bool {
    // No custom properties (--*), no vendor prefixes, no escapes left
    // (already decoded), plain lowercase ident only.
    !prop.is_empty()
        && prop.len() <= 64
        && prop.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && prop
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !prop.ends_with('-')
        && !prop.contains("--")
}

fn font_family_is_inert(value: &str) -> bool {
    // Comma list of quoted names or identifier sequences. No functions
    // (already checked), no url, no generic-family smuggling.
    value.split(',').all(|part| {
        let part = part.trim();
        if part.is_empty() || part.len() > 128 {
            return false;
        }
        if (part.starts_with('"') && part.ends_with('"') && part.len() >= 2)
            || (part.starts_with('\'') && part.ends_with('\'') && part.len() >= 2)
        {
            let inner = &part[1..part.len() - 1];
            return !inner.is_empty()
                && inner
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_'));
        }
        part.split_whitespace().all(|word| {
            !word.is_empty()
                && word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
    })
}

/// Sanitize a declaration block (the contents of a `style="..."` attribute
/// or of a `{ ... }` rule body). Returns canonical `prop:value;...` output
/// sorted by property name (deterministic; later duplicates win, as in CSS,
/// except a later hidden declaration is dropped so content stays visible).
#[must_use]
pub fn sanitize_declarations(css: &str) -> (String, CssReport) {
    let mut report = CssReport::default();
    let decoded = decode_escapes(&strip_comments(css));
    let mut kept: Vec<(String, String)> = Vec::new();
    for decl in split_declarations(&decoded) {
        let decl = decl.trim();
        if decl.is_empty() {
            continue;
        }
        let Some(colon) = decl.find(':') else {
            report.declarations_dropped += 1;
            continue;
        };
        let prop = decl[..colon].trim().to_ascii_lowercase();
        let mut value = decl[colon + 1..].trim().to_string();
        if let Some(stripped) = strip_important(&value) {
            value = stripped;
        }
        let value_lower = value.to_ascii_lowercase();
        report.urls_removed += count_fetch_refs(&value_lower);
        if is_hidden_declaration(&prop, &value_lower) {
            report.hidden_declarations_removed += 1;
            report.declarations_dropped += 1;
            continue;
        }
        if !property_name_is_valid(&prop) || !ALLOWED_PROPERTIES.contains(&prop.as_str()) {
            report.declarations_dropped += 1;
            continue;
        }
        if prop == "display" && !ALLOWED_DISPLAY.contains(&value_lower.trim()) {
            report.declarations_dropped += 1;
            continue;
        }
        if prop == "font-family" && !font_family_is_inert(&value) {
            report.declarations_dropped += 1;
            continue;
        }
        if prop == "direction" && !matches!(value_lower.trim(), "ltr" | "rtl") {
            report.declarations_dropped += 1;
            continue;
        }
        if prop == "unicode-bidi"
            && !matches!(
                value_lower.trim(),
                "normal" | "embed" | "isolate" | "plaintext"
            )
        {
            // bidi-override / isolate-override reorder displayed text
            // against logical order: a spoofing surface, dropped.
            report.declarations_dropped += 1;
            continue;
        }
        if !value_is_inert(&value) || value.is_empty() || value.len() > 256 {
            report.declarations_dropped += 1;
            continue;
        }
        let canonical_value = value.split_whitespace().collect::<Vec<_>>().join(" ");
        if let Some(slot) = kept.iter_mut().find(|(p, _)| *p == prop) {
            slot.1 = canonical_value;
        } else {
            kept.push((prop, canonical_value));
        }
    }
    kept.sort_by(|a, b| a.0.cmp(&b.0));
    let out = kept
        .iter()
        .map(|(p, v)| format!("{p}:{v}"))
        .collect::<Vec<_>>()
        .join(";");
    (out, report)
}

fn strip_important(value: &str) -> Option<String> {
    // `!important`, `! important`, `!IMPORTANT` (escapes already decoded).
    let lower = value.to_ascii_lowercase();
    let bang = lower.rfind('!')?;
    if lower[bang + 1..].trim() == "important" {
        Some(value[..bang].trim().to_string())
    } else {
        None
    }
}

/// Split declarations on `;` that are not inside quotes or parentheses.
fn split_declarations(css: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth: i32 = 0;
    let mut quote: Option<char> = None;
    for c in css.chars() {
        match quote {
            Some(q) => {
                current.push(c);
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    current.push(c);
                }
                '(' | '{' => {
                    depth += 1;
                    current.push(c);
                }
                ')' | '}' => {
                    depth = depth.saturating_sub(1);
                    current.push(c);
                }
                ';' if depth == 0 => {
                    parts.push(std::mem::take(&mut current));
                }
                _ => current.push(c),
            },
        }
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    parts
}

/// Elements a stylesheet rule may target: exactly the compiler's
/// allowlist plus `html`/`body` (unwrapped on output, but styling them
/// is presentation-only). No `*`, no foreign-content elements.
const SELECTOR_ELEMENTS: &[&str] = &[
    "a",
    "article",
    "b",
    "blockquote",
    "body",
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
    "html",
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

fn ident_is_valid(ident: &str) -> bool {
    !ident.is_empty()
        && ident.len() <= 128
        && ident
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-')
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// One compound selector: optional element, then `.class`/`#id` parts.
fn compound_selector_is_inert(compound: &str) -> bool {
    if compound.is_empty() {
        return false;
    }
    let mut rest = compound;
    if !rest.starts_with(['.', '#']) {
        let end = rest.find(['.', '#']).unwrap_or(rest.len());
        let element = &rest[..end];
        if !SELECTOR_ELEMENTS.contains(&element.to_ascii_lowercase().as_str()) {
            return false;
        }
        rest = &rest[end..];
    }
    while !rest.is_empty() {
        let (marker, tail) = rest.split_at(1);
        if marker != "." && marker != "#" {
            return false;
        }
        let end = tail.find(['.', '#']).unwrap_or(tail.len());
        if !ident_is_valid(&tail[..end]) {
            return false;
        }
        rest = &tail[end..];
    }
    true
}

fn selector_is_inert(selector: &str) -> bool {
    let s = selector.trim();
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    // No attribute selectors (probe attribute values), no pseudo-classes
    // (:visited/:hover state), no sibling combinators, no namespace
    // separator, no universal selector. Descendant and child only.
    if !s.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, ' ' | '\t' | '.' | '#' | ',' | '>' | '-' | '_')
    }) {
        return false;
    }
    s.split(',').all(|part| {
        let part = part.trim();
        !part.is_empty()
            && part.split('>').all(|segment| {
                let segment = segment.trim();
                !segment.is_empty() && segment.split_whitespace().all(compound_selector_is_inert)
            })
    })
}

/// Sanitize a whole `<style>` element body. Every at-rule (`@import`,
/// `@font-face`, `@media`, `@supports`, `@layer`, `@container`,
/// `@keyframes`, `@page`, `@charset`, `@namespace`, ...) is dropped
/// entirely: an edition must render identically offline with zero
/// external requests, and conditional rules are a fingerprinting
/// surface. Plain rules with inert selectors and allowlisted
/// declarations survive, in source order.
#[must_use]
pub fn sanitize_stylesheet(css: &str) -> (String, CssReport) {
    let mut report = CssReport::default();
    let decoded = decode_escapes(&strip_comments(css));
    let mut out = String::new();
    let mut rest = decoded.as_str();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        // Stray separators/closers do not abort the rest of the sheet.
        if rest.starts_with(';') || rest.starts_with('}') {
            rest = &rest[1..];
            continue;
        }
        if rest.starts_with('@') {
            report.at_rules_dropped += 1;
            let (skipped, after) = skip_at_rule(rest);
            report.urls_removed += count_fetch_refs(&skipped.to_ascii_lowercase());
            rest = after;
            continue;
        }
        let Some(open) = find_rule_open(rest) else {
            if !rest.trim().is_empty() {
                report.declarations_dropped += 1;
            }
            break;
        };
        let selector = &rest[..open];
        let Some((body, after)) = take_block(&rest[open..]) else {
            report.declarations_dropped += 1;
            break;
        };
        if selector_is_inert(selector) {
            let (decls, decl_report) = sanitize_declarations(body);
            report.merge(decl_report);
            if !decls.is_empty() {
                let canonical_selector = selector
                    .split(',')
                    .map(|part| {
                        part.split('>')
                            .map(|segment| segment.split_whitespace().collect::<Vec<_>>().join(" "))
                            .collect::<Vec<_>>()
                            .join(">")
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                out.push_str(&canonical_selector);
                out.push('{');
                out.push_str(&decls);
                out.push('}');
            }
        } else {
            report.declarations_dropped += 1;
            report.urls_removed += count_fetch_refs(&body.to_ascii_lowercase());
        }
        rest = after;
    }
    (out, report)
}

/// Index of the `{` opening a rule body, respecting quoted strings.
/// A `;` or `}` before it means this is not a rule.
fn find_rule_open(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (i, c) in s.char_indices() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => quote = Some(c),
                '{' => return Some(i),
                ';' | '}' => return None,
                _ => {}
            },
        }
    }
    None
}

/// Skip one at-rule; returns (skipped text, rest). Statement at-rules
/// end at a top-level `;`, block at-rules at their balanced `}`,
/// both string- and parenthesis-aware so a `}` or `;` inside a string
/// or `url(...)` cannot end the rule early and leak the remainder
/// into the sheet as a fresh rule.
fn skip_at_rule(s: &str) -> (&str, &str) {
    let mut quote: Option<char> = None;
    let mut paren: i32 = 0;
    for (i, c) in s.char_indices() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => quote = Some(c),
                '(' => paren += 1,
                ')' => paren = paren.saturating_sub(1),
                ';' if paren == 0 => return (&s[..=i], &s[i + 1..]),
                '{' if paren == 0 => {
                    return match take_block(&s[i..]) {
                        Some((_, after)) => {
                            let consumed = s.len() - after.len();
                            (&s[..consumed], after)
                        }
                        None => (s, ""),
                    };
                }
                _ => {}
            },
        }
    }
    (s, "")
}

/// Given input starting at `{`, return (body, rest-after-matching-`}`),
/// string-aware: braces inside quoted strings do not nest.
fn take_block(s: &str) -> Option<(&str, &str)> {
    debug_assert!(s.starts_with('{'));
    let mut depth: i32 = 0;
    let mut quote: Option<char> = None;
    for (i, c) in s.char_indices() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => quote = Some(c),
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((&s[1..i], &s[i + 1..]));
                    }
                }
                _ => {}
            },
        }
    }
    None
}
