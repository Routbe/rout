//! Allowlist CSS compiler for edition HTML.
//!
//! Email CSS is a tracking surface: `url()` backgrounds are remote fetches,
//! `@import`/`@font-face` pull third parties, `expression()`/`behavior`
//! are script, and hidden-text tricks (`display:none`, `font-size:0`,
//! transparent colour, off-screen positioning) smuggle content past the
//! reader. This module keeps only presentational properties with inert
//! values and drops everything else, counting what it removed.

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

/// Remove CSS comments. An unterminated comment eats the rest (fail closed).
fn strip_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let bytes = css.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            match css[i + 2..].find("*/") {
                Some(end) => {
                    i += 2 + end + 2;
                    out.push(' ');
                }
                None => break,
            }
        } else {
            // Push one full UTF-8 char.
            let ch_len = utf8_len(bytes[i]);
            out.push_str(&css[i..(i + ch_len).min(css.len())]);
            i += ch_len;
        }
    }
    out
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

/// Decode CSS escapes (`\75 rl`, `\000075rl`) so `u\72l(` cannot smuggle a
/// `url(` past the value check. Decoding is for *inspection*; emitted CSS
/// uses the decoded form, which is then re-validated character by character.
fn decode_escapes(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let chars: Vec<char> = css.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            let mut j = i + 1;
            let mut hex = String::new();
            while j < chars.len() && hex.len() < 6 && chars[j].is_ascii_hexdigit() {
                hex.push(chars[j]);
                j += 1;
            }
            if !hex.is_empty() {
                if j < chars.len() && chars[j].is_whitespace() {
                    j += 1; // one whitespace terminator is consumed
                }
                if let Ok(n) = u32::from_str_radix(&hex, 16) {
                    out.push(char::from_u32(n).unwrap_or('\u{fffd}'));
                }
                i = j;
                continue;
            }
            // Escaped literal character.
            out.push(chars[i + 1]);
            i += 2;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn value_is_inert(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    // Anything that can fetch, execute, or reference another resource.
    for needle in [
        "url(",
        "expression(",
        "javascript:",
        "vbscript:",
        "data:",
        "behavior",
        "-moz-binding",
        "var(",
        "env(",
        "attr(",
        "image-set(",
        "cross-fade(",
        "element(",
        "@import",
        "<",
        ">",
        "{",
        "}",
        "/*",
        "\\",
    ] {
        if lower.contains(needle) {
            return false;
        }
    }
    // Character allowlist for values: letters, digits, and inert punctuation.
    value.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                ' ' | '#' | '.' | ',' | '%' | '(' | ')' | '-' | '+' | '/' | '\'' | '"' | '*' | ':'
            )
    })
}

fn is_hidden_declaration(prop: &str, value_lower: &str) -> bool {
    let v = value_lower.trim();
    match prop {
        "display" => v == "none",
        "visibility" => v == "hidden" || v == "collapse",
        "opacity" => v == "0" || v == "0.0" || v == "0%",
        "font-size" => v == "0" || v == "0px" || v == "0pt" || v == "0em" || v == "0rem",
        "color" => v == "transparent",
        "width" | "height" | "max-width" | "max-height" => v == "0" || v == "0px" || v == "1px",
        "text-indent" => v.starts_with('-') && v.len() > 4,
        _ => false,
    }
}

/// Sanitize a declaration block (the contents of a `style="..."` attribute
/// or of a `{ ... }` rule body). Returns canonical `prop:value;...` output
/// sorted by property name (deterministic; later duplicates win, as in CSS).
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
        // `!important` is presentation escalation; strip the flag, keep the
        // declaration only if it is otherwise allowed.
        if let Some(stripped) = strip_important(&value) {
            value = stripped;
        }
        let value_lower = value.to_ascii_lowercase();
        if value_lower.contains("url(") {
            report.urls_removed += 1;
        }
        if is_hidden_declaration(&prop, &value_lower) {
            report.hidden_declarations_removed += 1;
            report.declarations_dropped += 1;
            continue;
        }
        if !ALLOWED_PROPERTIES.contains(&prop.as_str()) {
            report.declarations_dropped += 1;
            continue;
        }
        if prop == "display" && !ALLOWED_DISPLAY.contains(&value_lower.trim()) {
            report.declarations_dropped += 1;
            continue;
        }
        if !value_is_inert(&value) || value.is_empty() || value.len() > 256 {
            report.declarations_dropped += 1;
            continue;
        }
        // Collapse internal whitespace for canonical output.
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
    let lower = value.to_ascii_lowercase();
    let idx = lower.rfind("!important")?;
    if lower[idx + "!important".len()..].trim().is_empty() {
        Some(value[..idx].trim().to_string())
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
                '(' => {
                    depth += 1;
                    current.push(c);
                }
                ')' => {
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

fn selector_is_inert(selector: &str) -> bool {
    let s = selector.trim();
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    // Element/class/id/descendant/comma selectors only. No attribute
    // selectors (can probe attribute values), no pseudo-classes (can key
    // off :visited / :hover state), no combinators beyond descendant/child.
    s.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '#' | ',' | '>' | '-' | '_' | '*')
    }) && !s.contains("..")
}

/// Sanitize a whole `<style>` element body. At-rules (`@import`,
/// `@font-face`, `@media`, `@keyframes`, ...) are dropped entirely: an
/// edition must render identically offline with zero external requests,
/// and conditional rules are a fingerprinting surface. Plain rules with
/// inert selectors and allowlisted declarations survive, in source order
/// (cascade order is presentation semantics, so it is preserved; the
/// output is still deterministic for identical input).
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
        if rest.starts_with('@') {
            // At-rule: ends at ';' (statement) or at its balanced block.
            report.at_rules_dropped += 1;
            if decoded_url_count(rest) > 0 {
                report.urls_removed += decoded_url_count(rest);
            }
            rest = skip_at_rule(rest);
            continue;
        }
        let Some(open) = rest.find('{') else {
            // Trailing garbage without a block: drop it.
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
                    .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
                    .collect::<Vec<_>>()
                    .join(",");
                out.push_str(&canonical_selector);
                out.push('{');
                out.push_str(&decls);
                out.push('}');
            }
        } else {
            report.declarations_dropped += 1;
            if body.to_ascii_lowercase().contains("url(") {
                report.urls_removed += 1;
            }
        }
        rest = after;
    }
    (out, report)
}

fn decoded_url_count(s: &str) -> usize {
    // Count url( only up to the end of this at-rule, approximately: up to
    // the first ';' or balanced block end. Used for reporting, not safety.
    let mut end = s.find(';').unwrap_or(s.len().min(512));
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_ascii_lowercase().matches("url(").count()
}

fn skip_at_rule(s: &str) -> &str {
    // Statement at-rule ends at ';' before any '{'.
    let semi = s.find(';');
    let open = s.find('{');
    match (semi, open) {
        (Some(si), Some(oi)) if si < oi => &s[si + 1..],
        (Some(si), None) => &s[si + 1..],
        (_, Some(oi)) => match take_block(&s[oi..]) {
            Some((_, after)) => after,
            None => "",
        },
        (None, None) => "",
    }
}

/// Given input starting at `{`, return (body, rest-after-matching-`}`).
fn take_block(s: &str) -> Option<(&str, &str)> {
    debug_assert!(s.starts_with('{'));
    let mut depth: i32 = 0;
    for (i, c) in s.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&s[1..i], &s[i + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}
