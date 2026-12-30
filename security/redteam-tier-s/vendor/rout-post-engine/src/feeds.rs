//! RSS 2.0, Atom and `ActivityPub` outbox generation from compiled editions.
//!
//! Feeds are the anti-lock-in surface of POST: the same edition that goes
//! out by mail is readable in any feed reader or fediverse client, from
//! the sandbox origin, with the edition hash attached so a reader can
//! verify it against the transparency log. Generation is deterministic:
//! entries sort by (published descending, id ascending) regardless of
//! input order, and all escaping is done here, once.

use crate::origin::is_sandbox_archive_url;
use crate::url::parse;

/// One published edition as a feed entry.
#[derive(Debug, Clone)]
pub struct FeedEntry {
    /// Stable entry id (archive URL on the sandbox origin).
    pub id: String,
    /// Edition title (plain text).
    pub title: String,
    /// Plain-text summary.
    pub summary: String,
    /// Compiled HTML body (CID references are meaningless outside mail;
    /// the host passes the archive variant with sandbox image URLs).
    pub html: String,
    /// RFC 3339 publication timestamp, e.g. `2026-12-29T01:00:00Z`.
    pub published_rfc3339: String,
    /// Canonical edition hash, lowercase hex.
    pub edition_hash_hex: String,
}

/// Feed-level metadata.
#[derive(Debug, Clone)]
pub struct FeedMeta {
    /// Publication title.
    pub title: String,
    /// Publication description.
    pub description: String,
    /// Sandbox-origin home URL, e.g. `https://routpost.eu/weekly`.
    pub home_url: String,
    /// Actor id for `ActivityPub`, e.g. `https://routpost.eu/actors/weekly`.
    pub actor_id: String,
    /// RFC 3339 timestamp of the newest entry / feed update.
    pub updated_rfc3339: String,
}

/// Why feed generation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedError {
    /// Home/actor/entry URL is not on the sandbox origin.
    NotSandboxUrl(String),
    /// Timestamp is not plausible RFC 3339 UTC.
    BadTimestamp(String),
    /// Edition hash is not 64 lowercase hex chars.
    BadEditionHash,
    /// Title/id empty or oversized.
    BadField(&'static str),
}

fn validate(meta: &FeedMeta, entries: &[FeedEntry]) -> Result<(), FeedError> {
    if meta.title.is_empty() || meta.title.len() > 256 {
        return Err(FeedError::BadField("title"));
    }
    if !is_sandbox_archive_url(&meta.home_url) {
        return Err(FeedError::NotSandboxUrl(meta.home_url.clone()));
    }
    if !is_sandbox_archive_url(&meta.actor_id) {
        return Err(FeedError::NotSandboxUrl(meta.actor_id.clone()));
    }
    if !is_rfc3339_utc(&meta.updated_rfc3339) {
        return Err(FeedError::BadTimestamp(meta.updated_rfc3339.clone()));
    }
    for entry in entries {
        if entry.title.is_empty() || entry.title.len() > 512 {
            return Err(FeedError::BadField("entry title"));
        }
        if !is_sandbox_archive_url(&entry.id) {
            return Err(FeedError::NotSandboxUrl(entry.id.clone()));
        }
        if !is_rfc3339_utc(&entry.published_rfc3339) {
            return Err(FeedError::BadTimestamp(entry.published_rfc3339.clone()));
        }
        if entry.edition_hash_hex.len() != 64
            || !entry
                .edition_hash_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(FeedError::BadEditionHash);
        }
    }
    Ok(())
}

/// Strict `YYYY-MM-DDTHH:MM:SSZ` shape check with range validation.
/// (Full calendar validation is the host's job; feeds need the shape.)
#[must_use]
pub fn is_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return false;
    }
    let num = |from: usize, to: usize| -> Option<u32> { s[from..to].parse().ok() };
    let (Some(_year), Some(month), Some(day), Some(hour), Some(min), Some(sec)) = (
        num(0, 4),
        num(5, 7),
        num(8, 10),
        num(11, 13),
        num(14, 16),
        num(17, 19),
    ) else {
        return false;
    };
    (1..=12).contains(&month) && (1..=31).contains(&day) && hour <= 23 && min <= 59 && sec <= 60
}

fn sorted(entries: &[FeedEntry]) -> Vec<&FeedEntry> {
    let mut v: Vec<&FeedEntry> = entries.iter().collect();
    v.sort_by(|a, b| {
        b.published_rfc3339
            .cmp(&a.published_rfc3339)
            .then_with(|| a.id.cmp(&b.id))
    });
    v
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// RFC 822 date for RSS from the RFC 3339 UTC timestamp. Weekday is
/// computed from the date (days-from-civil), never guessed.
// Casts are range-proved by construction: yoe in [0, 399] (era split),
// doe < 146097, weekday reduced mod 7 into [0, 6].
#[allow(
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation
)]
fn rfc822_date(rfc3339: &str) -> String {
    let year: i64 = rfc3339[0..4].parse().unwrap_or(1970);
    let month: u32 = rfc3339[5..7].parse().unwrap_or(1);
    let day: u32 = rfc3339[8..10].parse().unwrap_or(1);
    let time = &rfc3339[11..19];
    // Howard Hinnant's days_from_civil.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * u64::from(mp) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe as u64 * 365 + (yoe as u64) / 4 - (yoe as u64) / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    // 1970-01-01 was a Thursday.
    let weekday = ((days % 7) + 7 + 4) % 7;
    let weekday_name = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][weekday as usize];
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];
    format!("{weekday_name}, {day:02} {month_name} {year} {time} GMT")
}

/// Generate an RSS 2.0 feed. The edition hash rides in a
/// `rout:editionHash` element (declared namespace) for verification.
///
/// # Errors
/// [`FeedError`] if metadata/entries fail validation.
pub fn rss(meta: &FeedMeta, entries: &[FeedEntry]) -> Result<String, FeedError> {
    validate(meta, entries)?;
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(
        "<rss version=\"2.0\" xmlns:rout=\"https://routpost.eu/ns/rout-post\">\n<channel>\n",
    );
    out.push_str(&format!("<title>{}</title>\n", xml_escape(&meta.title)));
    out.push_str(&format!("<link>{}</link>\n", xml_escape(&meta.home_url)));
    out.push_str(&format!(
        "<description>{}</description>\n",
        xml_escape(&meta.description)
    ));
    out.push_str(&format!(
        "<lastBuildDate>{}</lastBuildDate>\n",
        rfc822_date(&meta.updated_rfc3339)
    ));
    out.push_str("<generator>ROUT POST</generator>\n");
    for entry in sorted(entries) {
        out.push_str("<item>\n");
        out.push_str(&format!("<title>{}</title>\n", xml_escape(&entry.title)));
        out.push_str(&format!("<link>{}</link>\n", xml_escape(&entry.id)));
        out.push_str(&format!(
            "<guid isPermaLink=\"true\">{}</guid>\n",
            xml_escape(&entry.id)
        ));
        out.push_str(&format!(
            "<pubDate>{}</pubDate>\n",
            rfc822_date(&entry.published_rfc3339)
        ));
        out.push_str(&format!(
            "<description>{}</description>\n",
            xml_escape(&entry.summary)
        ));
        out.push_str(&format!(
            "<rout:editionHash>{}</rout:editionHash>\n",
            entry.edition_hash_hex
        ));
        out.push_str("</item>\n");
    }
    out.push_str("</channel>\n</rss>\n");
    Ok(out)
}

/// Generate an Atom (RFC 4287) feed.
///
/// # Errors
/// [`FeedError`] if metadata/entries fail validation.
pub fn atom(meta: &FeedMeta, entries: &[FeedEntry]) -> Result<String, FeedError> {
    validate(meta, entries)?;
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<feed xmlns=\"http://www.w3.org/2005/Atom\" xmlns:rout=\"https://routpost.eu/ns/rout-post\">\n");
    out.push_str(&format!("<title>{}</title>\n", xml_escape(&meta.title)));
    out.push_str(&format!(
        "<subtitle>{}</subtitle>\n",
        xml_escape(&meta.description)
    ));
    out.push_str(&format!("<id>{}</id>\n", xml_escape(&meta.home_url)));
    out.push_str(&format!(
        "<link rel=\"alternate\" type=\"text/html\" href=\"{}\"/>\n",
        xml_escape(&meta.home_url)
    ));
    out.push_str(&format!("<updated>{}</updated>\n", meta.updated_rfc3339));
    out.push_str("<generator>ROUT POST</generator>\n");
    for entry in sorted(entries) {
        out.push_str("<entry>\n");
        out.push_str(&format!("<title>{}</title>\n", xml_escape(&entry.title)));
        out.push_str(&format!("<id>{}</id>\n", xml_escape(&entry.id)));
        out.push_str(&format!(
            "<link rel=\"alternate\" type=\"text/html\" href=\"{}\"/>\n",
            xml_escape(&entry.id)
        ));
        out.push_str(&format!(
            "<published>{}</published>\n",
            entry.published_rfc3339
        ));
        out.push_str(&format!("<updated>{}</updated>\n", entry.published_rfc3339));
        out.push_str(&format!(
            "<summary>{}</summary>\n",
            xml_escape(&entry.summary)
        ));
        out.push_str(&format!(
            "<content type=\"html\">{}</content>\n",
            xml_escape(&entry.html)
        ));
        out.push_str(&format!(
            "<rout:editionHash>{}</rout:editionHash>\n",
            entry.edition_hash_hex
        ));
        out.push_str("</entry>\n");
    }
    out.push_str("</feed>\n");
    Ok(out)
}

/// Generate an `ActivityPub` outbox (`OrderedCollection` of `Create`
/// activities wrapping `Article` objects). IDs and URLs are all on the
/// sandbox origin; the edition hash is attached as
/// `rout:editionHash` under a declared JSON-LD context term.
///
/// # Errors
/// [`FeedError`] if metadata/entries fail validation.
pub fn activitypub_outbox(meta: &FeedMeta, entries: &[FeedEntry]) -> Result<String, FeedError> {
    validate(meta, entries)?;
    // Actor id must itself parse (validate() already enforced sandbox).
    let _ = parse(&meta.actor_id).map_err(|_| FeedError::NotSandboxUrl(meta.actor_id.clone()))?;
    let items = sorted(entries);
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(
        "  \"@context\": [\"https://www.w3.org/ns/activitystreams\", {\"rout\": \"https://routpost.eu/ns/rout-post#\"}],\n",
    );
    out.push_str(&format!(
        "  \"id\": {},\n",
        json_escape(&format!("{}/outbox", meta.actor_id))
    ));
    out.push_str("  \"type\": \"OrderedCollection\",\n");
    out.push_str(&format!("  \"totalItems\": {},\n", items.len()));
    out.push_str("  \"orderedItems\": [");
    for (i, entry) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("\n    {\n");
        out.push_str(&format!(
            "      \"id\": {},\n",
            json_escape(&format!("{}/activity", entry.id))
        ));
        out.push_str("      \"type\": \"Create\",\n");
        out.push_str(&format!(
            "      \"actor\": {},\n",
            json_escape(&meta.actor_id)
        ));
        out.push_str(&format!(
            "      \"published\": {},\n",
            json_escape(&entry.published_rfc3339)
        ));
        out.push_str("      \"to\": [\"https://www.w3.org/ns/activitystreams#Public\"],\n");
        out.push_str("      \"object\": {\n");
        out.push_str(&format!("        \"id\": {},\n", json_escape(&entry.id)));
        out.push_str("        \"type\": \"Article\",\n");
        out.push_str(&format!(
            "        \"attributedTo\": {},\n",
            json_escape(&meta.actor_id)
        ));
        out.push_str(&format!(
            "        \"name\": {},\n",
            json_escape(&entry.title)
        ));
        out.push_str(&format!(
            "        \"summary\": {},\n",
            json_escape(&entry.summary)
        ));
        out.push_str(&format!(
            "        \"content\": {},\n",
            json_escape(&entry.html)
        ));
        out.push_str(&format!(
            "        \"published\": {},\n",
            json_escape(&entry.published_rfc3339)
        ));
        out.push_str(&format!("        \"url\": {},\n", json_escape(&entry.id)));
        out.push_str(&format!(
            "        \"rout:editionHash\": {}\n",
            json_escape(&entry.edition_hash_hex)
        ));
        out.push_str("      }\n    }");
    }
    if !items.is_empty() {
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    Ok(out)
}
