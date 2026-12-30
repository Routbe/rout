//! RFC 9788 header protection for cryptographically protected
//! email (ROUT / Delplanche).
//!
//! Construction (composer side, `hp="cipher"`): every
//! non-structural header is copied into the cryptographic
//! payload; the outer header section exposes fields per the
//! baseline header-confidentiality policy (Subject obscured as
//! `[...]`, Comments/Keywords removed, the rest copied), and for
//! every field deliberately placed outside, the payload carries
//! an `HP-Outer` receipt with the exact outer name/value. The
//! payload Content-Type carries `hp="cipher"`.
//!
//! Interpretation (receiver side): `hp` is composer intent, not
//! outcome. [`classify`] compares HP-Outer receipts against the
//! actual outer headers and reports per-field exposure; a field
//! with no HP-Outer receipt was asserted hidden by the composer,
//! so its presence outside is a mismatch (added in transit), and
//! an inner/outer From addr-spec mismatch is flagged separately
//! because display and reply decisions diverge there
//! (RFC 9788 §4.3).
//!
//! This module is Sans-IO: encryption itself is
//! [`crate::openpgp`] (or S/MIME in another engine); here we
//! build and audit the header sets byte-exactly.

use crate::mime::{Header, Message};

pub const STRUCTURAL_HEADERS: &[&str] = &[
    "content-type",
    "content-transfer-encoding",
    "content-disposition",
    "mime-version",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpIntent {
    Cipher,
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedConstruction {
    /// Outer header section (what transport sees).
    pub outer: Vec<Header>,
    /// Cryptographic payload: inner header block + blank line +
    /// original body, byte-exact. Encrypt this.
    pub payload: Vec<u8>,
}

fn is_structural(name_lc: &str) -> bool {
    STRUCTURAL_HEADERS.contains(&name_lc)
}

/// Baseline HCP (RFC 9788 §3): Subject obscured, Comments and
/// Keywords removed, everything else exposed unchanged. Returns
/// None when the field is removed outside.
fn baseline_outer(header: &Header) -> Option<Header> {
    match header.name_lc().as_str() {
        "subject" => Some(Header {
            name: header.name.clone(),
            value: b" [...]".to_vec(),
        }),
        "comments" | "keywords" => None,
        _ => Some(header.clone()),
    }
}

/// Build the hp="cipher" construction for `msg`. The payload
/// Content-Type is `payload_content_type` with `hp="cipher"`
/// appended (caller supplies e.g. `multipart/alternative` or
/// `text/plain; charset=utf-8`); structural headers of the
/// original message are replaced by it inside the payload and by
/// the caller's cryptographic envelope type outside.
pub fn build_cipher(msg: &Message, payload_content_type: &str) -> ProtectedConstruction {
    let mut outer: Vec<Header> = Vec::new();
    let mut inner: Vec<Header> = Vec::new();
    let mut hp_outer: Vec<Header> = Vec::new();
    for header in &msg.headers {
        if is_structural(&header.name_lc()) {
            continue;
        }
        inner.push(header.clone());
        if let Some(outer_header) = baseline_outer(header) {
            hp_outer.push(Header {
                name: "HP-Outer".into(),
                value: format!(
                    " {}:{}",
                    outer_header.name,
                    String::from_utf8_lossy(&outer_header.value)
                )
                .into_bytes(),
            });
            outer.push(outer_header);
        }
    }
    inner.push(Header {
        name: "Content-Type".into(),
        value: format!(" {payload_content_type}; hp=\"cipher\"").into_bytes(),
    });
    inner.push(Header {
        name: "MIME-Version".into(),
        value: b" 1.0".to_vec(),
    });
    inner.extend(hp_outer);
    let payload_msg = Message {
        headers: inner,
        body: msg.body.clone(),
    };
    ProtectedConstruction {
        outer,
        payload: payload_msg.serialise(),
    }
}

/// Parse the `hp` parameter from a Content-Type value.
#[must_use]
pub fn hp_intent(content_type_value: &str) -> Option<HpIntent> {
    for part in content_type_value.split(';').skip(1) {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case("hp") {
                return match v.trim().trim_matches('"').to_ascii_lowercase().as_str() {
                    "cipher" => Some(HpIntent::Cipher),
                    "clear" => Some(HpIntent::Clear),
                    _ => None,
                };
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldExposure {
    /// Outer value identical to inner: disclosed in clear.
    Exposed,
    /// Outer value present but different (e.g. Subject: [...]).
    Obscured,
    /// No outer instance and no HP-Outer receipt: hidden.
    Hidden,
    /// Outer instance the composer did not place there, or an
    /// HP-Outer receipt that does not match the outer value.
    Mismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldReport {
    pub name: String,
    pub exposure: FieldExposure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpClassification {
    pub intent: Option<HpIntent>,
    /// hp="cipher" claimed but no encryption layer observed:
    /// intent must not be inflated into confidentiality.
    pub intent_without_envelope: bool,
    pub fields: Vec<FieldReport>,
    pub from_mismatch: bool,
}

fn addr_spec(value: &str) -> String {
    let v = value.trim();
    if let (Some(start), Some(end)) = (v.rfind('<'), v.rfind('>')) {
        if start < end {
            return v[start + 1..end].trim().to_ascii_lowercase();
        }
    }
    v.to_ascii_lowercase()
}

/// Classify a decrypted payload against the actual outer headers.
/// `encrypted_envelope_observed` is the receiver's own MIME-tree
/// fact (RFC 9787), never derived from `hp`.
pub fn classify(
    payload: &Message,
    outer: &[Header],
    encrypted_envelope_observed: bool,
) -> HpClassification {
    let intent = payload
        .get_all("content-type")
        .first()
        .and_then(|h| hp_intent(&h.value_text()));
    // HP-Outer receipts: name -> outer values as composed.
    let mut receipts: Vec<(String, String)> = Vec::new();
    for h in payload.get_all("hp-outer") {
        let text = h.value_text();
        if let Some((name, value)) = text.split_once(':') {
            receipts.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let mut fields = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for header in &payload.headers {
        let name = header.name_lc();
        if is_structural(&name) || name == "hp-outer" || seen.contains(&name) {
            continue;
        }
        seen.push(name.clone());
        let inner_value = header.value_text();
        let outer_values: Vec<String> = outer
            .iter()
            .filter(|h| h.name_lc() == name)
            .map(|h| h.value_text())
            .collect();
        let receipt_values: Vec<&String> = receipts
            .iter()
            .filter(|(n, _)| *n == name)
            .map(|(_, v)| v)
            .collect();
        let exposure = if outer_values.is_empty() && receipt_values.is_empty() {
            FieldExposure::Hidden
        } else if outer_values.is_empty() || receipt_values.is_empty() {
            // Receipt without outer (removed in transit) or outer
            // without receipt (added in transit): both mismatch
            // the composer's assertion.
            FieldExposure::Mismatch
        } else if outer_values.iter().any(|v| !receipt_values.contains(&v)) {
            FieldExposure::Mismatch
        } else if outer_values.iter().all(|v| *v == inner_value) {
            FieldExposure::Exposed
        } else {
            FieldExposure::Obscured
        };
        fields.push(FieldReport {
            name: header.name.clone(),
            exposure,
        });
    }
    let inner_from = payload
        .get_all("from")
        .first()
        .map(|h| addr_spec(&h.value_text()));
    let outer_from = outer
        .iter()
        .find(|h| h.name_lc() == "from")
        .map(|h| addr_spec(&h.value_text()));
    HpClassification {
        intent,
        intent_without_envelope: intent == Some(HpIntent::Cipher) && !encrypted_envelope_observed,
        fields,
        from_mismatch: match (inner_from, outer_from) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::openpgp::{decrypt_x25519, encrypt_x25519, x25519_public, PgpEntropy};

    fn msg() -> Message {
        Message::parse(
            b"From: Alice <alice@sender.example>\r\nTo: Bob <bob@routmail.eu>\r\nSubject: Jones contract\r\nKeywords: urgent\r\nDate: Tue, 29 Dec 2026 01:00:00 +0100\r\nMessage-ID: <m1@sender.example>\r\nContent-Type: text/plain; charset=utf-8\r\nMIME-Version: 1.0\r\n\r\nBody\r\n",
        )
        .unwrap()
    }

    #[test]
    fn build_and_classify_roundtrip_via_openpgp() {
        let original = msg();
        let construction = build_cipher(&original, "text/plain; charset=utf-8");
        // Outer: subject obscured, keywords gone, from exposed.
        let outer_subject = construction
            .outer
            .iter()
            .find(|h| h.name_lc() == "subject")
            .unwrap();
        assert_eq!(outer_subject.value_text(), "[...]");
        assert!(!construction.outer.iter().any(|h| h.name_lc() == "keywords"));
        // Encrypt payload in RAM, decrypt, byte-exact.
        let secret = [31u8; 32];
        let entropy = PgpEntropy {
            session_key: [1u8; 32],
            seipd_salt: [2u8; 32],
            skesk_iv: [3u8; 12],
            s2k_salt: [4u8; 16],
            ephemeral_secret: [5u8; 32],
        };
        let encrypted = encrypt_x25519(
            &construction.payload,
            &x25519_public(&secret),
            None,
            &entropy,
            1_800_000_000,
        )
        .unwrap();
        let decrypted = decrypt_x25519(&encrypted, &secret).unwrap();
        assert_eq!(&*decrypted, &construction.payload);
        let payload = Message::parse(&decrypted).unwrap();
        let report = classify(&payload, &construction.outer, true);
        assert_eq!(report.intent, Some(HpIntent::Cipher));
        assert!(!report.intent_without_envelope);
        assert!(!report.from_mismatch);
        let exposure = |name: &str| {
            report
                .fields
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(name))
                .map(|f| f.exposure)
        };
        assert_eq!(exposure("Subject"), Some(FieldExposure::Obscured));
        assert_eq!(exposure("From"), Some(FieldExposure::Exposed));
        assert_eq!(exposure("Keywords"), Some(FieldExposure::Hidden));
        // Transit attacker adds Keywords outside / swaps From:
        // both must surface as mismatch, never as confidentiality.
        let mut tampered_outer = construction.outer.clone();
        tampered_outer.push(Header {
            name: "Keywords".into(),
            value: b" urgent".to_vec(),
        });
        for h in tampered_outer.iter_mut() {
            if h.name_lc() == "from" {
                h.value = b" Mallory <mallory@evil.example>".to_vec();
            }
        }
        let report = classify(&payload, &tampered_outer, true);
        assert!(report.from_mismatch);
        assert_eq!(
            report
                .fields
                .iter()
                .find(|f| f.name == "Keywords")
                .map(|f| f.exposure),
            Some(FieldExposure::Mismatch)
        );
        // hp=cipher without an observed envelope is intent only.
        let report = classify(&payload, &construction.outer, false);
        assert!(report.intent_without_envelope);
    }

    #[test]
    fn hp_param_parsing() {
        assert_eq!(
            hp_intent("multipart/alternative; hp=\"cipher\""),
            Some(HpIntent::Cipher)
        );
        assert_eq!(hp_intent("text/plain; hp=clear"), Some(HpIntent::Clear));
        assert_eq!(hp_intent("text/plain"), None);
        assert_eq!(hp_intent("text/plain; hp=bogus"), None);
    }
}
