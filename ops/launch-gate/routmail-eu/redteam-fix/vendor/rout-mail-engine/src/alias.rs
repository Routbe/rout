//! Reverse aliases: replying through an alias without revealing the
//! owner's real address, and without a database lookup that an
//! attacker can enumerate.
//!
//! Token design. The reverse address carries an AEAD-sealed sender
//! bound by AAD + an independent HMAC to
//! `(alias_id, sender, destination, epoch)`. The destination itself
//! is not in the token: it is resolved from the alias record, and
//! the HMAC/AAD binding means a token minted for one destination
//! cannot be replayed to another. The caller supplies a fresh
//! CSPRNG nonce per mint (stored in the header); re-minting the
//! same tuple with the same nonce reproduces the same address,
//! which the caller uses for stable per-conversation addresses by
//! deriving the nonce from its own conversation record.
//!
//! Wire format: an AEAD token does not fit a 64-octet local-part, so
//! the Crockford-base32 token is split across the local-part and up
//! to two wildcard subdomain labels, each within the 63-octet label
//! limit: `r<first>@<mid>.<rest>.routmail.eu`. Every part is
//! lowercase LDH, so case-mangling MTAs cannot corrupt the token.
//! Crockford excludes i/l/o/u; decoding is strict (see `util`).
//! The header (version, epoch, alias_id, nonce) is cleartext but
//! AAD-bound; alias_id is an identifier, not a secret.
//!
//! Opening a token additionally requires the *replying* sender to be
//! the owner destination and the original sender domain to still
//! pass DMARC alignment checks supplied by the caller: a leaked
//! reverse address alone is not a sending capability.
//!
//! Header rewriting is deterministic HMAC mapping: Message-ID,
//! In-Reply-To and every References entry map through the same
//! function, so a thread rewritten message-by-message stays a thread.
//! MIME boundaries are re-derived the same way. Received,
//! X-Originating-IP, X-Originating-Email and User-Agent are stripped
//! — they are exactly the headers that leak the real origin.

use crate::firewall::{AuthResult, SenderFacts};
use crate::mime::Message;
use crate::util::{crockford_decode, crockford_encode, ct_eq, hmac_parts, split_address};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use zeroize::Zeroize;

pub const REVERSE_DOMAIN: &str = "routmail.eu";
const VERSION: u8 = 1;
const HMAC_TAG_LEN: usize = 8;

pub struct AliasKeys {
    pub aead_key: [u8; 32],
    pub hmac_key: [u8; 32],
}

impl Drop for AliasKeys {
    fn drop(&mut self) {
        self.aead_key.zeroize();
        self.hmac_key.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseToken {
    pub alias_id: u64,
    pub sender: String,
    pub epoch: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasError {
    BadAddress,
    BadToken,
    EpochStale,
    DestinationMismatch,
    DmarcRequired,
    SenderTooLong,
}

fn aad(alias_id: u64, dest: &str, epoch: u32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"rout-mail/reverse/v1\0");
    v.extend_from_slice(&alias_id.to_be_bytes());
    v.extend_from_slice(dest.as_bytes());
    v.push(0);
    v.extend_from_slice(&epoch.to_be_bytes());
    v
}

fn tuple_mac(keys: &AliasKeys, alias_id: u64, sender: &str, dest: &str, epoch: u32) -> [u8; 32] {
    hmac_parts(
        &keys.hmac_key,
        "reverse-alias",
        &[
            &alias_id.to_be_bytes(),
            sender.as_bytes(),
            dest.as_bytes(),
            &epoch.to_be_bytes(),
        ],
    )
}

/// Mint the reverse address for one (alias, sender, destination,
/// epoch) tuple with a caller-supplied fresh nonce.
pub fn mint_reverse(
    keys: &AliasKeys,
    alias_id: u64,
    sender: &str,
    dest: &str,
    epoch: u32,
    nonce: [u8; 12],
) -> Result<String, AliasError> {
    let sender = sender.to_ascii_lowercase();
    let dest = dest.to_ascii_lowercase();
    if split_address(&sender).is_none() || split_address(&dest).is_none() {
        return Err(AliasError::BadAddress);
    }
    if sender.len() > 64 {
        return Err(AliasError::SenderTooLong);
    }
    let mac = tuple_mac(keys, alias_id, &sender, &dest, epoch);
    let mut plaintext = Vec::new();
    plaintext.push(sender.len() as u8);
    plaintext.extend_from_slice(sender.as_bytes());
    plaintext.extend_from_slice(&mac[..HMAC_TAG_LEN]);
    let cipher = Aes256Gcm::new(
        &Key::<Aes256Gcm>::try_from(&keys.aead_key[..]).map_err(|_| AliasError::BadToken)?,
    );
    let ciphertext = cipher
        .encrypt(
            &Nonce::try_from(&nonce[..]).map_err(|_| AliasError::BadToken)?,
            Payload {
                msg: &plaintext,
                aad: &aad(alias_id, &dest, epoch),
            },
        )
        .map_err(|_| AliasError::BadToken)?;
    plaintext.zeroize();
    let mut raw = Vec::with_capacity(1 + 4 + 8 + 12 + ciphertext.len());
    raw.push(VERSION);
    raw.extend_from_slice(&epoch.to_be_bytes());
    raw.extend_from_slice(&alias_id.to_be_bytes());
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&ciphertext);
    let encoded = crockford_encode(&raw);
    // Split across local-part (<=62 after the 'r') and up to two
    // subdomain labels (<=63 each).
    let mut parts: Vec<&str> = Vec::new();
    let mut rest = encoded.as_str();
    let first_len = rest.len().min(62);
    parts.push(&rest[..first_len]);
    rest = &rest[first_len..];
    while !rest.is_empty() {
        let n = rest.len().min(63);
        parts.push(&rest[..n]);
        rest = &rest[n..];
    }
    if parts.len() > 3 {
        return Err(AliasError::SenderTooLong);
    }
    Ok(format!(
        "r{}@{}.{REVERSE_DOMAIN}",
        parts[0],
        parts[1..].join(".")
    ))
}

/// Open and verify a reverse address. `expected_dest` comes from the
/// alias record; `reply_from` must be that destination, and
/// `original_sender_facts` must show DMARC pass aligned to the
/// original sender domain. Epochs older than `current_epoch - 1`
/// (one rotation of grace) are stale.
pub fn open_reverse(
    keys: &AliasKeys,
    address: &str,
    expected_dest: &str,
    reply_from: &str,
    original_sender_facts: &SenderFacts,
    current_epoch: u32,
) -> Result<ReverseToken, AliasError> {
    let expected_dest = expected_dest.to_ascii_lowercase();
    if reply_from.to_ascii_lowercase() != expected_dest {
        return Err(AliasError::DestinationMismatch);
    }
    let (local, domain) =
        split_address(&address.to_ascii_lowercase()).ok_or(AliasError::BadAddress)?;
    let labels = domain
        .strip_suffix(&format!(".{REVERSE_DOMAIN}"))
        .ok_or(AliasError::BadAddress)?;
    if labels.split('.').count() > 2 {
        return Err(AliasError::BadAddress);
    }
    let encoded = format!(
        "{}{}",
        local.strip_prefix('r').ok_or(AliasError::BadAddress)?,
        labels.replace('.', "")
    );
    let raw = crockford_decode(&encoded).ok_or(AliasError::BadToken)?;
    // header 1+4+8+12, plaintext >= 1+1+8, tag 16
    if raw.len() < 25 + 10 + 16 || raw[0] != VERSION {
        return Err(AliasError::BadToken);
    }
    let epoch = u32::from_be_bytes(raw[1..5].try_into().map_err(|_| AliasError::BadToken)?);
    if epoch > current_epoch || current_epoch - epoch > 1 {
        return Err(AliasError::EpochStale);
    }
    let alias_id = u64::from_be_bytes(raw[5..13].try_into().map_err(|_| AliasError::BadToken)?);
    let nonce = &raw[13..25];
    let cipher = Aes256Gcm::new(
        &Key::<Aes256Gcm>::try_from(&keys.aead_key[..]).map_err(|_| AliasError::BadToken)?,
    );
    let mut plaintext = cipher
        .decrypt(
            &Nonce::try_from(nonce).map_err(|_| AliasError::BadToken)?,
            Payload {
                msg: &raw[25..],
                aad: &aad(alias_id, &expected_dest, epoch),
            },
        )
        .map_err(|_| AliasError::BadToken)?;
    let result = (|| {
        let sender_len = usize::from(*plaintext.first().ok_or(AliasError::BadToken)?);
        if plaintext.len() != 1 + sender_len + HMAC_TAG_LEN {
            return Err(AliasError::BadToken);
        }
        let sender = String::from_utf8(plaintext[1..1 + sender_len].to_vec())
            .map_err(|_| AliasError::BadToken)?;
        let tag = &plaintext[1 + sender_len..];
        let mac = tuple_mac(keys, alias_id, &sender, &expected_dest, epoch);
        if !ct_eq(tag, &mac[..HMAC_TAG_LEN]) {
            return Err(AliasError::BadToken);
        }
        // DMARC gate: original sender domain must still align.
        let sender_domain = split_address(&sender)
            .map(|(_, d)| d)
            .ok_or(AliasError::BadToken)?;
        if original_sender_facts.dmarc != AuthResult::Pass
            || original_sender_facts.dmarc_aligned_domain.as_deref() != Some(sender_domain.as_str())
            || original_sender_facts.header_from_domain != sender_domain
        {
            return Err(AliasError::DmarcRequired);
        }
        Ok(ReverseToken {
            alias_id,
            sender,
            epoch,
        })
    })();
    plaintext.zeroize();
    result
}

// ---------------------------------------------------------------------
// Deterministic header / MIME rewrite
// ---------------------------------------------------------------------

/// Map one Message-ID through the alias HMAC. Same input ID and
/// alias and epoch always yield the same output ID, across
/// messages, so In-Reply-To/References chains survive rewriting.
#[must_use]
pub fn rewrite_msg_id(keys: &AliasKeys, alias_id: u64, epoch: u32, msg_id: &str) -> String {
    let inner = msg_id.trim().trim_start_matches('<').trim_end_matches('>');
    let mac = hmac_parts(
        &keys.hmac_key,
        "msg-id-rewrite",
        &[
            &alias_id.to_be_bytes(),
            &epoch.to_be_bytes(),
            inner.as_bytes(),
        ],
    );
    format!("<{}@{REVERSE_DOMAIN}>", crockford_encode(&mac[..20]))
}

fn rewrite_id_list(keys: &AliasKeys, alias_id: u64, epoch: u32, value: &str) -> String {
    value
        .split_whitespace()
        .filter(|t| t.starts_with('<') && t.ends_with('>'))
        .map(|t| rewrite_msg_id(keys, alias_id, epoch, t))
        .collect::<Vec<_>>()
        .join(" ")
}

fn rewrite_boundary(keys: &AliasKeys, alias_id: u64, epoch: u32, boundary: &str) -> String {
    let mac = hmac_parts(
        &keys.hmac_key,
        "mime-boundary-rewrite",
        &[
            &alias_id.to_be_bytes(),
            &epoch.to_be_bytes(),
            boundary.as_bytes(),
        ],
    );
    format!("rout-{}", crockford_encode(&mac[..18]))
}

/// Rewrite a message for delivery through a reverse alias: From and
/// Reply-To become the reverse address, origin-leaking headers are
/// stripped, threading IDs and MIME boundaries are HMAC-mapped.
/// Subject and body content are untouched apart from boundary
/// delimiter lines.
pub fn rewrite_for_alias(
    keys: &AliasKeys,
    alias_id: u64,
    epoch: u32,
    msg: &Message,
    reverse_address: &str,
    dest: &str,
) -> Message {
    let mut out = msg.clone();
    for name in [
        "received",
        "x-originating-ip",
        "x-originating-email",
        "user-agent",
        "x-mailer",
        "authentication-results",
    ] {
        out.remove(name);
    }
    // Boundaries first (collect before mutating headers).
    let mut boundaries: Vec<String> = Vec::new();
    for h in &out.headers {
        if h.name_lc() == "content-type" {
            let text = h.value_text();
            for part in text.split(';') {
                let part = part.trim();
                if let Some(b) = part.strip_prefix("boundary=") {
                    boundaries.push(b.trim_matches('"').to_string());
                }
            }
        }
    }
    for b in &boundaries {
        let new_b = rewrite_boundary(keys, alias_id, epoch, b);
        for h in &mut out.headers {
            if h.name_lc() == "content-type" {
                let text = h.value_text().replace(b.as_str(), &new_b);
                h.value = format!(" {text}").into_bytes();
            }
        }
        // Body delimiter lines: --b and --b-- at line starts.
        let body = String::from_utf8_lossy(&out.body).into_owned();
        let mut new_body = String::with_capacity(body.len());
        for line in body.split_inclusive('\n') {
            let trimmed = line.trim_end_matches(['\r', '\n']);
            let ending = &line[trimmed.len()..];
            if trimmed == format!("--{b}") || trimmed == format!("--{b}--") {
                new_body.push_str(&trimmed.replace(b.as_str(), &new_b));
                new_body.push_str(ending);
            } else {
                new_body.push_str(line);
            }
        }
        out.body = new_body.into_bytes();
    }
    for name in ["message-id", "in-reply-to", "references"] {
        for h in &mut out.headers {
            if h.name_lc() == name {
                let mapped = rewrite_id_list(keys, alias_id, epoch, &h.value_text());
                h.value = format!(" {mapped}").into_bytes();
            }
        }
    }
    out.set("From", reverse_address);
    out.set("Reply-To", reverse_address);
    out.set("To", dest);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::firewall::AuthResult;

    fn keys() -> AliasKeys {
        AliasKeys {
            aead_key: [3u8; 32],
            hmac_key: [4u8; 32],
        }
    }

    fn facts() -> SenderFacts {
        SenderFacts {
            mail_from: "alice@sender.example".into(),
            header_from_domain: "sender.example".into(),
            spf: AuthResult::Pass,
            dkim: AuthResult::Pass,
            dmarc: AuthResult::Pass,
            dmarc_aligned_domain: Some("sender.example".into()),
        }
    }

    #[test]
    fn mint_open_roundtrip_and_label_limits() {
        let k = keys();
        let addr = mint_reverse(
            &k,
            42,
            "alice@sender.example",
            "owner@routmail.eu",
            7,
            [9u8; 12],
        )
        .unwrap();
        let (local, domain) = addr.split_once('@').unwrap();
        assert!(local.len() <= 64, "{addr}");
        assert!(domain.split('.').all(|l| l.len() <= 63), "{addr}");
        let tok = open_reverse(
            &k,
            &addr,
            "owner@routmail.eu",
            "owner@routmail.eu",
            &facts(),
            7,
        )
        .unwrap();
        assert_eq!(tok.alias_id, 42);
        assert_eq!(tok.sender, "alice@sender.example");
        assert_eq!(tok.epoch, 7);
        // One epoch of grace, then stale.
        assert!(open_reverse(
            &k,
            &addr,
            "owner@routmail.eu",
            "owner@routmail.eu",
            &facts(),
            8
        )
        .is_ok());
        assert_eq!(
            open_reverse(
                &k,
                &addr,
                "owner@routmail.eu",
                "owner@routmail.eu",
                &facts(),
                9
            ),
            Err(AliasError::EpochStale)
        );
    }

    #[test]
    fn token_is_bound_to_dest_sender_and_dmarc() {
        let k = keys();
        let addr = mint_reverse(
            &k,
            42,
            "alice@sender.example",
            "owner@routmail.eu",
            7,
            [9u8; 12],
        )
        .unwrap();
        // Wrong destination: AAD fails.
        assert_eq!(
            open_reverse(
                &k,
                &addr,
                "other@routmail.eu",
                "other@routmail.eu",
                &facts(),
                7
            ),
            Err(AliasError::BadToken)
        );
        // Reply from someone else.
        assert_eq!(
            open_reverse(
                &k,
                &addr,
                "owner@routmail.eu",
                "mallory@evil.example",
                &facts(),
                7
            ),
            Err(AliasError::DestinationMismatch)
        );
        // DMARC no longer passing for the original sender.
        let mut f = facts();
        f.dmarc = AuthResult::Fail;
        f.dmarc_aligned_domain = None;
        assert_eq!(
            open_reverse(&k, &addr, "owner@routmail.eu", "owner@routmail.eu", &f, 7),
            Err(AliasError::DmarcRequired)
        );
        // Tampered token character.
        let mut bad = addr.clone();
        bad.replace_range(2..3, if &addr[2..3] == "0" { "1" } else { "0" });
        assert!(open_reverse(
            &k,
            &bad,
            "owner@routmail.eu",
            "owner@routmail.eu",
            &facts(),
            7
        )
        .is_err());
    }

    #[test]
    fn rewrite_strips_origin_and_keeps_thread() {
        let k = keys();
        let raw = b"From: alice@sender.example\r\nTo: alias@routmail.eu\r\nSubject: hi\r\nMessage-ID: <m2@sender.example>\r\nIn-Reply-To: <m1@sender.example>\r\nReferences: <m0@sender.example> <m1@sender.example>\r\nReceived: from mail.sender.example by mx\r\nX-Originating-IP: [192.0.2.1]\r\nUser-Agent: SecretClient/1.0\r\nContent-Type: multipart/mixed; boundary=\"orig-boundary\"\r\n\r\n--orig-boundary\r\nhello\r\n--orig-boundary--\r\n";
        let msg = Message::parse(raw).unwrap();
        let out = rewrite_for_alias(&k, 42, 7, &msg, "rxyz@abc.routmail.eu", "owner@routmail.eu");
        let text = String::from_utf8(out.serialise()).unwrap();
        assert!(!text.contains("192.0.2.1"));
        assert!(!text.contains("SecretClient"));
        assert!(!text.contains("Received:"));
        assert!(!text.contains("orig-boundary"));
        assert!(
            !text.contains("sender.example>"),
            "raw msg-ids leaked: {text}"
        );
        assert!(text.contains("From: rxyz@abc.routmail.eu"));
        // Thread intact: In-Reply-To of m2 equals rewritten Message-ID of m1,
        // and References ends with the same value.
        let m1 = rewrite_msg_id(&k, 42, 7, "<m1@sender.example>");
        assert!(text.contains(&format!("In-Reply-To: {m1}")), "{text}");
        assert!(text.contains(&format!(" {m1}\r\n")) || text.contains(&format!("{m1}\r\n")));
        // Deterministic across calls/messages.
        assert_eq!(m1, rewrite_msg_id(&k, 42, 7, "<m1@sender.example>"));
        assert_ne!(m1, rewrite_msg_id(&k, 43, 7, "<m1@sender.example>"));
    }
}
