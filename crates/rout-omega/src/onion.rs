//! Optional Tor onion service (v3) address validation and policy.
//!
//! ROUT policy: an onion mirror is *optional and additive* — never the
//! canonical origin, never required for account recovery, never a
//! fallback that clearnet clients are silently redirected to (that would
//! leak clearnet identity into Tor and break origin separation). It
//! exists so a user who already uses Tor can reach a static, cookie-free
//! mirror without exit-node trust. Publishing one is a separate owner
//! decision (key custody for the onion identity key); this module only
//! validates addresses and encodes the policy gates. No address is
//! claimed to exist.
//!
//! v3 address: base32(pubkey[32] || checksum[2] || version[1]=3),
//! 56 chars, checksum = SHA3-256(".onion checksum" || pubkey || version)[..2].

use crate::hash::sha3_256;

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn b32_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for c in s.bytes() {
        let v = B32
            .iter()
            .position(|&x| x == c)
            .ok_or_else(|| format!("invalid base32 character {:?}", c as char))?;
        acc = (acc << 5) | u32::try_from(v).unwrap();
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
        }
    }
    if bits >= 5 {
        return Err("non-canonical base32 length".into());
    }
    // Trailing pad bits must be zero (canonical encoding).
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return Err("non-zero base32 pad bits".into());
    }
    Ok(out)
}

fn b32_encode(data: &[u8]) -> String {
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut out = String::new();
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[usize::try_from((acc >> bits) & 31).unwrap()] as char);
        }
    }
    if bits > 0 {
        out.push(B32[usize::try_from((acc << (5 - bits)) & 31).unwrap()] as char);
    }
    out
}

/// A validated v3 onion address (without the `.onion` suffix).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionAddress {
    /// 32-byte ed25519 identity public key embedded in the address.
    pub pubkey: [u8; 32],
    /// Canonical 56-char base32 label.
    pub label: String,
}

/// Parse and fully validate a v3 onion address. Accepts an optional
/// `.onion` suffix; rejects uppercase, v2 (16-char) addresses, bad
/// checksum, wrong version, and any non-canonical encoding.
pub fn parse_v3(input: &str) -> Result<OnionAddress, String> {
    let label = input.strip_suffix(".onion").unwrap_or(input);
    if label.len() != 56 {
        return Err(format!(
            "v3 onion label must be 56 chars, got {} (v2/16-char addresses are rejected)",
            label.len()
        ));
    }
    if label.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("onion label must be lowercase base32".into());
    }
    let raw = b32_decode(label)?;
    if raw.len() != 35 {
        return Err(format!(
            "decoded onion address must be 35 bytes, got {}",
            raw.len()
        ));
    }
    let (pubkey, rest) = raw.split_at(32);
    let (checksum, version) = rest.split_at(2);
    if version != [3] {
        return Err(format!("onion version must be 3, got {}", version[0]));
    }
    let mut buf = Vec::with_capacity(15 + 32 + 1);
    buf.extend_from_slice(b".onion checksum");
    buf.extend_from_slice(pubkey);
    buf.push(3);
    let expect = sha3_256(&buf);
    if checksum != &expect[..2] {
        return Err("onion checksum mismatch".into());
    }
    // Canonical re-encode must round-trip exactly.
    if b32_encode(&raw) != label {
        return Err("non-canonical onion encoding".into());
    }
    Ok(OnionAddress {
        pubkey: pubkey.try_into().unwrap(),
        label: label.to_string(),
    })
}

/// Build the v3 label for an identity public key (used by tests and by
/// the future ceremony tooling; generating/holding the private key is
/// out of scope here).
#[must_use]
pub fn label_for_pubkey(pubkey: &[u8; 32]) -> String {
    let mut buf = Vec::with_capacity(48);
    buf.extend_from_slice(b".onion checksum");
    buf.extend_from_slice(pubkey);
    buf.push(3);
    let c = sha3_256(&buf);
    let mut raw = Vec::with_capacity(35);
    raw.extend_from_slice(pubkey);
    raw.extend_from_slice(&c[..2]);
    raw.push(3);
    b32_encode(&raw)
}

/// Publication policy gates. All must hold before an onion mirror may be
/// advertised; encoded so the decision is checkable, not prose-only.
/// Explicit bools on purpose: each gate is independently auditable.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnionPolicy {
    /// Mirror serves static, cookie-free content only.
    pub static_only: bool,
    /// No auth/session endpoints on the onion origin.
    pub no_auth: bool,
    /// Clearnet never auto-redirects to onion (Onion-Location at most,
    /// and only after owner approval).
    pub no_clearnet_redirect: bool,
    /// Identity key held under the same custody as other root keys.
    pub key_in_custody: bool,
    /// Owner explicitly approved publication.
    pub owner_approved: bool,
}

impl OnionPolicy {
    /// True only when every gate holds. Default (all false) denies.
    #[must_use]
    pub fn may_publish(&self) -> bool {
        self.static_only
            && self.no_auth
            && self.no_clearnet_redirect
            && self.key_in_custody
            && self.owner_approved
    }
}
