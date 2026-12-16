//! Full DPoP proof verification (RFC 9449), consolidated from
//! `src/lib/protocol/dpop.ts` (`verifyDpop`): compact-JWS parsing,
//! strict header/claim shape, `htu` normalisation, JWK thumbprint
//! (RFC 7638) and `ath` binding — with the claim/replay state machine
//! in [`crate::dpop`] as the second half.
//!
//! Differences from the TS, all fail-closed:
//! - base64url segments must be canonical (see
//!   [`crate::hash::base64url_decode`]); `atob` accepts non-canonical
//!   trailing bits, ROUT's own encoder never emits them.
//! - JSON is parsed by a bounded strict parser (duplicate keys,
//!   trailing data, lone surrogates, non-integer `iat`, array values
//!   such as an ununderstood `crit` header all refused);
//!   `JSON.parse` accepts duplicates last-wins.
//! - `htu` normalisation accepts the already-normalised form ROUT
//!   mints and refuses shapes `new URL` would silently rewrite
//!   (dot-segments, backslashes, userinfo, non-ASCII host, default
//!   port spelled out is folded like `URL` does). A proof minted by
//!   `createDpopProof` always carries the normalised form, so no
//!   legitimate proof is rejected.
//! - With feature `ed25519-verify`, signature checking is
//!   ed25519-dalek `verify_strict` (rejects small-order A/R and
//!   non-canonical S); noble's default ZIP-215 check is looser.
//!   Stricter is the point: malleable proofs fail closed.
//!
//! Without the feature, verification takes the caller's
//! [`SignatureVerifier`] exactly like [`crate::dpop`], so Kani/fuzz
//! builds stay free of curve arithmetic.

use alloc::string::String;
use alloc::vec::Vec;

use crate::dpop::{DpopClaims, DpopError, DpopExpect, DpopProof, ReplayCache, SignatureVerified};
use crate::hash::{base64url_decode, base64url_encode, sha256};
use crate::SignatureVerifier;

/// Maximum compact proof length (mirror of TS `proof.length > 4096`).
pub const DPOP_MAX_PROOF_LEN: usize = 4096;

/// A parsed-but-unverified proof: decoded header key + claims plus
/// the exact signing input and signature bytes.
#[derive(Debug)]
pub struct ParsedDpop {
    /// Ed25519 public key from the header JWK (32 bytes).
    pub public_key: [u8; 32],
    /// Header JWK `x` as presented (thumbprint input).
    pub jwk_x: String,
    /// Decoded claims.
    pub claims: DpopClaims,
    signing_input: Vec<u8>,
    signature: [u8; 64],
}

/// RFC 7638 JWK thumbprint for an Ed25519 OKP key, byte-identical to
/// TS `jwkThumbprint` (required members in lexicographic order).
pub fn jwk_thumbprint(x_b64url: &str) -> String {
    let mut json = String::from("{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"");
    json.push_str(x_b64url);
    json.push_str("\"}");
    base64url_encode(&sha256(json.as_bytes()))
}

/// `ath` value for an access token (mirror of TS `accessTokenHash`).
pub fn access_token_hash(token: &str) -> String {
    base64url_encode(&sha256(token.as_bytes()))
}

/// Normalise an `htu`/request URL to `scheme://host[:port]/path`
/// (mirror of TS `normalizeHtu`, strict subset — see module docs).
/// Scheme and host fold to lowercase; the path never folds, so a
/// proof for `/Ledger` cannot pass for `/ledger`.
pub fn normalize_htu(url: &str) -> Option<String> {
    if url.len() > 2048 || !url.is_ascii() {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    // Authority ends at the first '/', '?' or '#'.
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    // Split host/port, honouring [IPv6] literals.
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let close = stripped.find(']')?;
        let host = &stripped[..close];
        let after = &stripped[close + 1..];
        if host.is_empty()
            || !host
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
        {
            return None;
        }
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (alloc::format!("[{host}]"), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) => {
                (String::from(h), Some(p))
            }
            _ => (String::from(authority), None),
        }
    };
    // Reg-name hosts: no ':' (that would be a second port separator
    // and breaks normalisation idempotence — fuzz-found
    // `http://.:0:80:80`), no leading dot, no empty label except a
    // single trailing FQDN dot. Bracketed IPv6 was validated above.
    let reg_name_ok = host.starts_with('[')
        || (!host.starts_with('.')
            && !host.contains("..")
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.')));
    if host.is_empty() || !reg_name_ok {
        return None;
    }
    let host = host.to_ascii_lowercase();
    // Default ports fold away, as `new URL` does.
    let port_suffix = match port {
        None => String::new(),
        Some(p) => {
            let n: u32 = p.parse().ok()?;
            if n > 65535 {
                return None;
            }
            if (scheme == "https" && n == 443) || (scheme == "http" && n == 80) {
                String::new()
            } else {
                alloc::format!(":{n}")
            }
        }
    };
    // Path: up to '?'/'#'; query and fragment are dropped (RFC 9449).
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    let path = &tail[..path_end];
    let path = if path.is_empty() { "/" } else { path };
    if !path.starts_with('/')
        || path.contains('\\')
        || path.bytes().any(|c| c <= b' ' || c == 0x7f)
        // Dot-segments would be rewritten by URL; refuse instead of
        // guessing which resource the signer meant.
        || path.split('/').any(|seg| seg == "." || seg == "..")
    {
        return None;
    }
    let normalized = alloc::format!("{scheme}://{host}{port_suffix}{path}");
    // Idempotence guard: an input at the 2048 cap with no path
    // gains a "/" and would exceed the cap, so a second
    // normalize_htu would refuse its own output (fuzz-found,
    // wave3 CI crash-4215875f). Refuse instead of emitting a
    // non-idempotent normal form.
    if normalized.len() > 2048 {
        return None;
    }
    Some(normalized)
}

// --- bounded strict JSON (flat objects + one nested jwk object) -------

enum Json {
    Str(String),
    Int(i64),
    Obj(Vec<(String, Json)>),
    Other,
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.bytes.get(self.pos).copied()
    }
    fn expect(&mut self, c: u8) -> Option<()> {
        if self.peek()? == c {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }
    fn string(&mut self) -> Option<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let c = *self.bytes.get(self.pos)?;
            self.pos += 1;
            match c {
                b'"' => return Some(out),
                b'\\' => {
                    let e = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // High surrogate: a low one must follow.
                                if self.bytes.get(self.pos) != Some(&b'\\')
                                    || self.bytes.get(self.pos + 1) != Some(&b'u')
                                {
                                    return None;
                                }
                                self.pos += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return None;
                                }
                                let c = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                out.push(char::from_u32(c)?);
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return None;
                            } else {
                                out.push(char::from_u32(cp)?);
                            }
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => {
                    // Copy one UTF-8 scalar; input was validated as
                    // UTF-8 before parsing, so stepping by the lead
                    // byte's width stays on char boundaries.
                    let width = if c < 0x80 {
                        1
                    } else if c >= 0xF0 {
                        4
                    } else if c >= 0xE0 {
                        3
                    } else {
                        2
                    };
                    let start = self.pos - 1;
                    let end = start + width;
                    out.push_str(core::str::from_utf8(self.bytes.get(start..end)?).ok()?);
                    self.pos = end;
                }
            }
            if out.len() > 2048 {
                return None;
            }
        }
    }
    fn hex4(&mut self) -> Option<u32> {
        let s = self.bytes.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        let mut v = 0u32;
        for &c in s {
            v = v * 16 + (c as char).to_digit(16)?;
        }
        Some(v)
    }
    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > 3 {
            return None;
        }
        match self.peek()? {
            b'{' => self.object(depth),
            b'"' => Some(Json::Str(self.string()?)),
            b'-' | b'0'..=b'9' => self.number(),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            _ => None,
        }
    }
    fn literal(&mut self, lit: &[u8]) -> Option<Json> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Some(Json::Other)
        } else {
            None
        }
    }
    fn number(&mut self) -> Option<Json> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        let mut is_int = true;
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_int = false;
            self.pos += 1;
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_int = false;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if !is_int {
            return Some(Json::Other);
        }
        let text = core::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        // Safe-integer range, mirroring Number.isSafeInteger in TS.
        let v: i64 = text.parse().ok()?;
        if !(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&v) {
            return None;
        }
        Some(Json::Int(v))
    }
    fn object(&mut self, depth: usize) -> Option<Json> {
        self.expect(b'{')?;
        let mut entries: Vec<(String, Json)> = Vec::new();
        if self.expect(b'}').is_some() {
            return Some(Json::Obj(entries));
        }
        loop {
            let key = self.string()?;
            // Duplicate keys: JSON.parse is last-wins; refuse instead.
            if entries.iter().any(|(k, _)| *k == key) {
                return None;
            }
            self.expect(b':')?;
            let val = self.value(depth + 1)?;
            entries.push((key, val));
            if entries.len() > 32 {
                return None;
            }
            if self.expect(b',').is_some() {
                continue;
            }
            self.expect(b'}')?;
            return Some(Json::Obj(entries));
        }
    }
}

fn parse_json_object(bytes: &[u8]) -> Option<Vec<(String, Json)>> {
    core::str::from_utf8(bytes).ok()?;
    let mut p = Parser { bytes, pos: 0 };
    let Json::Obj(entries) = p.value(0)? else {
        return None;
    };
    p.ws();
    if p.pos != bytes.len() {
        return None;
    }
    Some(entries)
}

fn get_str<'a>(entries: &'a [(String, Json)], key: &str) -> Option<&'a str> {
    entries.iter().find(|(k, _)| k == key).and_then(|(_, v)| {
        if let Json::Str(s) = v {
            Some(s.as_str())
        } else {
            None
        }
    })
}

/// Parse a compact DPoP proof (mirror of the structural half of TS
/// `verifyDpop`): 3 segments, `typ=dpop+jwt`, `alg=EdDSA`, OKP
/// Ed25519 JWK without private `d`, 32-byte key, 64-byte signature,
/// jti 16..=128, string htm/htu, safe-integer iat. Grants nothing —
/// feed the result to [`verify_parsed`].
pub fn parse_dpop_proof(proof: &str) -> Result<ParsedDpop, DpopError> {
    if proof.is_empty() || proof.len() > DPOP_MAX_PROOF_LEN {
        return Err(DpopError::Malformed);
    }
    let mut segments = proof.split('.');
    let (Some(h), Some(p), Some(s), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Err(DpopError::Malformed);
    };
    let header_bytes = base64url_decode(h).ok_or(DpopError::Malformed)?;
    let payload_bytes = base64url_decode(p).ok_or(DpopError::Malformed)?;
    let sig_bytes = base64url_decode(s).ok_or(DpopError::Malformed)?;
    let signature: [u8; 64] = sig_bytes.try_into().map_err(|_| DpopError::Malformed)?;

    let header = parse_json_object(&header_bytes).ok_or(DpopError::Malformed)?;
    if get_str(&header, "typ") != Some("dpop+jwt") || get_str(&header, "alg") != Some("EdDSA") {
        return Err(DpopError::Malformed);
    }
    let Some(Json::Obj(jwk)) = header.iter().find(|(k, _)| k == "jwk").map(|(_, v)| v) else {
        return Err(DpopError::Malformed);
    };
    if get_str(jwk, "kty") != Some("OKP")
        || get_str(jwk, "crv") != Some("Ed25519")
        || jwk.iter().any(|(k, _)| k == "d")
    {
        return Err(DpopError::Malformed);
    }
    let x = get_str(jwk, "x").ok_or(DpopError::Malformed)?;
    let pk_bytes = base64url_decode(x).ok_or(DpopError::Malformed)?;
    let public_key: [u8; 32] = pk_bytes.try_into().map_err(|_| DpopError::Malformed)?;

    let claims_json = parse_json_object(&payload_bytes).ok_or(DpopError::Malformed)?;
    let jti = get_str(&claims_json, "jti").ok_or(DpopError::Malformed)?;
    if !(16..=128).contains(&jti.len()) {
        return Err(DpopError::Malformed);
    }
    let htm = get_str(&claims_json, "htm").ok_or(DpopError::Malformed)?;
    let htu = get_str(&claims_json, "htu").ok_or(DpopError::Malformed)?;
    let iat = match claims_json.iter().find(|(k, _)| k == "iat").map(|(_, v)| v) {
        Some(Json::Int(v)) => *v,
        _ => return Err(DpopError::Malformed),
    };
    let ath = match claims_json.iter().find(|(k, _)| k == "ath").map(|(_, v)| v) {
        None => None,
        Some(Json::Str(s)) => Some(s.clone()),
        Some(_) => return Err(DpopError::Malformed),
    };
    let mut signing_input = Vec::with_capacity(h.len() + 1 + p.len());
    signing_input.extend_from_slice(h.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(p.as_bytes());
    Ok(ParsedDpop {
        public_key,
        jwk_x: String::from(x),
        claims: DpopClaims {
            jti: String::from(jti),
            htm: String::from(htm),
            // Store htu in normalised form (TS normalises the claim
            // before comparing); an unnormalisable htu stays raw and
            // can never equal a normalised accepted URL, so consume
            // refuses it as UrlMismatch after the signature check.
            htu: normalize_htu(htu).unwrap_or_else(|| String::from(htu)),
            iat,
            ath,
        },
        signing_input,
        signature,
    })
}

impl ParsedDpop {
    /// JWK thumbprint of the proof key (`cnf.jkt` binding value).
    pub fn jkt(&self) -> String {
        jwk_thumbprint(&self.jwk_x)
    }

    /// Verify the signature with the caller's verifier and enter the
    /// [`crate::dpop`] type-state machine. `key_id` handed to the
    /// verifier is the raw 32-byte public key.
    pub fn verify_with(
        self,
        verifier: &dyn SignatureVerifier,
    ) -> Result<DpopProof<SignatureVerified>, DpopError> {
        let jkt = self.jkt();
        let proof = DpopProof::new(self.claims, jkt)?;
        proof.verify_signature(
            verifier,
            &self.public_key,
            &self.signing_input,
            &self.signature,
        )
    }

    /// Verify the signature with ed25519-dalek `verify_strict`
    /// (feature `ed25519-verify`): the consolidated primitive, no
    /// caller-supplied verifier to get wrong.
    #[cfg(feature = "ed25519-verify")]
    pub fn verify_ed25519(self) -> Result<DpopProof<SignatureVerified>, DpopError> {
        struct Dalek;
        impl SignatureVerifier for Dalek {
            fn verify(&self, key_id: &[u8], message: &[u8], signature: &[u8]) -> bool {
                let Ok(pk) = <[u8; 32]>::try_from(key_id) else {
                    return false;
                };
                let Ok(sig) = <[u8; 64]>::try_from(signature) else {
                    return false;
                };
                let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else {
                    return false;
                };
                key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&sig))
                    .is_ok()
            }
        }
        self.verify_with(&Dalek)
    }
}

/// One-call verification mirroring TS `verifyDpop` end to end:
/// parse, verify signature (caller verifier), normalise `htu` and
/// the accepted URLs, bind method/URL/freshness/`ath`, consume the
/// jti. `expect.accepted_htu` here carries raw request URLs; they
/// are normalised inside, as TS does with `expect.urls`.
/// `access_token`, when present, is hashed here for the `ath` check.
pub fn verify_dpop(
    proof: &str,
    verifier: &dyn SignatureVerifier,
    method: &str,
    urls: &[&str],
    now_seconds: i64,
    access_token: Option<&str>,
    replay: &mut dyn ReplayCache,
) -> Result<DpopProof<crate::dpop::Consumed>, DpopError> {
    let parsed = parse_dpop_proof(proof)?;
    let verified = parsed.verify_with(verifier)?;
    consume_verified(verified, method, urls, now_seconds, access_token, replay)
}

/// Second half of [`verify_dpop`] for callers that verified the
/// signature through [`ParsedDpop::verify_ed25519`].
pub fn consume_verified(
    verified: DpopProof<SignatureVerified>,
    method: &str,
    urls: &[&str],
    now_seconds: i64,
    access_token: Option<&str>,
    replay: &mut dyn ReplayCache,
) -> Result<DpopProof<crate::dpop::Consumed>, DpopError> {
    let accepted: Vec<String> = urls.iter().filter_map(|u| normalize_htu(u)).collect();
    let accepted_refs: Vec<&str> = accepted.iter().map(String::as_str).collect();
    let ath = access_token.map(access_token_hash);
    // Both sides are compared in normalised space: accepted URLs are
    // normalised here, the claim htu was normalised at parse time.
    let expect = DpopExpect {
        method,
        accepted_htu: &accepted_refs,
        now_seconds,
        expected_ath: ath.as_deref(),
    };
    verified.consume(&expect, replay)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;
    use alloc::format;
    use alloc::string::ToString;

    #[test]
    fn normalize_htu_mirrors_ts() {
        assert_eq!(
            normalize_htu("HTTPS://Rout.BE:443/oauth/token?x=1#frag").unwrap(),
            "https://rout.be/oauth/token"
        );
        assert_eq!(
            normalize_htu("http://rout.be:80").unwrap(),
            "http://rout.be/"
        );
        assert_eq!(
            normalize_htu("https://rout.be:8443/Ledger").unwrap(),
            "https://rout.be:8443/Ledger"
        );
        assert_eq!(
            normalize_htu("https://[::1]:443/a").unwrap(),
            "https://[::1]/a"
        );
        // '@' in the path is legitimate (fuzz-found); only userinfo
        // in the authority is refused.
        assert_eq!(
            normalize_htu("https://t///@:hh/:").unwrap(),
            "https://t///@:hh/:"
        );
        // Path case is preserved: /Ledger != /ledger.
        assert_ne!(
            normalize_htu("https://rout.be/Ledger").unwrap(),
            normalize_htu("https://rout.be/ledger").unwrap()
        );
        for bad in [
            "http://.:0:80:80",
            "https://.rout.be/a",
            "https://rout..be/a",
            "ftp://rout.be/a",
            "https://user@rout.be/a",
            "https://user:pw@rout.be/a",
            "https://rout.be/a/../b",
            "https://rout.be/a/./b",
            "https://rout.be\\a",
            "https://rout.be:99999/a",
            "rout.be/a",
            "",
        ] {
            assert!(normalize_htu(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn normalize_htu_at_cap_is_idempotent_or_refused() {
        // Host sized so input is exactly at the cap with no
        // path: output would be cap+1 with the added "/".
        let host = "a".repeat(2048 - "https://".len());
        let url = alloc::format!("https://{host}");
        assert_eq!(url.len(), 2048);
        assert_eq!(normalize_htu(&url), None);
        // One byte shorter normalizes and is idempotent.
        let host = "a".repeat(2047 - "https://".len());
        let url = alloc::format!("https://{host}");
        let once = normalize_htu(&url).expect("under cap");
        assert_eq!(normalize_htu(&once).as_deref(), Some(once.as_str()));
    }

    #[test]
    fn thumbprint_and_ath_vectors() {
        // x = 32 zero bytes; pinned in the TS shared-vectors test too.
        assert_eq!(
            jwk_thumbprint("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            "ogRZbCR5KTrPFCAfuYmCMwj0w7Yuk3Lr6YWQWfpkbf0"
        );
        assert_eq!(
            access_token_hash("rout-test-token"),
            crate::hash::base64url_encode(&crate::hash::sha256(b"rout-test-token"))
        );
    }

    fn b64u(bytes: &[u8]) -> String {
        base64url_encode(bytes)
    }

    fn proof_json(header: &str, claims: &str) -> String {
        format!(
            "{}.{}.{}",
            b64u(header.as_bytes()),
            b64u(claims.as_bytes()),
            b64u(&[7u8; 64])
        )
    }

    const HEADER: &str = "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}";
    const CLAIMS: &str = "{\"jti\":\"0123456789abcdef\",\"htm\":\"POST\",\"htu\":\"https://rout.be/oauth/token\",\"iat\":1000}";

    #[test]
    fn parse_accepts_well_formed_and_refuses_attacks() {
        let parsed = parse_dpop_proof(&proof_json(HEADER, CLAIMS)).unwrap();
        assert_eq!(parsed.claims.jti, "0123456789abcdef");
        assert_eq!(parsed.public_key, [0u8; 32]);

        // alg confusion, private key in header, duplicate keys,
        // non-integer iat, short jti, trailing garbage, 2 segments.
        for bad in [
            proof_json(&HEADER.replace("EdDSA", "none"), CLAIMS),
            proof_json(&HEADER.replace("\"x\":", "\"d\":\"AA\",\"x\":"), CLAIMS),
            proof_json(
                HEADER,
                &CLAIMS.replace("\"iat\":1000", "\"iat\":1000,\"iat\":1001"),
            ),
            proof_json(HEADER, &CLAIMS.replace("\"iat\":1000", "\"iat\":1000.5")),
            proof_json(HEADER, &CLAIMS.replace("0123456789abcdef", "short")),
            format!("{}.extra", proof_json(HEADER, CLAIMS)),
            "only.two".to_string(),
            String::new(),
        ] {
            assert_eq!(
                parse_dpop_proof(&bad).unwrap_err(),
                DpopError::Malformed,
                "{bad}"
            );
        }
    }

    #[derive(Default)]
    struct Cache(BTreeSet<(String, String)>);
    impl ReplayCache for Cache {
        fn insert_if_absent(&mut self, jkt: &str, jti: &str, _iat: i64) -> bool {
            self.0.insert((jkt.to_string(), jti.to_string()))
        }
    }
    struct Yes;
    impl SignatureVerifier for Yes {
        fn verify(&self, _: &[u8], _: &[u8], _: &[u8]) -> bool {
            true
        }
    }

    #[test]
    fn verify_dpop_end_to_end_and_replay() {
        let proof = proof_json(HEADER, CLAIMS);
        let mut cache = Cache::default();
        let consumed = verify_dpop(
            &proof,
            &Yes,
            "post",
            &["https://rout.be/oauth/token?ignored=1"],
            1030,
            None,
            &mut cache,
        )
        .unwrap();
        assert_eq!(
            consumed.bound_jkt(),
            "ogRZbCR5KTrPFCAfuYmCMwj0w7Yuk3Lr6YWQWfpkbf0"
        );
        assert_eq!(
            verify_dpop(
                &proof,
                &Yes,
                "POST",
                &["https://rout.be/oauth/token"],
                1030,
                None,
                &mut cache
            )
            .unwrap_err(),
            DpopError::Replay
        );
        // URL mismatch does not burn the jti.
        let mut cache2 = Cache::default();
        assert_eq!(
            verify_dpop(
                &proof,
                &Yes,
                "POST",
                &["https://rout.be/other"],
                1030,
                None,
                &mut cache2
            )
            .unwrap_err(),
            DpopError::UrlMismatch
        );
        assert!(verify_dpop(
            &proof,
            &Yes,
            "POST",
            &["https://rout.be/oauth/token"],
            1030,
            None,
            &mut cache2
        )
        .is_ok());
    }

    #[cfg(feature = "ed25519-verify")]
    #[test]
    fn ed25519_rfc8032_vector_and_tamper() {
        // RFC 8032 §7.1 TEST 1: empty message.
        let pk = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        let sig = [
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e,
            0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65,
            0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e,
            0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
            0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
        ];
        let header = format!(
            "{{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{}\"}}}}",
            b64u(&pk)
        );
        // Signing input is header.payload, not empty: build a proof
        // whose signature is the RFC vector over the wrong message —
        // must fail. Then sign correctly via dalek in-test.
        let bad = format!(
            "{}.{}.{}",
            b64u(header.as_bytes()),
            b64u(CLAIMS.as_bytes()),
            b64u(&sig)
        );
        assert_eq!(
            parse_dpop_proof(&bad)
                .unwrap()
                .verify_ed25519()
                .unwrap_err(),
            DpopError::SignatureInvalid
        );
        // Correctly signed proof with the RFC 8032 TEST 2 keypair
        // (seed 4ccd...): sign the exact signing input.
        use ed25519_dalek::{Signer, SigningKey};
        let seed = [
            0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11,
            0x4e, 0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed,
            0x4f, 0xb8, 0xa6, 0xfb,
        ];
        let signing = SigningKey::from_bytes(&seed);
        let header2 = format!(
            "{{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{}\"}}}}",
            b64u(signing.verifying_key().as_bytes())
        );
        let input = format!("{}.{}", b64u(header2.as_bytes()), b64u(CLAIMS.as_bytes()));
        let good_sig = signing.sign(input.as_bytes());
        let good = format!("{input}.{}", b64u(&good_sig.to_bytes()));
        let mut cache = Cache::default();
        let consumed = consume_verified(
            parse_dpop_proof(&good).unwrap().verify_ed25519().unwrap(),
            "POST",
            &["https://rout.be/oauth/token"],
            1030,
            None,
            &mut cache,
        )
        .unwrap();
        assert!(!consumed.bound_jkt().is_empty());
        // One flipped signature bit fails closed.
        let mut tampered = good_sig.to_bytes();
        tampered[0] ^= 1;
        let bad2 = format!("{input}.{}", b64u(&tampered));
        assert_eq!(
            parse_dpop_proof(&bad2)
                .unwrap()
                .verify_ed25519()
                .unwrap_err(),
            DpopError::SignatureInvalid
        );
    }
}
