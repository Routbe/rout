//! RFC 8617 ARC chain validation and sealing from raw headers
//! (ROUT / Delplanche).
//!
//! Sans-IO: the caller supplies DKIM key TXT records by
//! `(domain, selector)`. Validation follows RFC 8617 §5.2
//! exactly: at most 50 sets, exactly one AAR/AMS/AS per instance,
//! continuous 1..N, cv=none at i=1 and cv=pass above it (any
//! cv=fail fails the chain), most-recent AMS must verify, every
//! AS must verify over all ARC sets up to its instance in
//! increasing order (AAR, AMS, AS within a set, §5.1.1), and
//! `oldest-pass` is computed from prior AMS results.
//!
//! Note: the first-generation `crate::dkim::arc_seal` sealed only
//! prior ARC-Seal fields for i>1, which is not the RFC 8617
//! §5.1.1 scope. That function is corrected in this change to the
//! same scope this module validates; chains sealed by the old
//! code for i>1 will (correctly) fail validation here.

use crate::dkim_verify::{
    canon_body, canon_header, parse_key_record, parse_tag_list, verify_signature_bytes, Canon,
    DkimKey, DkimSigningKey, DkimVerifyError,
};
use crate::mime::Message;
use crate::util::{b64_encode, ct_eq, sha256};
use ed25519_dalek::{Signer, SigningKey};
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::{SignatureEncoding, Signer as RsaSigner};
use rsa::traits::PublicKeyParts;

pub const MAX_ARC_INSTANCES: u32 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainStatus {
    None,
    Pass,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcValidation {
    pub status: ChainStatus,
    pub instances: u32,
    /// RFC 8617 §5.2 step 5: 0 when every AMS verifies.
    pub oldest_pass: u32,
    pub failing_instance: Option<u32>,
}

#[derive(Debug, Clone)]
struct ArcSet {
    instance: u32,
    aar: String,
    ams: String,
    seal: String,
}

fn header_text(msg: &Message, name: &str) -> Vec<String> {
    msg.get_all(name)
        .iter()
        .map(|h| String::from_utf8_lossy(&h.value).trim().to_string())
        .collect()
}

fn instance_of(value: &str) -> Option<u32> {
    // i= is the first tag in AAR/AMS/AS (RFC 8617 §4.1).
    let first = value.split(';').next()?.trim();
    let (k, v) = first.split_once('=')?;
    if k.trim() != "i" {
        return None;
    }
    v.trim().parse().ok()
}

fn collect_sets(msg: &Message) -> Result<Vec<ArcSet>, ()> {
    let aars = header_text(msg, "arc-authentication-results");
    let amss = header_text(msg, "arc-message-signature");
    let seals = header_text(msg, "arc-seal");
    if aars.is_empty() && amss.is_empty() && seals.is_empty() {
        return Ok(Vec::new());
    }
    let mut sets: Vec<ArcSet> = Vec::new();
    let mut add = |kind: u8, value: String| -> Result<(), ()> {
        let i = instance_of(&value).ok_or(())?;
        if i == 0 || i > MAX_ARC_INSTANCES {
            return Err(());
        }
        let set = match sets.iter_mut().find(|s| s.instance == i) {
            Some(s) => s,
            None => {
                sets.push(ArcSet {
                    instance: i,
                    aar: String::new(),
                    ams: String::new(),
                    seal: String::new(),
                });
                sets.last_mut().ok_or(())?
            }
        };
        let slot = match kind {
            0 => &mut set.aar,
            1 => &mut set.ams,
            _ => &mut set.seal,
        };
        if !slot.is_empty() {
            return Err(()); // duplicate field for one instance
        }
        *slot = value;
        Ok(())
    };
    for v in aars {
        add(0, v)?;
    }
    for v in amss {
        add(1, v)?;
    }
    for v in seals {
        add(2, v)?;
    }
    sets.sort_by_key(|s| s.instance);
    for (idx, set) in sets.iter().enumerate() {
        if set.instance != idx as u32 + 1
            || set.aar.is_empty()
            || set.ams.is_empty()
            || set.seal.is_empty()
        {
            return Err(());
        }
    }
    Ok(sets)
}

struct ParsedAms {
    algorithm: String,
    domain: String,
    selector: String,
    h_list: Vec<String>,
    bh_b64: String,
    b_b64: String,
    value_b_empty: String,
}

fn parse_ams(value: &str) -> Result<ParsedAms, DkimVerifyError> {
    let tl = parse_tag_list(value)?;
    if tl.get("l").is_some() {
        return Err(DkimVerifyError::BodyLengthTagRejected);
    }
    if let Some(c) = tl.get("c") {
        if !c.eq_ignore_ascii_case("relaxed/relaxed") {
            return Err(DkimVerifyError::UnsupportedAlgorithm);
        }
    }
    let algorithm = tl.require("a")?.to_ascii_lowercase();
    if algorithm != "rsa-sha256" && algorithm != "ed25519-sha256" {
        return Err(DkimVerifyError::UnsupportedAlgorithm);
    }
    let h_list: Vec<String> = tl
        .require("h")?
        .split(':')
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    if !h_list.iter().any(|h| h == "from") {
        return Err(DkimVerifyError::FromNotSigned);
    }
    let (bs, be) = tl.b_span.ok_or(DkimVerifyError::MalformedSignature)?;
    let mut value_b_empty = value.to_string();
    value_b_empty.replace_range(bs..be, "");
    Ok(ParsedAms {
        algorithm,
        domain: tl.require("d")?.to_ascii_lowercase(),
        selector: tl.require("s")?.to_ascii_lowercase(),
        h_list,
        bh_b64: tl.require("bh")?.to_string(),
        b_b64: tl.require("b")?.to_string(),
        value_b_empty,
    })
}

struct ParsedSeal {
    algorithm: String,
    domain: String,
    selector: String,
    cv: String,
    b_b64: String,
    value_b_empty: String,
}

fn parse_seal(value: &str) -> Result<ParsedSeal, DkimVerifyError> {
    let tl = parse_tag_list(value)?;
    if tl.get("h").is_some() || tl.get("bh").is_some() {
        return Err(DkimVerifyError::MalformedSignature);
    }
    if let Some(c) = tl.get("c") {
        if !c.eq_ignore_ascii_case("relaxed/relaxed") {
            return Err(DkimVerifyError::UnsupportedAlgorithm);
        }
    }
    let algorithm = tl.require("a")?.to_ascii_lowercase();
    if algorithm != "rsa-sha256" && algorithm != "ed25519-sha256" {
        return Err(DkimVerifyError::UnsupportedAlgorithm);
    }
    let (bs, be) = tl.b_span.ok_or(DkimVerifyError::MalformedSignature)?;
    let mut value_b_empty = value.to_string();
    value_b_empty.replace_range(bs..be, "");
    Ok(ParsedSeal {
        algorithm,
        domain: tl.require("d")?.to_ascii_lowercase(),
        selector: tl.require("s")?.to_ascii_lowercase(),
        cv: tl.require("cv")?.to_ascii_lowercase(),
        b_b64: tl.require("b")?.to_string(),
        value_b_empty,
    })
}

fn key_for<F: Fn(&str, &str) -> Option<String>>(
    lookup: &F,
    domain: &str,
    selector: &str,
) -> Result<DkimKey, DkimVerifyError> {
    let txt = lookup(domain, selector).ok_or(DkimVerifyError::MalformedKeyRecord)?;
    let record = parse_key_record(&txt)?;
    if record.testing {
        return Err(DkimVerifyError::TestingKey);
    }
    Ok(record.key)
}

fn verify_ams<F: Fn(&str, &str) -> Option<String>>(
    msg: &Message,
    set: &ArcSet,
    lookup: &F,
) -> Result<(), DkimVerifyError> {
    let parsed = parse_ams(&set.ams)?;
    let bh = b64_encode(&sha256(&canon_body(Canon::Relaxed, &msg.body)));
    if !ct_eq(bh.as_bytes(), parsed.bh_b64.as_bytes()) {
        return Err(DkimVerifyError::BodyHashMismatch);
    }
    let input = crate::dkim_verify::signing_input_pub(
        msg,
        &parsed.h_list,
        "ARC-Message-Signature",
        &parsed.value_b_empty,
        Canon::Relaxed,
    );
    let key = key_for(lookup, &parsed.domain, &parsed.selector)?;
    verify_signature_bytes(&parsed.algorithm, &key, &input, &parsed.b_b64)
}

/// Seal hash input for instance `upto` (1-based index into sets):
/// every set 1..=upto in order, AAR/AMS/AS within a set, the
/// current AS with b= emptied and no trailing CRLF (§5.1.1).
/// With `cv_fail_scope`, only the newest set is included (§5.1.2).
fn seal_input(
    sets: &[ArcSet],
    upto: usize,
    current_seal_b_empty: &str,
    cv_fail_scope: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    let start = if cv_fail_scope { upto } else { 0 };
    for (idx, set) in sets.iter().enumerate().take(upto + 1).skip(start) {
        out.extend_from_slice(&canon_header(
            Canon::Relaxed,
            "ARC-Authentication-Results",
            set.aar.as_bytes(),
        ));
        out.extend_from_slice(&canon_header(
            Canon::Relaxed,
            "ARC-Message-Signature",
            set.ams.as_bytes(),
        ));
        if idx == upto {
            let sig = canon_header(Canon::Relaxed, "ARC-Seal", current_seal_b_empty.as_bytes());
            out.extend_from_slice(&sig[..sig.len() - 2]);
        } else {
            out.extend_from_slice(&canon_header(
                Canon::Relaxed,
                "ARC-Seal",
                set.seal.as_bytes(),
            ));
        }
    }
    out
}

/// Validate the ARC chain on `msg` (RFC 8617 §5.2).
pub fn validate_arc<F: Fn(&str, &str) -> Option<String>>(
    msg: &Message,
    key_lookup: &F,
) -> ArcValidation {
    let fail = |instances: u32, failing: Option<u32>| ArcValidation {
        status: ChainStatus::Fail,
        instances,
        oldest_pass: 0,
        failing_instance: failing,
    };
    let sets = match collect_sets(msg) {
        Ok(s) => s,
        Err(()) => return fail(0, None),
    };
    if sets.is_empty() {
        return ArcValidation {
            status: ChainStatus::None,
            instances: 0,
            oldest_pass: 0,
            failing_instance: None,
        };
    }
    let n = sets.len() as u32;
    // cv rules (§5.2 step 3C): i=1 cv=none, i>1 cv=pass, no cv=fail.
    for set in &sets {
        let Ok(seal) = parse_seal(&set.seal) else {
            return fail(n, Some(set.instance));
        };
        let expected = if set.instance == 1 { "none" } else { "pass" };
        if seal.cv != expected {
            return fail(n, Some(set.instance));
        }
    }
    // Most recent AMS must verify (§5.2 step 4).
    if verify_ams(msg, &sets[sets.len() - 1], key_lookup).is_err() {
        return fail(n, Some(n));
    }
    // Oldest-pass (§5.2 step 5).
    let mut oldest_pass = 0u32;
    for idx in (0..sets.len() - 1).rev() {
        if verify_ams(msg, &sets[idx], key_lookup).is_err() {
            oldest_pass = sets[idx].instance + 1;
            break;
        }
    }
    // Every AS verifies (§5.2 step 6), newest first.
    for idx in (0..sets.len()).rev() {
        let set = &sets[idx];
        let Ok(seal) = parse_seal(&set.seal) else {
            return fail(n, Some(set.instance));
        };
        let Ok(key) = key_for(key_lookup, &seal.domain, &seal.selector) else {
            return fail(n, Some(set.instance));
        };
        let input = seal_input(&sets, idx, &seal.value_b_empty, false);
        if verify_signature_bytes(&seal.algorithm, &key, &input, &seal.b_b64).is_err() {
            return fail(n, Some(set.instance));
        }
    }
    ArcValidation {
        status: ChainStatus::Pass,
        instances: n,
        oldest_pass,
        failing_instance: None,
    }
}

/// Seal a new ARC set onto `msg` in memory: returns the three
/// header values (AAR, AMS, AS) for the next instance. The caller
/// prepends them. `cv` must be the validation result of the
/// existing chain ("none" when there is none, else "pass"/"fail");
/// a cv=fail seal uses the §5.1.2 reduced scope.
pub fn seal_arc(
    msg: &Message,
    domain: &str,
    selector: &str,
    auth_results: &str,
    cv: &str,
    h_list: &[&str],
    key: &DkimSigningKey<'_>,
) -> Result<(String, String, String), DkimVerifyError> {
    let sets = collect_sets(msg).map_err(|_| DkimVerifyError::MalformedSignature)?;
    let instance = sets.len() as u32 + 1;
    if instance > MAX_ARC_INSTANCES {
        return Err(DkimVerifyError::MalformedSignature);
    }
    match (instance, cv) {
        (1, "none") | (_, "pass") | (_, "fail") if instance > 1 || cv == "none" => {}
        _ => return Err(DkimVerifyError::MalformedSignature),
    }
    let algorithm = match key {
        DkimSigningKey::Rsa(_) => "rsa-sha256",
        DkimSigningKey::Ed25519(_) => "ed25519-sha256",
    };
    let aar = format!("i={instance}; {auth_results}");
    let bh = b64_encode(&sha256(&canon_body(Canon::Relaxed, &msg.body)));
    let ams_empty = format!(
        "i={instance}; a={algorithm}; c=relaxed/relaxed; d={domain}; s={selector}; h={}; bh={bh}; b=",
        h_list.join(":")
    );
    let h_owned: Vec<String> = h_list.iter().map(|s| s.to_ascii_lowercase()).collect();
    let ams_input = crate::dkim_verify::signing_input_pub(
        msg,
        &h_owned,
        "ARC-Message-Signature",
        &ams_empty,
        Canon::Relaxed,
    );
    let ams = format!("{ams_empty}{}", sign_bytes(key, &ams_input)?);

    let seal_empty = format!("i={instance}; a={algorithm}; d={domain}; s={selector}; cv={cv}; b=");
    let mut all_sets = sets;
    all_sets.push(ArcSet {
        instance,
        aar: aar.clone(),
        ams: ams.clone(),
        seal: seal_empty.clone(),
    });
    let input = seal_input(&all_sets, all_sets.len() - 1, &seal_empty, cv == "fail");
    let seal = format!("{seal_empty}{}", sign_bytes(key, &input)?);
    Ok((aar, ams, seal))
}

fn sign_bytes(key: &DkimSigningKey<'_>, input: &[u8]) -> Result<String, DkimVerifyError> {
    match key {
        DkimSigningKey::Rsa(privkey) => {
            if privkey.n().bit_width() < 2048 {
                return Err(DkimVerifyError::KeyTooSmall);
            }
            let signing = RsaSigningKey::<sha2_11::Sha256>::new((*privkey).clone());
            Ok(b64_encode(&signing.sign(input).to_bytes()))
        }
        DkimSigningKey::Ed25519(privkey) => {
            let _: &SigningKey = privkey;
            Ok(b64_encode(&privkey.sign(&sha256(input)).to_bytes()))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::dkim_verify::ed25519_key_record;
    use crate::mime::Header;

    fn base_msg() -> Message {
        Message::parse(
            b"From: Alice <alice@sender.example>\r\nTo: bob@routmail.eu\r\nSubject: Hello\r\nDate: Tue, 29 Dec 2026 01:00:00 +0100\r\nMessage-ID: <m1@sender.example>\r\n\r\nBody text\r\n",
        )
        .unwrap()
    }

    fn prepend(msg: &mut Message, aar: &str, ams: &str, seal: &str) {
        for (name, value) in [
            ("ARC-Seal", seal),
            ("ARC-Message-Signature", ams),
            ("ARC-Authentication-Results", aar),
        ] {
            msg.headers.insert(
                0,
                Header {
                    name: name.into(),
                    value: format!(" {value}").into_bytes(),
                },
            );
        }
    }

    #[test]
    fn two_hop_chain_validates_and_tamper_fails() {
        let k1 = SigningKey::from_bytes(&[21u8; 32]);
        let k2 = SigningKey::from_bytes(&[22u8; 32]);
        let records = |d: &str, _s: &str| match d {
            "list.example" => Some(ed25519_key_record(&k1.verifying_key())),
            "relay.example" => Some(ed25519_key_record(&k2.verifying_key())),
            _ => None,
        };
        let mut msg = base_msg();
        assert_eq!(validate_arc(&msg, &records).status, ChainStatus::None);
        let (aar, ams, seal) = seal_arc(
            &msg,
            "list.example",
            "arc1",
            "mx.list.example; dmarc=pass header.from=sender.example",
            "none",
            &["from", "to", "subject", "date", "message-id"],
            &DkimSigningKey::Ed25519(&k1),
        )
        .unwrap();
        prepend(&mut msg, &aar, &ams, &seal);
        let v = validate_arc(&msg, &records);
        assert_eq!(v.status, ChainStatus::Pass);
        assert_eq!(v.oldest_pass, 0);
        // Second hop after a subject rewrite: AMS1 no longer
        // verifies (oldest-pass=2) but the chain still passes.
        msg.set("Subject", "[list] Hello");
        let (aar2, ams2, seal2) = seal_arc(
            &msg,
            "relay.example",
            "arc1",
            "mx.relay.example; dmarc=fail header.from=sender.example",
            "pass",
            &["from", "to", "subject", "date", "message-id"],
            &DkimSigningKey::Ed25519(&k2),
        )
        .unwrap();
        prepend(&mut msg, &aar2, &ams2, &seal2);
        let v = validate_arc(&msg, &records);
        assert_eq!(v.status, ChainStatus::Pass, "{v:?}");
        assert_eq!(v.instances, 2);
        assert_eq!(v.oldest_pass, 2);
        // Tampering with AAR1 breaks AS2 (full-scope seal).
        for h in msg.headers.iter_mut() {
            if h.name_lc() == "arc-authentication-results"
                && String::from_utf8_lossy(&h.value).contains("i=1")
            {
                h.value = b" i=1; mx.list.example; dmarc=fail header.from=sender.example".to_vec();
            }
        }
        assert_eq!(validate_arc(&msg, &records).status, ChainStatus::Fail);
    }

    #[test]
    fn structural_failures() {
        let k1 = SigningKey::from_bytes(&[21u8; 32]);
        let records = |_d: &str, _s: &str| Some(ed25519_key_record(&k1.verifying_key()));
        let mut msg = base_msg();
        // Gap: only i=2 present.
        let (aar, ams, seal) = seal_arc(
            &msg,
            "list.example",
            "arc1",
            "mx.list.example; dmarc=pass",
            "none",
            &["from", "subject"],
            &DkimSigningKey::Ed25519(&k1),
        )
        .unwrap();
        prepend(
            &mut msg,
            &aar.replace("i=1", "i=2"),
            &ams.replace("i=1", "i=2"),
            &seal.replace("i=1", "i=2"),
        );
        assert_eq!(validate_arc(&msg, &records).status, ChainStatus::Fail);
        // cv=pass at i=1 is invalid.
        let mut msg = base_msg();
        let (aar, ams, seal) = seal_arc(
            &msg,
            "list.example",
            "arc1",
            "mx.list.example; dmarc=pass",
            "none",
            &["from", "subject"],
            &DkimSigningKey::Ed25519(&k1),
        )
        .unwrap();
        prepend(&mut msg, &aar, &ams, &seal.replace("cv=none", "cv=pass"));
        assert_eq!(validate_arc(&msg, &records).status, ChainStatus::Fail);
    }
}
