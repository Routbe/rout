//! C2SP checkpoint (signed note) + Sigsum-style witness
//! cosignature quorum.
//!
//! Checkpoint body (C2SP tlog-checkpoint):
//! ```text
//! <origin>\n<tree_size decimal>\n<base64 root hash>\n
//! ```
//! followed by signature lines `— <name> <base64 blob>\n`
//! (em dash U+2014 + space, C2SP signed-note format). The log's
//! own signature blob is key_id(4) || ed25519_sig(64) over the
//! body, key_id = SHA256(name || "\n" || 0x01 || pubkey)[..4]
//! (signed-note Ed25519 key id derivation).
//!
//! Witness cosignatures follow Sigsum: blob =
//! key_hash(32) || timestamp u64 BE || ed25519_sig(64), where
//! key_hash = SHA256(witness pubkey) and the signed message is
//! "cosignature/v1\ntime <timestamp>\n" || checkpoint_body.
//!
//! Quorum policy: log signature must verify against the pinned
//! log key; at least 2 of the 3 pinned witnesses must cosign
//! (distinct key_hash, name matching the pin), timestamps
//! within [now-max_age, now+max_skew]; unknown signature lines
//! refuse (no silent ignoring of extra signers); tree size and
//! root must match the ROUTMF03 frame and not roll back.
use crate::{b64_decode, refuse, sha256, R};

pub const MAX_CHECKPOINT_BYTES: usize = 16 * 1024;
pub const WITNESS_THRESHOLD: usize = 2;
pub const WITNESS_COUNT: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root: [u8; 32],
    /// Body bytes exactly as signed (origin..root line + \n).
    pub body_len: usize,
    pub sig_lines: Vec<(String, Vec<u8>)>,
}

pub fn note_key_id(name: &str, pubkey: &[u8; 32]) -> [u8; 4] {
    let mut buf = Vec::with_capacity(name.len() + 1 + 1 + 32);
    buf.extend_from_slice(name.as_bytes());
    buf.push(b'\n');
    buf.push(0x01); // Ed25519 signature type in signed notes
    buf.extend_from_slice(pubkey);
    let h = sha256(&buf);
    [h[0], h[1], h[2], h[3]]
}

pub fn parse_checkpoint(bytes: &[u8]) -> R<Checkpoint> {
    if bytes.is_empty() || bytes.len() > MAX_CHECKPOINT_BYTES {
        return refuse("checkpoint size");
    }
    if bytes.contains(&b'\r') || !bytes.ends_with(b"\n") {
        return refuse("checkpoint CRLF / missing final newline");
    }
    let text = core::str::from_utf8(bytes).map_err(|_| crate::Refused("checkpoint not utf8"))?;
    let mut lines = text.split_inclusive('\n');
    let origin_line = lines.next().ok_or(crate::Refused("checkpoint origin"))?;
    let origin = origin_line.strip_suffix('\n').unwrap();
    if origin.is_empty()
        || origin.len() > 256
        || !origin.bytes().all(|c| (0x21..=0x7e).contains(&c))
        || origin.starts_with('—')
    {
        return refuse("checkpoint origin not canonical");
    }
    let size_line = lines.next().ok_or(crate::Refused("checkpoint tree size"))?;
    let size_s = size_line.strip_suffix('\n').unwrap();
    let tree_size = parse_canonical_decimal(size_s.as_bytes())
        .ok_or(crate::Refused("checkpoint tree size not canonical decimal"))?;
    if tree_size == 0 {
        return refuse("checkpoint tree size zero");
    }
    let root_line = lines.next().ok_or(crate::Refused("checkpoint root"))?;
    let root_s = root_line.strip_suffix('\n').unwrap();
    let root_vec = b64_decode(root_s.as_bytes(), 32)
        .ok_or(crate::Refused("checkpoint root not canonical base64"))?;
    let root: [u8; 32] = root_vec
        .try_into()
        .map_err(|_| crate::Refused("checkpoint root length"))?;
    let body_len = origin_line.len() + size_line.len() + root_line.len();

    let mut sig_lines = Vec::new();
    for line in lines {
        let line = line.strip_suffix('\n').unwrap();
        if line.is_empty() {
            return refuse("checkpoint blank line / extensions refused");
        }
        let rest = line
            .strip_prefix("— ")
            .ok_or(crate::Refused("checkpoint signature line prefix"))?;
        let (name, blob_b64) = rest
            .split_once(' ')
            .ok_or(crate::Refused("checkpoint signature line shape"))?;
        if name.is_empty()
            || name.len() > 256
            || !name.bytes().all(|c| (0x21..=0x7e).contains(&c))
            || blob_b64.contains(' ')
        {
            return refuse("checkpoint signer name/blob not canonical");
        }
        let blob = b64_decode(blob_b64.as_bytes(), 256)
            .ok_or(crate::Refused("checkpoint signature blob base64"))?;
        if sig_lines.iter().any(|(n, _)| n == name) {
            return refuse("checkpoint duplicate signer name");
        }
        sig_lines.push((name.to_string(), blob));
        if sig_lines.len() > 8 {
            return refuse("checkpoint too many signature lines");
        }
    }
    if sig_lines.is_empty() {
        return refuse("checkpoint unsigned");
    }
    Ok(Checkpoint {
        origin: origin.to_string(),
        tree_size,
        root,
        body_len,
        sig_lines,
    })
}

pub struct PinnedWitness<'a> {
    pub name: &'a str,
    pub pubkey: [u8; 32],
}

/// Verify log signature + witness quorum. Returns the number of
/// distinct verified witnesses.
#[allow(clippy::too_many_arguments)]
pub fn verify_witness_quorum(
    bytes: &[u8],
    expected_origin: &str,
    log_name: &str,
    log_pubkey: &[u8; 32],
    witnesses: &[PinnedWitness; WITNESS_COUNT],
    expected_root: &[u8; 32],
    expected_tree_size: u64,
    prev_tree_size: u64,
    now_unix: u64,
    max_age_secs: u64,
    max_skew_secs: u64,
) -> R<usize> {
    let cp = parse_checkpoint(bytes)?;
    if cp.origin != expected_origin {
        return refuse("checkpoint origin mismatch");
    }
    if !crate::ct_eq(&cp.root, expected_root) {
        return refuse("checkpoint root != ROUTMF03 log_root");
    }
    if cp.tree_size != expected_tree_size {
        return refuse("checkpoint tree size != ROUTMF03 log_tree_size");
    }
    if cp.tree_size < prev_tree_size {
        return refuse("checkpoint tree size rollback");
    }
    let body = &bytes[..cp.body_len];
    let mut log_ok = false;
    let mut witness_ok = [false; WITNESS_COUNT];
    for (name, blob) in &cp.sig_lines {
        if name == log_name {
            if blob.len() != 4 + 64 {
                return refuse("log signature blob length");
            }
            if blob[..4] != note_key_id(log_name, log_pubkey) {
                return refuse("log signature key id mismatch");
            }
            crate::verify_ed25519(log_pubkey, body, &blob[4..])?;
            log_ok = true;
            continue;
        }
        let idx = witnesses
            .iter()
            .position(|w| w.name == name)
            .ok_or(crate::Refused("checkpoint unknown signer refused"))?;
        if blob.len() != 32 + 8 + 64 {
            return refuse("witness cosignature blob length");
        }
        if blob[..32] != sha256(&witnesses[idx].pubkey) {
            return refuse("witness key hash mismatch");
        }
        let ts = u64::from_be_bytes(blob[32..40].try_into().unwrap());
        if ts > now_unix.saturating_add(max_skew_secs) || ts < now_unix.saturating_sub(max_age_secs)
        {
            return refuse("witness cosignature timestamp outside window");
        }
        let msg = format!("cosignature/v1\ntime {ts}\n");
        let mut full = msg.into_bytes();
        full.extend_from_slice(body);
        crate::verify_ed25519(&witnesses[idx].pubkey, &full, &blob[40..])?;
        witness_ok[idx] = true;
    }
    if !log_ok {
        return refuse("checkpoint log signature missing");
    }
    let count = witness_ok.iter().filter(|&&x| x).count();
    if count < WITNESS_THRESHOLD {
        return refuse("witness quorum below 2-of-3");
    }
    Ok(count)
}

/// Canonical unsigned decimal: digits only, no leading zero
/// unless the value itself is "0", at most 19 digits, no
/// overflow. Split out for Kani symbolic proof; the full
/// checkpoint parser is fuzz+test covered (symbolic split/
/// allocation paths blow up CBMC unwinding, measured).
pub fn parse_canonical_decimal(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 19 {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    let mut v: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((c - b'0') as u64)?;
    }
    Some(v)
}
