//! ROUTMF03 root manifest, kind=2: 2-of-3 hybrid root signers.
//!
//! Extends the schema-3 frame of tools/rout-manifest-verify
//! (magic ROUTMF03, hybrid Ed25519 AND ML-DSA-65) from one
//! signer to a root quorum. Canonical fixed layout, no optional
//! fields, exact EOF:
//!
//! ```text
//! 0    magic           8   "ROUTMF03"
//! 8    schema          u16 BE = 3
//! 10   kind            u16 BE = 2 (root; kind 1 = epoch manifest)
//! 12   epoch           u64 BE >= 1
//! 20   generation      u64 BE >= 1
//! 28   log_root        32  C2SP checkpoint root this manifest
//!                          is witnessed under
//! 60   log_tree_size   u64 BE >= 1
//! 68   verity_root     32  dm-verity root of the edge image
//! 100  image_sha256    32
//! 132  image_size      u64 BE, 4096 multiple, > 0
//! 140  fs_type         u8  1=erofs 2=squashfs
//! 141  threshold       u8  = 2
//! 142  signer_count    u8  = 3
//! 143  reserved        u8  = 0
//! 144  signers[3]      kid_len u8 (1..=64), kid printable,
//!                      ed25519_pub 32, ml_dsa_65_pub 1952;
//!                      kids strictly ascending, all keys distinct
//!      <- signed body ends here
//!      present_bitmap  u8  bits 0..2 only, popcount >= 2
//!      sigs            for each present signer ascending:
//!                      ed25519_sig 64, ml_dsa_65_sig 3309
//!      exact EOF, no trailing byte
//! ```
//!
//! Ed25519 message = "rout-root-v3\0" || body; ML-DSA-65
//! message = body, context "rout-root-v3". A signer counts
//! only if BOTH legs verify (hybrid AND). A present signer
//! whose either leg fails refuses the whole manifest: silently
//! dropping a bad signer would let an attacker probe which
//! roots are compromised. Absent signers are fine down to the
//! 2-of-3 threshold.
use crate::{refuse, sha256, MLDSA65_PUB_LEN, MLDSA65_SIG_LEN, R};

pub const MAGIC: &[u8; 8] = b"ROUTMF03";
pub const SCHEMA: u16 = 3;
pub const KIND_ROOT: u16 = 2;
pub const THRESHOLD: u8 = 2;
pub const SIGNER_COUNT: usize = 3;
pub const MAX_KID_LEN: usize = 64;
pub const DOMAIN: &[u8] = b"rout-root-v3";
const HEADER_LEN: usize = 144;
const SIG_LEN: usize = 64 + MLDSA65_SIG_LEN;

#[derive(Debug, Clone, Copy)]
pub struct Signer<'a> {
    pub kid: &'a [u8],
    pub ed_pub: &'a [u8],
    pub pq_pub: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
pub struct RootFrame<'a> {
    pub epoch: u64,
    pub generation: u64,
    pub log_root: &'a [u8; 32],
    pub log_tree_size: u64,
    pub verity_root: &'a [u8; 32],
    pub image_sha256: &'a [u8; 32],
    pub image_size: u64,
    pub fs_type: u8,
    pub signers: [Signer<'a>; SIGNER_COUNT],
    pub present_bitmap: u8,
    /// Signed body: everything before present_bitmap.
    pub body: &'a [u8],
    sigs_offset: usize,
    input: &'a [u8],
}

impl<'a> RootFrame<'a> {
    pub fn present(&self, i: usize) -> bool {
        self.present_bitmap & (1 << i) != 0
    }
    pub fn present_count(&self) -> u32 {
        self.present_bitmap.count_ones()
    }
    fn sig_pair(&self, i: usize) -> Option<(&'a [u8], &'a [u8])> {
        if !self.present(i) {
            return None;
        }
        let rank = (self.present_bitmap & ((1u8 << i) - 1)).count_ones() as usize;
        let off = self.sigs_offset + rank * SIG_LEN;
        Some((
            self.input.get(off..off + 64)?,
            self.input.get(off + 64..off + SIG_LEN)?,
        ))
    }
}

/// Quorum decision over per-signer hybrid verification results.
/// Pure function, Kani-proven: accept iff >=2 present, every
/// present signer verified both legs, bitmap has no stray bits.
pub fn quorum_accepts(present_bitmap: u8, hybrid_ok: [bool; 3]) -> bool {
    if present_bitmap & !0b111 != 0 {
        return false;
    }
    let mut ok = 0u32;
    for i in 0..3 {
        if present_bitmap & (1 << i) != 0 {
            if !hybrid_ok[i] {
                return false; // present-but-invalid poisons all
            }
            ok += 1;
        }
    }
    ok >= THRESHOLD as u32
}

fn check_kid(kid: &[u8]) -> R<()> {
    if kid.is_empty() || kid.len() > MAX_KID_LEN {
        return refuse("routmf03 kid length");
    }
    if !kid.iter().all(|&c| (0x21..=0x7e).contains(&c)) {
        return refuse("routmf03 kid not printable ascii");
    }
    Ok(())
}

pub fn parse_root_frame(input: &[u8]) -> R<RootFrame<'_>> {
    if input.len() < HEADER_LEN {
        return refuse("routmf03 frame too short");
    }
    if &input[0..8] != MAGIC {
        return refuse("routmf03 magic");
    }
    let u16be = |o: usize| u16::from_be_bytes(input[o..o + 2].try_into().unwrap());
    let u64be = |o: usize| u64::from_be_bytes(input[o..o + 8].try_into().unwrap());
    if u16be(8) != SCHEMA {
        return refuse("routmf03 schema");
    }
    if u16be(10) != KIND_ROOT {
        return refuse("routmf03 kind must be 2 (root)");
    }
    let epoch = u64be(12);
    let generation = u64be(20);
    if epoch == 0 || generation == 0 {
        return refuse("routmf03 epoch/generation zero");
    }
    let log_root: &[u8; 32] = input[28..60].try_into().unwrap();
    let log_tree_size = u64be(60);
    if log_tree_size == 0 {
        return refuse("routmf03 log_tree_size zero");
    }
    let verity_root: &[u8; 32] = input[68..100].try_into().unwrap();
    let image_sha256: &[u8; 32] = input[100..132].try_into().unwrap();
    let image_size = u64be(132);
    if image_size == 0 || image_size % 4096 != 0 || image_size > (1 << 36) {
        return refuse("routmf03 image_size range/alignment");
    }
    let fs_type = input[140];
    if crate::fsimg::FsType::from_code(fs_type).is_none() {
        return refuse("routmf03 fs_type unknown");
    }
    if input[141] != THRESHOLD || input[142] as usize != SIGNER_COUNT || input[143] != 0 {
        return refuse("routmf03 threshold/signer_count/reserved");
    }
    let mut pos = HEADER_LEN;
    let mut signers: [Signer; 3] = [Signer {
        kid: &[],
        ed_pub: &[],
        pq_pub: &[],
    }; 3];
    for slot in signers.iter_mut() {
        let kid_len = *input
            .get(pos)
            .ok_or(crate::Refused("routmf03 truncated kid"))? as usize;
        pos += 1;
        let kid = input
            .get(pos..pos + kid_len)
            .ok_or(crate::Refused("routmf03 truncated kid bytes"))?;
        check_kid(kid)?;
        pos += kid_len;
        let ed_pub = input
            .get(pos..pos + 32)
            .ok_or(crate::Refused("routmf03 truncated ed pub"))?;
        pos += 32;
        let pq_pub = input
            .get(pos..pos + MLDSA65_PUB_LEN)
            .ok_or(crate::Refused("routmf03 truncated pq pub"))?;
        pos += MLDSA65_PUB_LEN;
        *slot = Signer {
            kid,
            ed_pub,
            pq_pub,
        };
    }
    // Canonical signer order + distinct identities/keys. Key
    // distinctness via digest so a duplicated root cannot fake
    // a quorum with one compromised key listed twice.
    for i in 0..3 {
        for j in i + 1..3 {
            if signers[i].kid >= signers[j].kid {
                return refuse("routmf03 kids not strictly ascending");
            }
            if sha256(signers[i].ed_pub) == sha256(signers[j].ed_pub)
                || sha256(signers[i].pq_pub) == sha256(signers[j].pq_pub)
                || sha256(signers[i].ed_pub) == sha256(signers[j].pq_pub)
            {
                return refuse("routmf03 duplicate signer key");
            }
        }
    }
    let body = &input[..pos];
    let present_bitmap = *input
        .get(pos)
        .ok_or(crate::Refused("routmf03 truncated bitmap"))?;
    pos += 1;
    if present_bitmap & !0b111 != 0 {
        return refuse("routmf03 bitmap stray bits");
    }
    if present_bitmap.count_ones() < THRESHOLD as u32 {
        return refuse("routmf03 below 2-of-3 threshold");
    }
    let sigs_offset = pos;
    let expected = sigs_offset + present_bitmap.count_ones() as usize * SIG_LEN;
    if input.len() != expected {
        return refuse("routmf03 exact EOF (truncated or trailing)");
    }
    Ok(RootFrame {
        epoch,
        generation,
        log_root,
        log_tree_size,
        verity_root,
        image_sha256,
        image_size,
        fs_type,
        signers,
        present_bitmap,
        body,
        sigs_offset,
        input,
    })
}

/// Verify the hybrid quorum. Returns the number of verified
/// signers (2 or 3) or refuses.
pub fn verify_root_quorum(frame: &RootFrame) -> R<u32> {
    let mut msg = Vec::with_capacity(DOMAIN.len() + 1 + frame.body.len());
    msg.extend_from_slice(DOMAIN);
    msg.push(0);
    msg.extend_from_slice(frame.body);
    let mut hybrid_ok = [false; 3];
    for i in 0..3 {
        if let Some((ed_sig, pq_sig)) = frame.sig_pair(i) {
            let ed_ok = crate::verify_ed25519(frame.signers[i].ed_pub, &msg, ed_sig).is_ok();
            let pq_ok =
                crate::verify_ml_dsa_65(frame.signers[i].pq_pub, frame.body, DOMAIN, pq_sig)
                    .is_ok();
            hybrid_ok[i] = ed_ok && pq_ok;
        }
    }
    if quorum_accepts(frame.present_bitmap, hybrid_ok) {
        Ok(frame.present_count())
    } else {
        refuse("routmf03 hybrid quorum not met / present signer invalid")
    }
}

/// Signer-side body encoder (ceremony tooling + tests; never on
/// the verify path).
#[allow(clippy::too_many_arguments)]
pub fn encode_body(
    epoch: u64,
    generation: u64,
    log_root: &[u8; 32],
    log_tree_size: u64,
    verity_root: &[u8; 32],
    image_sha256: &[u8; 32],
    image_size: u64,
    fs_type: u8,
    signers: &[(&[u8], &[u8], &[u8]); 3],
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&SCHEMA.to_be_bytes());
    b.extend_from_slice(&KIND_ROOT.to_be_bytes());
    b.extend_from_slice(&epoch.to_be_bytes());
    b.extend_from_slice(&generation.to_be_bytes());
    b.extend_from_slice(log_root);
    b.extend_from_slice(&log_tree_size.to_be_bytes());
    b.extend_from_slice(verity_root);
    b.extend_from_slice(image_sha256);
    b.extend_from_slice(&image_size.to_be_bytes());
    b.push(fs_type);
    b.push(THRESHOLD);
    b.push(SIGNER_COUNT as u8);
    b.push(0);
    for (kid, ed_pub, pq_pub) in signers {
        b.push(kid.len() as u8);
        b.extend_from_slice(kid);
        b.extend_from_slice(ed_pub);
        b.extend_from_slice(pq_pub);
    }
    b
}
