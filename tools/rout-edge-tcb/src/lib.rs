//! ROUT edge TCB (Track B, tier-sss 2026-12-30). Draft-only.
//!
//! One fail-closed validation pipeline for an edge image before
//! activation, with every parser bounded, allocation-light and
//! refusal-first:
//!
//! ```text
//! rout-fetch URL gate
//!   -> Glance image record (strict JSON subset, allowlisted keys)
//!   -> image SHA-256 + size match
//!   -> dm-verity hash tree root recomputation (salted SHA-256)
//!   -> erofs XOR squashfs superblock validation (exact fs type)
//!   -> ROUTMF03 root manifest: 2-of-3 hybrid (Ed25519 AND
//!      ML-DSA-65 per signer), present-but-invalid refuses all
//!   -> C2SP checkpoint + Sigsum-style witness cosignature quorum
//!      (>=2 of 3 pinned witnesses, distinct, in time window)
//!   -> rout-activate gate: epoch/generation strictly advance,
//!      every leg above must pass, no partial accept
//! ```
//!
//! Honest limits: this crate validates; it does not mount, does
//! not talk to Glance/OpenStack, does not run veritysetup, and is
//! not wired into production (gen59 frozen). Crypto legs are the
//! same pinned implementations as tools/rout-manifest-verify
//! (ed25519-dalek verify_strict, fips204 ML-DSA-65); no new crypto
//! implementation is introduced here. dm-verity/erofs/squashfs
//! superblock layouts follow the kernel/veritysetup on-disk
//! formats; unknown incompat feature bits refuse.
#![deny(unsafe_code)]
// The single unsafe site in the crate is the extern wipe shim in
// zeroize_buf (slice reconstruction for a stable ASM-check
// symbol); it carries its own #[allow(unsafe_code)].

pub mod activate;
pub mod fetch;
pub mod fsimg;
pub mod glance;
pub mod routmf03;
#[forbid(unsafe_code)]
pub mod tuf_root;
pub mod verity;
pub mod witness;
pub mod zeroize_buf;

#[cfg(kani)]
mod kani_harnesses;

use sha2::{Digest, Sha256};

/// Single refusal type: a static reason, never attacker bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused(pub &'static str);

pub type R<T> = Result<T, Refused>;

pub(crate) fn refuse<T>(why: &'static str) -> R<T> {
    Err(Refused(why))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// Lowercase hex only; uppercase refuses (canonical pins).
pub fn hex32(s: &[u8]) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (hex_val(s[2 * i])? << 4) | hex_val(s[2 * i + 1])?;
    }
    Some(out)
}

pub fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

/// Strict RFC 4648 base64, canonical padding, no whitespace,
/// no non-zero pad bits. Bounded output.
pub fn b64_decode(s: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; max_out];
    let n = b64_decode_into(s, &mut buf)?;
    buf.truncate(n);
    Some(buf)
}

/// Stack-buffer core of b64_decode (Kani-provable without
/// symbolic allocation). Returns bytes written.
pub fn b64_decode_into(s: &[u8], out: &mut [u8]) -> Option<usize> {
    if s.is_empty() || s.len() % 4 != 0 {
        return None;
    }
    fn v(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut written = 0usize;
    let chunks = s.chunks_exact(4);
    let n = chunks.len();
    for (i, ch) in chunks.enumerate() {
        let last = i + 1 == n;
        let pad = if last && ch[3] == b'=' {
            if ch[2] == b'=' {
                2
            } else {
                1
            }
        } else {
            0
        };
        if pad == 0 && (ch[2] == b'=' || ch[3] == b'=') {
            return None;
        }
        let a = v(ch[0])? as u32;
        let b = v(ch[1])? as u32;
        let c = if pad == 2 { 0 } else { v(ch[2])? as u32 };
        let d = if pad >= 1 { 0 } else { v(ch[3])? as u32 };
        // Canonical pad bits must be zero.
        if pad == 2 && b & 0x0f != 0 {
            return None;
        }
        if pad == 1 && c & 0x03 != 0 {
            return None;
        }
        let x = (a << 18) | (b << 12) | (c << 6) | d;
        let need = 3 - pad;
        if written + need > out.len() {
            return None;
        }
        out[written] = (x >> 16) as u8;
        if pad < 2 {
            out[written + 1] = (x >> 8) as u8;
        }
        if pad < 1 {
            out[written + 2] = x as u8;
        }
        written += need;
    }
    Some(written)
}

pub fn b64_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for ch in data.chunks(3) {
        let x = ((ch[0] as u32) << 16)
            | ((*ch.get(1).unwrap_or(&0) as u32) << 8)
            | (*ch.get(2).unwrap_or(&0) as u32);
        s.push(A[(x >> 18) as usize & 63] as char);
        s.push(A[(x >> 12) as usize & 63] as char);
        s.push(if ch.len() > 1 {
            A[(x >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if ch.len() > 2 {
            A[x as usize & 63] as char
        } else {
            '='
        });
    }
    s
}

/// Constant-time equality for digests (subtle).
pub fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).unwrap_u8() == 1
}

/// Ed25519 verify_strict + small/mixed-order public key refusal,
/// identical policy to tools/rout-manifest-verify.
pub fn verify_ed25519(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> R<()> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let pk: [u8; 32] = pubkey
        .try_into()
        .map_err(|_| Refused("ed25519 pubkey length"))?;
    let sg: [u8; 64] = sig.try_into().map_err(|_| Refused("ed25519 sig length"))?;
    // Reject small-order / mixed-order points before verify.
    let point = curve25519_dalek::edwards::CompressedEdwardsY(pk)
        .decompress()
        .ok_or(Refused("ed25519 pubkey not a point"))?;
    if point.is_small_order() || !point.is_torsion_free() {
        return refuse("ed25519 pubkey small/mixed order");
    }
    let key = VerifyingKey::from_bytes(&pk).map_err(|_| Refused("ed25519 pubkey malformed"))?;
    key.verify_strict(msg, &Signature::from_bytes(&sg))
        .map_err(|_| Refused("ed25519 signature does not verify"))
}

pub const MLDSA65_PUB_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;

pub fn verify_ml_dsa_65(pubkey: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> R<()> {
    use fips204::traits::{SerDes, Verifier};
    let pk: [u8; MLDSA65_PUB_LEN] = pubkey
        .try_into()
        .map_err(|_| Refused("ml-dsa-65 pubkey length"))?;
    let sg: [u8; MLDSA65_SIG_LEN] = sig
        .try_into()
        .map_err(|_| Refused("ml-dsa-65 sig length"))?;
    let key = fips204::ml_dsa_65::PublicKey::try_from_bytes(pk)
        .map_err(|_| Refused("ml-dsa-65 pubkey malformed"))?;
    if key.verify(msg, &sg, ctx) {
        Ok(())
    } else {
        refuse("ml-dsa-65 signature does not verify")
    }
}
