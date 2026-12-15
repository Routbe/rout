//! ROUT consolidated crypto engine: `rout-crypto-core` (primitives)
//! compiled to one fixed-memory wasm32 module. This is the live
//! wiring for DPoP, token mint/hash, WebAuthn-PRF KDF, RVE1
//! envelope, AEAD, Ed25519/ML-DSA-65/P-256 signatures and hybrid
//! PAdES-LTA — the TS implementations were deleted, not shadowed.
//! OPAQUE stays in its own module (`wasm/rout-opaque`, same core).
//!
//! Memory model (owner rules F.2, H.1, I.6):
//!   * linear memory is imported; the host creates it per operation
//!     with initial == maximum and zero-fills all of it in `finally`;
//!   * a bump allocator serves allocations from the fixed memory
//!     above the host scratch region — no `memory.grow`, no free
//!     list, the instance is discarded after one call;
//!   * entropy is host-supplied in the input frame
//!     (`crypto.getRandomValues`); the module imports no RNG.
//!
//! ABI: `rout_crypto_call(op, in_ptr, in_len, out_ptr, out_cap,
//! out_len_ptr) -> i32`. Frames are field sequences: each field is
//! u32 LE length + bytes. Return 0 on success (output frame at
//! out_ptr, length at out_len_ptr) or a negative error code; on
//! error the output frame may carry one message field (PAdES).
#![no_std]
// ABI exports are unsafe extern "C" by construction; the host
// contract (fixed imported memory, bounds-checked regions) is
// documented at the top of this file.
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::slice;

use rout_crypto_core::dpop::{DpopError, ReplayCache};
use rout_crypto_core::dpop_verify::{
    access_token_hash, consume_verified, jwk_thumbprint, normalize_htu, parse_dpop_proof,
};
use rout_crypto_core::envelope::{
    envelope_key_id, key_id, open_envelope, seal_envelope, EnvelopeError, EnvelopeKind, KeyHolder,
};
use rout_crypto_core::hash::{base64url_encode, hkdf_sha256, sha256, sha384, sha512};
use rout_crypto_core::pades_cms::{
    assemble_hybrid_pades_cms, hybrid_sign, verify_hybrid_pades_cms, verify_timestamp_token,
    PadesError,
};
use rout_crypto_core::pades_ers::HashAlgorithm;
use rout_crypto_core::prf_kdf::{
    derive_guest_secrets_prf, derive_guest_secrets_signature, factor_seed, guest_scope,
    PrfKdfError, RecoveryFactor,
};
use rout_crypto_core::primitives::{
    aes256_gcm_open, aes256_gcm_seal, aes256_gcm_siv_open, aes256_gcm_siv_seal, dpop_create_proof,
    ed25519_public_key, ed25519_sign, ed25519_verify_strict, mldsa65_public_key, mldsa65_sign,
    mldsa65_verify, p256_public_key, p256_sign_sha256_der, p256_verify_digest, p256_verify_sha256,
    rve1_public_key, sha3_256, sha3_512, shake256, xchacha_open, xchacha_seal, Rve1Primitive,
};
use rout_crypto_core::token_mint::{
    hash_session_token, hash_token, mint_opaque_token, mint_session_token, stored_session_token,
};

// ------------------------------------------------------------------ host memory

extern "C" {
    /// Linker-defined: first byte after the stack and static data.
    static __heap_base: u8;
}

/// Host scratch region size above heap base (input + output frames).
/// The bump allocator starts after it. Keep in step with the TS host
/// (`src/lib/crypto-core/engine.ts` SCRATCH).
const SCRATCH: usize = 1024 * 1024;

fn heap_base() -> usize {
    unsafe { &__heap_base as *const u8 as usize }
}

fn mem_bytes() -> usize {
    core::arch::wasm32::memory_size(0) * 65_536
}

/// Bump allocator over the fixed imported memory. One call per
/// instance, so freeing is a no-op and exhaustion traps (host maps
/// traps to a single unavailable error, no oracle).
struct BumpAlloc {
    next: core::sync::atomic::AtomicUsize,
}

unsafe impl core::alloc::GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        use core::sync::atomic::Ordering;
        let start = heap_base() + SCRATCH;
        let mut cur = self.next.load(Ordering::Relaxed);
        if cur < start {
            cur = start;
        }
        let aligned = (cur + layout.align() - 1) & !(layout.align() - 1);
        let end = match aligned.checked_add(layout.size()) {
            Some(end) if end <= mem_bytes() => end,
            _ => return core::ptr::null_mut(),
        };
        self.next.store(end, Ordering::Relaxed);
        aligned as *mut u8
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: core::alloc::Layout) {}
}

#[global_allocator]
static ALLOCATOR: BumpAlloc = BumpAlloc {
    next: core::sync::atomic::AtomicUsize::new(0),
};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

// ------------------------------------------------------------------ framing

const OK: i32 = 0;
const E_ARGS: i32 = -1;
const E_INVALID: i32 = -2;
const E_TOO_LARGE: i32 = -4;

type Fields = Vec<Vec<u8>>;

fn parse_frame(bytes: &[u8]) -> Option<Fields> {
    let mut fields = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        if at + 4 > bytes.len() || fields.len() > 64 {
            return None;
        }
        let len = u32::from_le_bytes(bytes[at..at + 4].try_into().ok()?) as usize;
        at += 4;
        if at + len > bytes.len() {
            return None;
        }
        fields.push(bytes[at..at + len].to_vec());
        at += len;
    }
    Some(fields)
}

fn write_frame(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_le_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn text(field: &[u8]) -> Option<&str> {
    core::str::from_utf8(field).ok()
}

fn i64_field(field: &[u8]) -> Option<i64> {
    Some(i64::from_le_bytes(field.try_into().ok()?))
}

fn hash_alg(field: &[u8]) -> Option<HashAlgorithm> {
    match field {
        [0] => Some(HashAlgorithm::Sha256),
        [1] => Some(HashAlgorithm::Sha384),
        [2] => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

fn hash_alg_code(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha256 => 0,
        HashAlgorithm::Sha384 => 1,
        HashAlgorithm::Sha512 => 2,
    }
}

fn pins(field: &[u8]) -> Vec<String> {
    match text(field) {
        Some(s) if !s.is_empty() => s.split('\n').map(String::from).collect(),
        _ => Vec::new(),
    }
}

// ------------------------------------------------------------------ ops

struct AcceptAllReplay;
impl ReplayCache for AcceptAllReplay {
    fn insert_if_absent(&mut self, _jkt: &str, _jti: &str, _iat: i64) -> bool {
        // Replay recording is the host's job (db/0295 unique
        // constraint); the engine proves signature + binding and
        // returns the jti to consume. TS must record before acting.
        true
    }
}

fn dpop_error_code(e: DpopError) -> i32 {
    match e {
        DpopError::Malformed => -11,
        DpopError::SignatureInvalid => -12,
        DpopError::MethodMismatch => -13,
        DpopError::UrlMismatch => -14,
        DpopError::Stale => -15,
        DpopError::AthMismatch => -16,
        DpopError::Replay => -17,
    }
}

fn envelope_error_code(e: EnvelopeError) -> i32 {
    match e {
        EnvelopeError::Invalid => E_INVALID,
        EnvelopeError::HolderNotAllowed => -21,
        EnvelopeError::PlaintextTooLarge => -22,
        EnvelopeError::ContextInvalid => -23,
        EnvelopeError::PublicKeyInvalid => -24,
    }
}

fn dispatch(op: u32, f: &Fields) -> Result<Fields, (i32, Option<String>)> {
    let args = |n: usize| -> Result<(), (i32, Option<String>)> {
        if f.len() == n {
            Ok(())
        } else {
            Err((E_ARGS, None))
        }
    };
    let bad = |code: i32| -> (i32, Option<String>) { (code, None) };
    match op {
        // 1 dpop_verify [proof, method, urls(\n), now i64, token_flag+token]
        //   -> [public_key, jkt, jti, iat i64]
        1 => {
            args(5)?;
            let proof = text(&f[0]).ok_or(bad(-11))?;
            let method = text(&f[1]).ok_or(bad(E_ARGS))?;
            let urls_text = text(&f[2]).ok_or(bad(E_ARGS))?;
            let urls: Vec<&str> = urls_text.split('\n').collect();
            let now = i64_field(&f[3]).ok_or(bad(E_ARGS))?;
            let token = if f[4].first() == Some(&1) {
                Some(text(&f[4][1..]).ok_or(bad(E_ARGS))?)
            } else if f[4].first() == Some(&0) {
                None
            } else {
                return Err(bad(E_ARGS));
            };
            let parsed = parse_dpop_proof(proof).map_err(|e| bad(dpop_error_code(e)))?;
            let public_key = parsed.public_key;
            let verified = parsed
                .verify_ed25519()
                .map_err(|e| bad(dpop_error_code(e)))?;
            let consumed =
                consume_verified(verified, method, &urls, now, token, &mut AcceptAllReplay)
                    .map_err(|e| bad(dpop_error_code(e)))?;
            Ok(alloc::vec![
                public_key.to_vec(),
                consumed.bound_jkt().as_bytes().to_vec(),
                consumed.jti().as_bytes().to_vec(),
                consumed.iat().to_le_bytes().to_vec(),
            ])
        }
        // 2 dpop_create [seed, method, url, now i64, token_flag+token, jti]
        //   -> [proof]
        2 => {
            args(6)?;
            let seed: [u8; 32] = f[0].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
            let token = if f[4].first() == Some(&1) {
                Some(text(&f[4][1..]).ok_or(bad(E_ARGS))?)
            } else {
                None
            };
            let proof = dpop_create_proof(
                &seed,
                text(&f[1]).ok_or(bad(E_ARGS))?,
                text(&f[2]).ok_or(bad(E_ARGS))?,
                i64_field(&f[3]).ok_or(bad(E_ARGS))?,
                token,
                text(&f[5]).ok_or(bad(E_ARGS))?,
            )
            .ok_or(bad(E_INVALID))?;
            Ok(alloc::vec![proof.into_bytes()])
        }
        // 3 token_hash [token] -> [stored base64 sha256]
        3 => {
            args(1)?;
            Ok(alloc::vec![hash_token(&f[0]).into_bytes()])
        }
        // 4 session_token_stored [presented] -> [stored form]
        4 => {
            args(1)?;
            let presented = text(&f[0]).ok_or(bad(E_ARGS))?;
            Ok(alloc::vec![stored_session_token(presented).into_bytes()])
        }
        // 5 session_token_hash [raw] -> [stored form] (always hashes)
        5 => {
            args(1)?;
            Ok(alloc::vec![hash_session_token(&f[0]).into_bytes()])
        }
        // 6 token_mint [entropy] -> [token]
        6 => {
            args(1)?;
            let token = mint_opaque_token(f[0].clone()).map_err(|_| bad(E_ARGS))?;
            Ok(alloc::vec![token.expose().to_vec()])
        }
        // 7 session_token_mint [entropy] -> [token]
        7 => {
            args(1)?;
            let (token, _consumed) = mint_session_token(&f[0]).map_err(|_| bad(E_ARGS))?;
            Ok(alloc::vec![token.expose().to_vec()])
        }
        // 8 prf_guest [credential_id, method(0 prf|1 sig), ikm, sig_b?]
        //   -> [scope, master_seed, sk_guest, storage_key]
        8 => {
            if f.len() != 3 && f.len() != 4 {
                return Err(bad(E_ARGS));
            }
            let cred = text(&f[0]).ok_or(bad(E_ARGS))?;
            let secrets = match f[1].as_slice() {
                [0] => derive_guest_secrets_prf(cred, &f[2]),
                [1] if f.len() == 4 => derive_guest_secrets_signature(cred, &f[2], &f[3]),
                _ => return Err(bad(E_ARGS)),
            }
            .map_err(|e| {
                bad(match e {
                    PrfKdfError::Input => -31,
                    PrfKdfError::NoStableSecret => -32,
                })
            })?;
            Ok(alloc::vec![
                secrets.scope.into_bytes(),
                secrets.master_seed.expose().to_vec(),
                secrets.sk_guest.expose().to_vec(),
                secrets.storage_key.expose().to_vec(),
            ])
        }
        // 9 guest_scope [credential_id] -> [scope]
        9 => {
            args(1)?;
            let scope = guest_scope(text(&f[0]).ok_or(bad(E_ARGS))?).map_err(|_| bad(-31))?;
            Ok(alloc::vec![scope.into_bytes()])
        }
        // 10 factor_seed [factor_label, secret, member_id] -> [seed]
        10 => {
            args(3)?;
            let factor = match text(&f[0]) {
                Some("device_prf") => RecoveryFactor::DevicePrf,
                Some("paper_guardian") => RecoveryFactor::PaperGuardian,
                Some("server_guardian") => RecoveryFactor::ServerGuardian,
                Some("nfc_card") => RecoveryFactor::NfcCard,
                _ => return Err(bad(E_ARGS)),
            };
            let seed = factor_seed(factor, &f[1], text(&f[2]).ok_or(bad(E_ARGS))?)
                .map_err(|_| bad(-31))?;
            Ok(alloc::vec![seed.expose().to_vec()])
        }
        // 11 rve1_keygen [seed] -> [public_key, kid]
        11 => {
            args(1)?;
            let seed: [u8; 32] = f[0].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
            let pk = rve1_public_key(&seed);
            let kid = key_id(&pk);
            Ok(alloc::vec![pk, kid.to_vec()])
        }
        // 12 rve1_seal [kind, holder, pk, plaintext, context, nonce, entropy]
        //    -> [envelope]
        12 => {
            args(7)?;
            let kind =
                EnvelopeKind::from_code(*f[0].first().ok_or(bad(E_ARGS))?).ok_or(bad(-21))?;
            let holder = KeyHolder::from_code(*f[1].first().ok_or(bad(E_ARGS))?).ok_or(bad(-21))?;
            if kind.holder() != holder {
                return Err(bad(-21));
            }
            let nonce: [u8; 24] = f[5].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
            let entropy: [u8; 64] = f[6].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
            let envelope = seal_envelope(
                &Rve1Primitive,
                kind,
                &f[2],
                &f[3],
                text(&f[4]).ok_or(bad(-23))?,
                nonce,
                &entropy,
            )
            .map_err(|e| bad(envelope_error_code(e)))?;
            Ok(alloc::vec![envelope])
        }
        // 13 rve1_open [kind, holder, envelope, secret, context] -> [plaintext]
        13 => {
            args(5)?;
            let kind =
                EnvelopeKind::from_code(*f[0].first().ok_or(bad(E_ARGS))?).ok_or(bad(-21))?;
            let holder = KeyHolder::from_code(*f[1].first().ok_or(bad(E_ARGS))?).ok_or(bad(-21))?;
            if kind.holder() != holder {
                return Err(bad(-21));
            }
            let plaintext = open_envelope(
                &Rve1Primitive,
                &f[2],
                kind,
                &f[3],
                text(&f[4]).ok_or(bad(-23))?,
            )
            .map_err(|e| bad(envelope_error_code(e)))?;
            Ok(alloc::vec![plaintext.expose().to_vec()])
        }
        // 14 rve1_key_id [pk] -> [kid]; 15 rve1_envelope_key_id [env] -> [kid]
        14 => {
            args(1)?;
            Ok(alloc::vec![key_id(&f[0]).to_vec()])
        }
        15 => {
            args(1)?;
            let kid = envelope_key_id(&f[0]).map_err(|e| bad(envelope_error_code(e)))?;
            Ok(alloc::vec![kid.to_vec()])
        }
        // 16 aead_seal / 17 aead_open [alg, key, nonce, aad, data] -> [body|pt]
        //    alg 0 xchacha20poly1305, 1 aes-256-gcm, 2 aes-256-gcm-siv
        16 | 17 => {
            args(5)?;
            let key: [u8; 32] = f[1].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
            let seal = op == 16;
            let out = match f[0].as_slice() {
                [0] => {
                    let nonce: [u8; 24] = f[2].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
                    if seal {
                        xchacha_seal(&key, &nonce, &f[3], &f[4])
                    } else {
                        xchacha_open(&key, &nonce, &f[3], &f[4])
                            .map_err(|_| bad(E_INVALID))?
                            .expose()
                            .to_vec()
                    }
                }
                [1] => {
                    let nonce: [u8; 12] = f[2].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
                    if seal {
                        aes256_gcm_seal(&key, &nonce, &f[3], &f[4])
                    } else {
                        aes256_gcm_open(&key, &nonce, &f[3], &f[4])
                            .map_err(|_| bad(E_INVALID))?
                            .expose()
                            .to_vec()
                    }
                }
                [2] => {
                    let nonce: [u8; 12] = f[2].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
                    if seal {
                        aes256_gcm_siv_seal(&key, &nonce, &f[3], &f[4])
                    } else {
                        aes256_gcm_siv_open(&key, &nonce, &f[3], &f[4])
                            .map_err(|_| bad(E_INVALID))?
                            .expose()
                            .to_vec()
                    }
                }
                _ => return Err(bad(E_ARGS)),
            };
            Ok(alloc::vec![out])
        }
        // 18 hash [alg, data, out_len u32?] -> [digest]
        //    0 sha256 1 sha384 2 sha512 3 sha3-256 4 sha3-512 5 shake256
        18 => {
            if f.len() != 2 && f.len() != 3 {
                return Err(bad(E_ARGS));
            }
            let out = match f[0].as_slice() {
                [0] => sha256(&f[1]).to_vec(),
                [1] => sha384(&f[1]).to_vec(),
                [2] => sha512(&f[1]).to_vec(),
                [3] => sha3_256(&f[1]).to_vec(),
                [4] => sha3_512(&f[1]).to_vec(),
                [5] => {
                    let len = f
                        .get(2)
                        .and_then(|b| b.as_slice().try_into().ok())
                        .map(u32::from_le_bytes)
                        .unwrap_or(32) as usize;
                    if len > 4096 {
                        return Err(bad(E_TOO_LARGE));
                    }
                    shake256(&f[1], len)
                }
                _ => return Err(bad(E_ARGS)),
            };
            Ok(alloc::vec![out])
        }
        // 19 hkdf_sha256 [ikm, salt, info, len u32] -> [okm]
        19 => {
            args(4)?;
            let len =
                u32::from_le_bytes(f[3].as_slice().try_into().map_err(|_| bad(E_ARGS))?) as usize;
            let okm = hkdf_sha256(&f[0], &f[1], &f[2], len).ok_or(bad(E_ARGS))?;
            Ok(alloc::vec![okm.expose().to_vec()])
        }
        // 20 sig [alg, mode, key, message, extra] -> [out]
        //    alg 0 ed25519 1 ml-dsa-65 2 p256; mode 0 sign 1 verify
        //    2 public-key. extra: mldsa entropy / p256 digest flag.
        20 => {
            args(5)?;
            let out = match (f[0].as_slice(), f[1].as_slice()) {
                ([0], [0]) => {
                    let seed: [u8; 32] = f[2].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
                    ed25519_sign(&seed, &f[3]).to_vec()
                }
                ([0], [1]) => alloc::vec![ed25519_verify_strict(&f[2], &f[3], &f[4]) as u8],
                ([0], [2]) => {
                    let seed: [u8; 32] = f[2].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
                    ed25519_public_key(&seed).to_vec()
                }
                ([1], [0]) => {
                    let seed: [u8; 32] = f[2].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
                    let entropy: [u8; 32] = f[4].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
                    mldsa65_sign(&seed, &entropy, &f[3]).ok_or(bad(E_INVALID))?
                }
                ([1], [1]) => alloc::vec![mldsa65_verify(&f[2], &f[3], &f[4]) as u8],
                ([1], [2]) => {
                    let seed: [u8; 32] = f[2].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
                    mldsa65_public_key(&seed)
                }
                ([2], [0]) => {
                    let secret: [u8; 32] = f[2].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
                    p256_sign_sha256_der(&secret, &f[3]).ok_or(bad(E_INVALID))?
                }
                ([2], [1]) => {
                    // extra[0]=1: message field is a precomputed digest,
                    // signature in a 6th... kept simple: verify sha256.
                    alloc::vec![p256_verify_sha256(&f[2], &f[3], &f[4]) as u8]
                }
                ([2], [2]) => {
                    let secret: [u8; 32] = f[2].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
                    p256_public_key(&secret).ok_or(bad(E_INVALID))?
                }
                ([2], [3]) => {
                    // verify-digest: [alg, 3, pk, digest, der_sig]
                    alloc::vec![p256_verify_digest(&f[2], &f[3], &f[4]) as u8]
                }
                _ => return Err(bad(E_ARGS)),
            };
            Ok(alloc::vec![out])
        }
        // 21 pades_sign [hash_alg, digest, signing_time, ed_seed,
        //    mldsa_seed, mldsa_entropy]
        //    -> [ed_sig, mldsa_sig, ed_sig_digest, mldsa_sig_digest]
        21 => {
            args(6)?;
            let alg = hash_alg(&f[0]).ok_or(bad(E_ARGS))?;
            let ed_seed: [u8; 32] = f[3].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
            let pq_seed: [u8; 32] = f[4].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
            let entropy: [u8; 32] = f[5].as_slice().try_into().map_err(|_| bad(E_ARGS))?;
            let (ed_sig, pq_sig) = hybrid_sign(
                alg,
                &f[1],
                i64_field(&f[2]).ok_or(bad(E_ARGS))?,
                &ed_seed,
                &pq_seed,
                &entropy,
            )
            .map_err(|e: PadesError| {
                (
                    pades_code(e.code),
                    Some(format!("{}:{}", e.code, e.message)),
                )
            })?;
            Ok(alloc::vec![
                alg.digest(&ed_sig),
                alg.digest(&pq_sig),
                ed_sig,
                pq_sig,
            ])
        }
        // 22 pades_assemble [hash_alg, digest, signing_time, ed_cert,
        //    ed_sig, ed_token, pq_cert, pq_sig, pq_token] -> [cms]
        22 => {
            args(9)?;
            let alg = hash_alg(&f[0]).ok_or(bad(E_ARGS))?;
            let cms = assemble_hybrid_pades_cms(
                alg,
                &f[1],
                i64_field(&f[2]).ok_or(bad(E_ARGS))?,
                &f[3],
                &f[4],
                &f[5],
                &f[6],
                &f[7],
                &f[8],
            )
            .map_err(|e: PadesError| {
                (
                    pades_code(e.code),
                    Some(format!("{}:{}", e.code, e.message)),
                )
            })?;
            Ok(alloc::vec![cms])
        }
        // 23 pades_verify [cms, hash_alg, digest, signer_pins, tsa_pins, now]
        //    -> per signer 11 fields:
        //    [alg, spki, signing_time, gen_time, serial_hex, policy,
        //     nonce, tsa_spki, sig_alg_oid, token_digest, hash_alg]
        23 => {
            args(6)?;
            let alg = hash_alg(&f[1]).ok_or(bad(E_ARGS))?;
            let signers = verify_hybrid_pades_cms(
                &f[0],
                alg,
                &f[2],
                &pins(&f[3]),
                &pins(&f[4]),
                i64_field(&f[5]).ok_or(bad(E_ARGS))?,
            )
            .map_err(|e: PadesError| {
                (
                    pades_code(e.code),
                    Some(format!("{}:{}", e.code, e.message)),
                )
            })?;
            let mut out = Vec::new();
            for signer in signers {
                let ts = signer.signature_timestamp;
                out.push(signer.algorithm.as_bytes().to_vec());
                out.push(signer.spki_sha256.into_bytes());
                out.push(signer.signing_time.to_le_bytes().to_vec());
                out.push(ts.gen_time.to_le_bytes().to_vec());
                out.push(ts.serial_hex.into_bytes());
                out.push(ts.policy_oid.into_bytes());
                out.push(ts.nonce.unwrap_or_default().into_bytes());
                out.push(ts.tsa_spki_sha256.into_bytes());
                out.push(ts.signature_algorithm_oid.into_bytes());
                out.push(ts.digest);
                out.push(alloc::vec![hash_alg_code(ts.hash_algorithm)]);
            }
            Ok(out)
        }
        // 24 timestamp_verify [token, hash_alg, digest, tsa_pins, now,
        //    max_future i64, policy, nonce_decimal]
        //    -> [gen_time, serial_hex, policy, nonce, hash_alg, digest,
        //        tsa_spki, sig_alg_oid]
        24 => {
            args(8)?;
            let alg = hash_alg(&f[1]).ok_or(bad(E_ARGS))?;
            let policy = text(&f[6]).filter(|s| !s.is_empty());
            let nonce = text(&f[7])
                .filter(|s| !s.is_empty())
                .map(|s| s.parse::<u128>())
                .transpose()
                .map_err(|_| bad(E_ARGS))?;
            let ts = verify_timestamp_token(
                &f[0],
                alg,
                &f[2],
                &pins(&f[3]),
                i64_field(&f[4]).ok_or(bad(E_ARGS))?,
                i64_field(&f[5]).ok_or(bad(E_ARGS))?,
                policy,
                nonce,
            )
            .map_err(|e: PadesError| {
                (
                    pades_code(e.code),
                    Some(format!("{}:{}", e.code, e.message)),
                )
            })?;
            Ok(alloc::vec![
                ts.gen_time.to_le_bytes().to_vec(),
                ts.serial_hex.into_bytes(),
                ts.policy_oid.into_bytes(),
                ts.nonce.unwrap_or_default().into_bytes(),
                alloc::vec![hash_alg_code(ts.hash_algorithm)],
                ts.digest,
                ts.tsa_spki_sha256.into_bytes(),
                ts.signature_algorithm_oid.into_bytes(),
            ])
        }
        // 25 base64url [data] -> [text] (wire codec, strict encoder)
        25 => {
            args(1)?;
            Ok(alloc::vec![base64url_encode(&f[0]).into_bytes()])
        }
        // 26 dpop_normalize_htu [url] -> [normalized] / E_INVALID
        26 => {
            args(1)?;
            let normalized =
                normalize_htu(text(&f[0]).ok_or(bad(E_ARGS))?).ok_or(bad(E_INVALID))?;
            Ok(alloc::vec![normalized.into_bytes()])
        }
        // 27 dpop_thumbprint [x_b64u] -> [jkt]
        27 => {
            args(1)?;
            Ok(alloc::vec![
                jwk_thumbprint(text(&f[0]).ok_or(bad(E_ARGS))?).into_bytes()
            ])
        }
        // 28 dpop_ath [token] -> [ath]
        28 => {
            args(1)?;
            Ok(alloc::vec![access_token_hash(
                text(&f[0]).ok_or(bad(E_ARGS))?
            )
            .into_bytes()])
        }
        _ => Err(bad(E_ARGS)),
    }
}

fn pades_code(code: &str) -> i32 {
    // Stable ABI codes; TS maps back to the EvidenceError code via
    // the message field prefix `code:message` written on error.
    match code {
        "bad-imprint" => -41,
        "bad-cms" => -42,
        "downgrade" => -43,
        "untrusted-signer" => -44,
        "bad-cert" => -45,
        "bad-signature" => -46,
        "bad-time" => -47,
        "bad-token" => -48,
        "untrusted-tsa" => -49,
        "bad-policy" => -50,
        "bad-nonce" => -51,
        _ => E_INVALID,
    }
}

// ------------------------------------------------------------------ exports

/// ABI version 1: framed rout_crypto_call.
#[no_mangle]
pub extern "C" fn rout_crypto_abi_version() -> u32 {
    1
}

/// First byte after stack/static data; host scratch starts here.
#[no_mangle]
pub extern "C" fn rout_crypto_heap_base() -> usize {
    heap_base()
}

/// Scratch size the host may use above heap base.
#[no_mangle]
pub extern "C" fn rout_crypto_scratch() -> usize {
    SCRATCH
}

/// One operation. Input/output frames live in host scratch.
#[no_mangle]
pub unsafe extern "C" fn rout_crypto_call(
    op: u32,
    in_ptr: usize,
    in_len: usize,
    out_ptr: usize,
    out_cap: usize,
    out_len_ptr: usize,
) -> i32 {
    let base = heap_base();
    let region_ok = |ptr: usize, len: usize| {
        ptr >= base
            && ptr
                .checked_add(len)
                .map(|end| end <= base + SCRATCH && end <= mem_bytes())
                .unwrap_or(false)
    };
    if !region_ok(in_ptr, in_len) || !region_ok(out_ptr, out_cap) || !region_ok(out_len_ptr, 4) {
        return E_ARGS;
    }
    let input = slice::from_raw_parts(in_ptr as *const u8, in_len);
    let Some(fields) = parse_frame(input) else {
        return E_ARGS;
    };
    let (code, out_fields) = match dispatch(op, &fields) {
        Ok(out) => (OK, out),
        Err((code, message)) => (
            code,
            match message {
                Some(m) => alloc::vec![m.into_bytes()],
                None => Vec::new(),
            },
        ),
    };
    let refs: Vec<&[u8]> = out_fields.iter().map(|f| f.as_slice()).collect();
    let frame = write_frame(&refs);
    if frame.len() > out_cap {
        return E_TOO_LARGE;
    }
    let out = slice::from_raw_parts_mut(out_ptr as *mut u8, frame.len());
    out.copy_from_slice(&frame);
    let len_out = slice::from_raw_parts_mut(out_len_ptr as *mut u8, 4);
    len_out.copy_from_slice(&(frame.len() as u32).to_le_bytes());
    code
}
