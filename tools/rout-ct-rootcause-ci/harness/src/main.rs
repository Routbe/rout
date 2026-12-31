//! Track2 ctgrind root-cause harness (ROUT / Delplanche).
//!
//! Draft #391 flagged, under Valgrind memcheck undefined-value
//! tracking (ctgrind method, VALGRIND_MAKE_MEM_UNDEFINED):
//!   - XChaCha20-Poly1305 seal+open: 1 error / 2 flagged lines
//!   - ML-DSA-65 keygen+sign (fips204 0.4.6): 31110 errors /
//!     120 flagged lines (ratchet 132)
//! but its gate suppressed the stack traces, so neither flag was
//! isolated to an instruction/function. This harness splits each
//! flagged path into the smallest taintable units, A/Bs fips204
//! 0.4.6 against 0.5.2 in one binary, and lets CI print the
//! unique memcheck stacks per unit (scripts/parse_vg.py).
//!
//! Taint model (declassify only public outputs / verdict bits):
//!   aead-seal          tainted key, encrypt only; sealed bytes
//!                      are public output, declassified.
//!   aead-open          sealed bytes made untainted, then key
//!                      tainted, decrypt only. Any flag here is
//!                      inside open (Poly1305 verify verdict).
//!   aead-open-tampered same, tag flipped: reject path.
//!   aead-original      exact #391 shape (seal+open, one key).
//!   mldsa{046,052}-original  exact #391 shape: tainted seed ->
//!                      keygen+sign. Over-taints rho (public, in
//!                      pk) exactly as #391 did.
//!   mldsa{046,052}-keygen    tainted seed -> keygen only.
//!   mldsa{046,052}-deser     untainted keygen, serialize sk,
//!                      taint only secret sk ranges
//!                      (K = bytes 32..64, s1/s2/t0 = 128..;
//!                      rho 0..32 and tr 64..128 are public),
//!                      deserialize only.
//!   mldsa{046,052}-sign      same taint, deserialize + sign.
//!                      This is the online signing path.
//!   equiv              native: 0.4.6 vs 0.5.2 pk/sk/sig must be
//!                      byte-identical for fixed seeds/messages
//!                      and cross-verify (fix changes no output).
//!   canary             deliberately leaky; memcheck MUST flag.
//!
//! All keys are fixed TEST bytes. Nothing here is production key
//! material, nothing is wired into rout.be, gen59 stays frozen.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

// ---- Valgrind client requests (memcheck.h / valgrind.h) ----
#[cfg(target_arch = "x86_64")]
fn client_request(request: usize, arg1: usize, arg2: usize) -> usize {
    let block: [usize; 6] = [request, arg1, arg2, 0, 0, 0];
    let mut ret: usize = 0;
    unsafe {
        core::arch::asm!(
            "rolq $3, %rdi",
            "rolq $13, %rdi",
            "rolq $61, %rdi",
            "rolq $51, %rdi",
            "xchgq %rbx, %rbx",
            in("rax") block.as_ptr(),
            inlateout("rdx") ret,
            lateout("rdi") _,
            options(nostack, att_syntax),
        );
    }
    ret
}

#[cfg(not(target_arch = "x86_64"))]
fn client_request(_request: usize, _arg1: usize, _arg2: usize) -> usize {
    0
}

fn running_on_valgrind() -> usize {
    client_request(0x1001, 0, 0)
}

fn make_undefined(bytes: &[u8]) {
    client_request(0x4d43_0001, bytes.as_ptr() as usize, bytes.len());
}

fn make_defined(bytes: &[u8]) {
    client_request(0x4d43_0002, bytes.as_ptr() as usize, bytes.len());
}

/// Declassify one verdict byte, print it, return it as bool.
fn verdict(name: &str, ok: bool) -> bool {
    let mut byte = [u8::from(ok)];
    make_defined(&byte);
    let v = byte[0] == 1;
    println!("ct {name} verdict={}", if v { "accept" } else { "reject" });
    byte.zeroize();
    v
}

const MSG: &[u8] = b"rout-track2b-test-message";
const PT: &[u8] = b"rout-ct-harness-test-plaintext";

fn aead_seal(len: usize) -> bool {
    let plaintext = vec![0x5au8; len];
    let mut key_bytes = [0xabu8; 32];
    make_undefined(&key_bytes);
    let key = Key::try_from(&key_bytes[..]).expect("32-byte key");
    let cipher = XChaCha20Poly1305::new(&key);
    let nonce = XNonce::try_from(&[0x01u8; 24][..]).expect("24-byte XNonce");
    let sealed = cipher.encrypt(&nonce, plaintext.as_slice()).expect("seal");
    // Ciphertext+tag are the public output of sealing.
    make_defined(&sealed);
    let public_cipher = XChaCha20Poly1305::new(&Key::try_from(&[0xabu8; 32][..]).unwrap());
    let expected = public_cipher
        .encrypt(&nonce, plaintext.as_slice())
        .expect("seal public");
    let ok = sealed.ct_eq(&expected).unwrap_u8() == 1;
    key_bytes.zeroize();
    verdict(&format!("aead_seal_{len}"), ok)
}

fn aead_open(tampered: bool) -> bool {
    // Seal untainted first: the only taint entering open is the key.
    let nonce = XNonce::try_from(&[0x01u8; 24][..]).expect("24-byte XNonce");
    let public_cipher = XChaCha20Poly1305::new(&Key::try_from(&[0xabu8; 32][..]).unwrap());
    let mut sealed = public_cipher.encrypt(&nonce, PT).expect("seal public");
    if tampered {
        let n = sealed.len();
        sealed[n - 1] ^= 1;
    }
    let mut key_bytes = [0xabu8; 32];
    make_undefined(&key_bytes);
    let key = Key::try_from(&key_bytes[..]).expect("32-byte key");
    let cipher = XChaCha20Poly1305::new(&key);
    let opened = cipher.decrypt(&nonce, sealed.as_slice());
    // The accept/reject bit is the API's public verdict; the
    // plaintext of an accepted open is the caller's output.
    let ok = match &opened {
        Ok(pt) => {
            make_defined(pt);
            pt.ct_eq(PT).unwrap_u8() == 1
        }
        Err(_) => tampered,
    };
    key_bytes.zeroize();
    verdict(if tampered { "aead_open_tampered" } else { "aead_open" }, ok)
}

fn aead_original() -> bool {
    // Exact Draft #391 shape.
    let mut key_bytes = [0xabu8; 32];
    make_undefined(&key_bytes);
    let key = Key::try_from(&key_bytes[..]).expect("32-byte key");
    let cipher = XChaCha20Poly1305::new(&key);
    let nonce = XNonce::try_from(&[0x01u8; 24][..]).expect("24-byte XNonce");
    let sealed = cipher.encrypt(&nonce, PT).expect("seal");
    make_defined(&sealed);
    let opened = cipher.decrypt(&nonce, sealed.as_slice()).expect("open");
    let ok = opened.ct_eq(PT).unwrap_u8() == 1;
    key_bytes.zeroize();
    verdict("aead_original", ok)
}

macro_rules! mldsa_modes {
    ($krate:ident, $tag:literal) => {{
        use $krate::traits::{KeyGen, SerDes, Signer, Verifier};
        // Returns (original, keygen, deser, sign) closures as fns
        // via a tuple of bools selected by `which`.
        fn run(which: &str) -> bool {
            match which {
                "original" => {
                    let mut seed = [0x24u8; 32];
                    make_undefined(&seed);
                    let (pk, sk) = $krate::ml_dsa_65::KG::keygen_from_seed(&seed);
                    let mut sig = sk
                        .try_sign_with_seed(&[0u8; 32], MSG, &[])
                        .expect("sign");
                    make_defined(&sig);
                    let ok = pk.verify(MSG, &sig, &[]);
                    sig.zeroize();
                    seed.zeroize();
                    verdict(concat!("mldsa", $tag, "_original"), ok)
                }
                "keygen" => {
                    let mut seed = [0x24u8; 32];
                    make_undefined(&seed);
                    let (pk, _sk) = $krate::ml_dsa_65::KG::keygen_from_seed(&seed);
                    let mut pk_bytes = pk.into_bytes();
                    // Public key is public output.
                    make_defined(&pk_bytes);
                    let (public_pk, _) =
                        $krate::ml_dsa_65::KG::keygen_from_seed(&[0x24u8; 32]);
                    let ok = pk_bytes.ct_eq(&public_pk.into_bytes()).unwrap_u8() == 1;
                    pk_bytes.zeroize();
                    seed.zeroize();
                    verdict(concat!("mldsa", $tag, "_keygen"), ok)
                }
                "deser" | "sign" => {
                    let (pk, sk) = $krate::ml_dsa_65::KG::keygen_from_seed(&[0x24u8; 32]);
                    let mut sk_bytes = sk.into_bytes();
                    // sk = rho(0..32, public) || K(32..64, secret)
                    //      || tr(64..128, public hash of pk)
                    //      || s1/s2/t0(128.., secret)
                    make_undefined(&sk_bytes[32..64]);
                    make_undefined(&sk_bytes[128..]);
                    let sk2 = $krate::ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes)
                        .expect("deserialize TEST sk");
                    sk_bytes.zeroize();
                    if which == "deser" {
                        return verdict(concat!("mldsa", $tag, "_deser"), true);
                    }
                    let mut sig = sk2
                        .try_sign_with_seed(&[0u8; 32], MSG, &[])
                        .expect("sign");
                    make_defined(&sig);
                    let ok = pk.verify(MSG, &sig, &[]);
                    sig.zeroize();
                    verdict(concat!("mldsa", $tag, "_sign"), ok)
                }
                _ => unreachable!(),
            }
        }
        run
    }};
}

fn equiv() -> bool {
    use fips204::traits::{KeyGen as KgNew, SerDes as SdNew, Signer as SgNew, Verifier as VfNew};
    use fips204_old::traits::{
        KeyGen as KgOld, SerDes as SdOld, Signer as SgOld, Verifier as VfOld,
    };
    let mut all = true;
    for seed_byte in [0x00u8, 0x24, 0x5a, 0xff] {
        for msg in [MSG, b"rout-ct-rootcause-equiv-2".as_slice()] {
            let (pk_old, sk_old) =
                fips204_old::ml_dsa_65::KG::keygen_from_seed(&[seed_byte; 32]);
            let (pk_new, sk_new) = fips204::ml_dsa_65::KG::keygen_from_seed(&[seed_byte; 32]);
            let sig_old = sk_old.try_sign_with_seed(&[0u8; 32], msg, &[]).unwrap();
            let sig_new = sk_new.try_sign_with_seed(&[0u8; 32], msg, &[]).unwrap();
            let pk_eq = pk_old.into_bytes() == pk_new.into_bytes();
            let sk_eq = sk_old.into_bytes() == sk_new.into_bytes();
            let sig_eq = sig_old == sig_new;
            // Cross-verify: old sig under new pk and vice versa.
            let (pk_old2, _) = fips204_old::ml_dsa_65::KG::keygen_from_seed(&[seed_byte; 32]);
            let (pk_new2, _) = fips204::ml_dsa_65::KG::keygen_from_seed(&[seed_byte; 32]);
            let cross = pk_new2.verify(msg, &sig_old, &[]) && pk_old2.verify(msg, &sig_new, &[]);
            println!(
                "equiv seed={seed_byte:#04x} msg_len={} pk_eq={pk_eq} sk_eq={sk_eq} sig_eq={sig_eq} cross_verify={cross}",
                msg.len()
            );
            all &= pk_eq && sk_eq && sig_eq && cross;
        }
    }
    println!("equiv {}", if all { "PASS" } else { "FAIL" });
    all
}

/// fips204 helpers::is_in_range as in 0.4.6/0.5.2 (deser path):
/// `.all()` branches per secret coefficient. For a valid key the
/// outcome is constant-true, but ctgrind flags every branch.
fn is_in_range_old(w: &[i32; 256], lo: i32, hi: i32) -> bool {
    w.iter().all(|&e| (e >= -lo) && (e <= hi))
}

/// Branchless replacement (same fold shape fips204 0.5.2 already
/// uses for its s1/s2 range check in encodings.rs): the sign bit
/// of the OR is set iff some coefficient is out of range.
/// Wrapping arithmetic avoids overflow-check branches.
fn is_in_range_fixed(w: &[i32; 256], lo: i32, hi: i32) -> bool {
    let mut acc = 0i32;
    for &e in w {
        acc |= e.wrapping_add(lo) | hi.wrapping_sub(e);
    }
    acc >= 0
}

fn range_mode(fixed: bool) -> bool {
    // s1/s2-shaped coefficients in [-4, 4], tainted as in deser.
    let mut coeffs = [0i32; 256];
    for (i, c) in coeffs.iter_mut().enumerate() {
        *c = (i % 9) as i32 - 4;
    }
    let bytes = unsafe {
        core::slice::from_raw_parts(coeffs.as_ptr() as *const u8, 256 * 4)
    };
    make_undefined(bytes);
    let ok = if fixed {
        is_in_range_fixed(&coeffs, 4, 4)
    } else {
        is_in_range_old(&coeffs, 4, 4)
    };
    verdict(if fixed { "range_fixed" } else { "range_old" }, ok)
}

fn range_equiv() -> bool {
    let mut all = true;
    for fill in [-5i32, -4, 0, 4, 5] {
        let w = [fill; 256];
        all &= is_in_range_old(&w, 4, 4) == is_in_range_fixed(&w, 4, 4);
    }
    let mut w = [0i32; 256];
    w[255] = 5;
    all &= !is_in_range_fixed(&w, 4, 4) && !is_in_range_old(&w, 4, 4);
    w[255] = -5;
    all &= !is_in_range_fixed(&w, 4, 4) && !is_in_range_old(&w, 4, 4);
    println!("range_equiv {}", if all { "PASS" } else { "FAIL" });
    all
}

fn canary() -> bool {
    let mut secret = [0x07u8; 32];
    make_undefined(&secret);
    let table: [u8; 256] = core::array::from_fn(|i| i as u8);
    let idx = secret[0] as usize;
    let mut acc = 0u8;
    if secret[1] & 1 == 1 {
        acc ^= table[idx];
    } else {
        acc ^= table[idx ^ 0xff];
    }
    let out = [acc];
    make_defined(&out);
    println!("leaky-canary acc={}", out[0]);
    secret.zeroize();
    true
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "native".to_string());
    println!(
        "rout-ct-rootcause-harness mode={mode} running_on_valgrind={}",
        running_on_valgrind()
    );
    let mldsa046 = mldsa_modes!(fips204_old, "046");
    let mldsa052 = mldsa_modes!(fips204, "052");
    let ok = match mode.as_str() {
        "native" => {
            aead_seal(30)
                && aead_seal(1024)
                && aead_open(false)
                && aead_open(true)
                && aead_original()
                && mldsa046("original")
                && mldsa052("original")
                && mldsa046("sign")
                && mldsa052("sign")
                && equiv()
                && range_equiv()
        }
        "canary" => canary(),
        "range-old" => range_mode(false),
        "range-fixed" => range_mode(true),
        "equiv" => equiv(),
        "aead-seal" => aead_seal(30),
        "aead-seal-1k" => aead_seal(1024),
        "aead-open" => aead_open(false),
        "aead-open-tampered" => aead_open(true),
        "aead-original" => aead_original(),
        "mldsa046-original" => mldsa046("original"),
        "mldsa046-keygen" => mldsa046("keygen"),
        "mldsa046-deser" => mldsa046("deser"),
        "mldsa046-sign" => mldsa046("sign"),
        "mldsa052-original" => mldsa052("original"),
        "mldsa052-keygen" => mldsa052("keygen"),
        "mldsa052-deser" => mldsa052("deser"),
        "mldsa052-sign" => mldsa052("sign"),
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    };
    println!("mode={mode} {}", if ok { "PASS" } else { "FAIL" });
    std::process::exit(if ok { 0 } else { 1 });
}
