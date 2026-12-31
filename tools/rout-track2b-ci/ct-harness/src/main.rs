//! ctgrind-method harness (ROUT / Delplanche).
//!
//! There is no packaged `ctgrind` binary in Ubuntu/Debian: ctgrind
//! is a technique (Adam Langley) that runs code under Valgrind
//! memcheck with secret inputs marked *undefined* through the
//! memcheck client requests VALGRIND_MAKE_MEM_UNDEFINED. Any
//! conditional branch or memory address that then depends on a
//! secret byte is reported by memcheck as a use of an
//! uninitialised value. This harness issues those client requests
//! directly (x86_64 magic sequence, no extra dependency), so the
//! CI run is the real ctgrind method, not a simulation of it.
//!
//! Modes:
//!   ct            secret-dependent paths must stay clean under
//!                 memcheck; the only declassified values are the
//!                 final verdict bytes, explicitly marked defined
//!                 before any branch or print (that single bit is
//!                 the intended accept/reject output).
//!   leaky-canary  deliberately branches and indexes on a secret
//!                 byte; memcheck MUST flag it. CI asserts this
//!                 run fails, proving the gate can fail.
//!   zeroize       wipe + verify; `rout_ct_wipe` is the symbol the
//!                 zeroize-ASM check disassembles.
//!
//! All keys are fixed TEST bytes. Nothing here is production key
//! material and nothing is wired into rout.be.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use ml_kem::kem::Decapsulate;
use ml_kem::{DecapsulationKey, MlKem768};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

// ---- Valgrind client requests (memcheck.h / valgrind.h) ----
// VG_USERREQ__RUNNING_ON_VALGRIND   = 0x1001
// VG_USERREQ__MAKE_MEM_UNDEFINED    = 0x4d430001 ('M','C' base + 1)
// VG_USERREQ__MAKE_MEM_DEFINED      = 0x4d430002
#[cfg(target_arch = "x86_64")]
fn client_request(request: usize, arg1: usize, arg2: usize) -> usize {
    // The documented x86_64 magic sequence: the request block is
    // [request, arg1, arg2, 0, 0, 0]; outside Valgrind the
    // sequence is a no-op that leaves the default return value.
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

/// Mark `bytes` undefined: from here, memcheck treats every bit
/// derived from them as secret-tainted.
fn make_undefined(bytes: &[u8]) {
    client_request(0x4d43_0001, bytes.as_ptr() as usize, bytes.len());
}

/// Declassify: the caller asserts this value is a public verdict.
fn make_defined(bytes: &[u8]) {
    client_request(0x4d43_0002, bytes.as_ptr() as usize, bytes.len());
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The wipe under test: volatile stores via zeroize, kept as a
/// named symbol so scripts/zeroize_asm.py can disassemble it in
/// the release binary (same check as tools/rout-edge-tcb #381).
#[no_mangle]
#[inline(never)]
pub extern "C" fn rout_ct_wipe(buf: *mut u8, len: usize) {
    if buf.is_null() || len == 0 {
        return;
    }
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    slice.zeroize();
    core::hint::black_box(slice);
}

fn verdict(name: &str, choice: Choice) -> bool {
    // Declassify exactly one byte: the accept/reject verdict.
    let mut byte = [choice.unwrap_u8()];
    make_defined(&byte);
    let ok = byte[0] == 1;
    println!("ct {name} verdict={}", if ok { "accept" } else { "reject" });
    byte.zeroize();
    ok
}

fn run_ct(only: &str) -> i32 {
    let want = |op: &str| only == "all" || only == op;
    let mut all_ok = true;

    if want("subtle") {
    // 1. subtle ct_eq + conditional select on a secret tag
    //    (envelope/policy verdict path shape).
    let mut secret_tag = [0x5au8; 32];
    let public_tag = [0x5au8; 32];
    make_undefined(&secret_tag);
    let eq = secret_tag.ct_eq(&public_tag);
    let selected = u64::conditional_select(&0x1111_1111u64, &0x2222_2222u64, eq);
    let mut sel_bytes = selected.to_le_bytes();
    make_defined(&sel_bytes);
    println!("ct subtle_select value={:#x}", u64::from_le_bytes(sel_bytes));
    sel_bytes.zeroize();
    all_ok &= verdict("subtle_ct_eq", eq);
    secret_tag.zeroize();

    }
    if want("feldman") {
    // 2. Feldman-VSS scalar path (#371 kernel shape): secret
    //    scalar from wide bytes, ristretto basepoint multiply,
    //    compare compressed points in constant time.
    let mut wide = [0x42u8; 64];
    make_undefined(&wide);
    let scalar = Scalar::from_bytes_mod_order_wide(&wide);
    let point = RISTRETTO_BASEPOINT_POINT * scalar;
    let compressed = point.compress().to_bytes();
    // Public commitment recomputed from the same TEST scalar
    // without taint, as the dealer's published commitment would be.
    let public_scalar = Scalar::from_bytes_mod_order_wide(&[0x42u8; 64]);
    let public_compressed = (RISTRETTO_BASEPOINT_POINT * public_scalar)
        .compress()
        .to_bytes();
    all_ok &= verdict("feldman_ristretto_verify", compressed.ct_eq(&public_compressed));
    wide.zeroize();

    }
    if want("x25519") {
    // 3. X25519 with a secret static scalar (PQ-envelope hybrid
    //    classical half). Shared secret stays tainted; only its
    //    equality verdict against the public recomputation is
    //    declassified.
    let mut secret_scalar = [0x77u8; 32];
    make_undefined(&secret_scalar);
    let secret = x25519_dalek::StaticSecret::from(secret_scalar);
    let peer = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x33u8; 32]));
    let shared = secret.diffie_hellman(&peer);
    let public_shared = x25519_dalek::StaticSecret::from([0x77u8; 32]).diffie_hellman(&peer);
    all_ok &= verdict(
        "x25519_shared_secret",
        shared.as_bytes().ct_eq(public_shared.as_bytes()),
    );
    secret_scalar.zeroize();

    }
    if want("mlkem") {
    // 4. ML-KEM-768 decapsulation (PQ-envelope post-quantum half,
    //    FO transform + implicit rejection). Tainting the 64-byte
    //    seed over-taints: keygen derives the public matrix seed
    //    rho from it, and rejection sampling on rho is public-data
    //    branching (first CI run: 5706 findings, all in
    //    DecryptionKey::generate). The online secret path is
    //    decapsulation, so taint only the secret ranges of the
    //    expanded key (dk_pke || ek || H(ek) || z: first 1152 and
    //    last 32 bytes for ML-KEM-768) and leave ek/H(ek) defined.
    let public_dk = DecapsulationKey::<MlKem768>::from_seed([0x24u8; 64].into());
    let (ciphertext, expected) = public_dk
        .encapsulation_key()
        .encapsulate_deterministic(&[0x99u8; 32].into());
    #[allow(deprecated)]
    let mut expanded = {
        use ml_kem::ExpandedKeyEncoding;
        public_dk.to_expanded_bytes()
    };
    make_undefined(&expanded[..1152]);
    let z_off = expanded.len() - 32;
    make_undefined(&expanded[z_off..]);
    #[allow(deprecated)]
    let dk = {
        use ml_kem::ExpandedKeyEncoding;
        DecapsulationKey::<MlKem768>::from_expanded_bytes(&expanded)
            .expect("expanded TEST key validates")
    };
    let shared_key = dk.decapsulate(&ciphertext);
    all_ok &= verdict(
        "mlkem768_decapsulate",
        shared_key.as_slice().ct_eq(expected.as_slice()),
    );
    // Tampered ciphertext: implicit rejection must still take the
    // same path; verdict is reject, declassified as one byte.
    let mut tampered = ciphertext.clone();
    tampered[0] ^= 1;
    let rejected = dk.decapsulate(&tampered);
    let still_equal = rejected.as_slice().ct_eq(expected.as_slice());
    all_ok &= verdict("mlkem768_implicit_rejection", !still_equal);
    expanded.zeroize();
    }
    if want("aead") {
    // 5. ChaCha20-Poly1305 envelope AEAD with a tainted key:
    //    seal + open; tag verification inside the crate must not
    //    branch on secret-derived bytes. Plaintext verdict only.
    let mut key_bytes = [0xabu8; 32];
    make_undefined(&key_bytes);
    let key = Key::try_from(&key_bytes[..]).expect("32-byte key");
    let cipher = XChaCha20Poly1305::new(&key);
    let nonce = XNonce::try_from(&[0x01u8; 24][..]).expect("24-byte XNonce");
    let plaintext = b"rout-ct-harness-test-plaintext";
    let sealed = cipher
        .encrypt(&nonce, plaintext.as_slice())
        .expect("seal with TEST key");
    // Ciphertext+tag are public output: declassify before decrypt
    // (first CI run: 1 flagged conditional in decrypt tag path on
    // tainted sealed bytes; key stays tainted).
    make_defined(&sealed);
    let opened = cipher
        .decrypt(&nonce, sealed.as_slice())
        .expect("open with TEST key");
    let mut opened_verdict = [opened.ct_eq(plaintext.as_slice()).unwrap_u8()];
    make_defined(&opened_verdict);
    println!(
        "ct xchacha20poly1305_envelope verdict={}",
        if opened_verdict[0] == 1 { "accept" } else { "reject" }
    );
    all_ok &= opened_verdict[0] == 1;
    opened_verdict.zeroize();
    key_bytes.zeroize();

    }
    if want("sha256") {
    // 6. SHA-256 of tainted input, digest compared in constant
    //    time (transcript/commitment shape).
    let mut transcript_secret = [0x10u8; 48];
    make_undefined(&transcript_secret);
    let digest = Sha256::digest(transcript_secret);
    let public_digest = Sha256::digest([0x10u8; 48]);
    all_ok &= verdict("sha256_transcript", digest.ct_eq(&public_digest));
    transcript_secret.zeroize();

    }

    if want("padme") {
    // PADME padded-length (branchless): secret content length is
    // tainted; only the padded bucket length is declassified
    // (that bucket is exactly what PADME is designed to reveal).
    fn padme_len(l: u64) -> u64 {
        // e = floor(log2(l)), s = floor(log2(e))+1, mask over e-s bits.
        let e = 63 - l.leading_zeros() as u64;
        let s = 63 - e.leading_zeros() as u64 + 1;
        let last = e - s;
        let mask = (1u64 << last) - 1;
        (l + mask) & !mask
    }
    let mut secret_len = 123_456u64.to_le_bytes();
    make_undefined(&secret_len);
    let padded = padme_len(u64::from_le_bytes(secret_len));
    let mut padded_bytes = padded.to_le_bytes();
    make_defined(&padded_bytes);
    let expected = padme_len(123_456);
    println!("ct padme padded_len={} expected={}", u64::from_le_bytes(padded_bytes), expected);
    all_ok &= u64::from_le_bytes(padded_bytes) == expected && expected >= 123_456;
    padded_bytes.zeroize();
    secret_len.zeroize();
    }
    if want("ed25519") {
    // Ed25519 sign with tainted seed (ed25519-dalek 2.2.0, same
    // pin as rout-crypto-core). Signature is public output; only
    // the verify verdict is declassified.
    use ed25519_dalek::{Signer, SigningKey, Verifier};
    let mut seed = [0x42u8; 32];
    make_undefined(&seed);
    let signing = SigningKey::from_bytes(&seed);
    let sig = signing.sign(b"rout-track2b-test-message");
    // Signature is public output: declassify its bytes before the
    // (vartime, public-input) verify path. First CI run flagged
    // 690 errors all in verify/signature handling of tainted sig
    // bytes; the secret sign path itself must stay clean.
    let mut sig_bytes = sig.to_bytes();
    make_defined(&sig_bytes);
    let public_sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    sig_bytes.zeroize();
    let public = SigningKey::from_bytes(&[0x42u8; 32]);
    let ok = public.verifying_key().verify(b"rout-track2b-test-message", &public_sig).is_ok();
    let mut byte = [u8::from(ok)];
    make_defined(&byte);
    println!("ct ed25519_sign verdict={}", if byte[0] == 1 { "accept" } else { "reject" });
    all_ok &= byte[0] == 1;
    byte.zeroize();
    seed.zeroize();
    }
    if want("mldsa") {
    // ML-DSA-65 keygen+sign from tainted seed (fips204 0.4.6,
    // same pin as rout-crypto-core). Rejection sampling inside
    // the crate may branch on secret-derived values; whatever
    // memcheck reports is recorded per-crate, never hidden.
    use fips204::traits::{KeyGen, Signer, Verifier};
    let mut seed = [0x24u8; 32];
    make_undefined(&seed);
    let (pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&seed);
    let mut sig = sk.try_sign_with_seed(&[0u8; 32], b"rout-track2b-test-message", &[])
        .expect("ML-DSA-65 sign with TEST seed");
    // Sig is public; declassify so the ratchet counts only the
    // secret keygen/sign path (rejection sampling), not verify.
    make_defined(&sig);
    let ok = pk.verify(b"rout-track2b-test-message", &sig, &[]);
    sig.zeroize();
    let mut byte = [u8::from(ok)];
    make_defined(&byte);
    println!("ct mldsa65_sign verdict={}", if byte[0] == 1 { "accept" } else { "reject" });
    all_ok &= byte[0] == 1;
    byte.zeroize();
    seed.zeroize();
    }
    println!(
        "ct-harness ct {}",
        if all_ok { "PASS" } else { "FAIL" }
    );
    if all_ok {
        0
    } else {
        1
    }
}

fn run_leaky_canary() -> i32 {
    // Deliberately leaky: branch + secret-indexed load. Under
    // memcheck with the secret marked undefined this MUST be
    // reported; if CI ever sees this run pass clean, the gate is
    // broken and the job fails on purpose.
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
    // Declassify only so the process can print and exit; the
    // branch/index above are the leak memcheck must catch.
    let out = [acc];
    make_defined(&out);
    println!("leaky-canary acc={}", out[0]);
    secret.zeroize();
    0
}

fn run_zeroize() -> i32 {
    let mut buf = [0xa5u8; 64];
    rout_ct_wipe(buf.as_mut_ptr(), buf.len());
    let wiped = buf.iter().all(|b| *b == 0);
    println!(
        "zeroize wipe {} sha256={}",
        if wiped { "PASS" } else { "FAIL" },
        hex(&Sha256::digest(buf))
    );
    if wiped {
        0
    } else {
        1
    }
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "ct".to_string());
    println!(
        "rout-ct-harness mode={mode} running_on_valgrind={}",
        running_on_valgrind()
    );
    let code = match mode.as_str() {
        "ct" => run_ct("all"),
        m if m.starts_with("ct-") => run_ct(&m[3..]),
        "leaky-canary" => run_leaky_canary(),
        "zeroize" => run_zeroize(),
        other => {
            eprintln!("unknown mode: {other} (ct|leaky-canary|zeroize)");
            2
        }
    };
    std::process::exit(code);
}
