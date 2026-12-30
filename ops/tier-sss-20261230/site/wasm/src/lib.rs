//! ROUT // MAIL Tier-SSS PQ envelope kernel (ROUT / Delplanche, MPL-2.0).
//!
//! Real hybrid post-quantum envelope, not a simulation:
//!   X25519 (RFC 7748) + ML-KEM-768 (FIPS 203) -> HKDF-SHA256 (RFC 5869)
//!   -> XChaCha20-Poly1305 AEAD, plaintext PADME-padded (length hiding).
//!
//! Zero WASM imports. All randomness is supplied explicitly by the host
//! (browser `crypto.getRandomValues`) in the input buffer, so the kernel
//! is deterministic given its inputs and auditable byte-for-byte. That is
//! a deliberate demo boundary, stated on the page: production keys live
//! only in native apps (Native-Only Lock), never in a browser.
//!
//! Envelope v1 wire format (all lengths fixed except the last field):
//!   magic        8 B   "ROUTPQ1\0"
//!   version      1 B   0x01
//!   eph_x25519  32 B   ephemeral X25519 public key
//!   mlkem_ct  1088 B   ML-KEM-768 ciphertext
//!   nonce       24 B   XChaCha20-Poly1305 nonce
//!   padded_len   4 B   u32 LE, PADME bucket of (4 + plaintext_len)
//!   ciphertext  padded_len + 16 B tag
//! AEAD plaintext framing: u32 LE original_len || plaintext || zero pad.
//! AAD = every header byte before the ciphertext (magic..padded_len).
//! HKDF salt = SHA-256(eph_x25519 || recipient_x25519 || mlkem_ct || recipient_ek)
//! HKDF info = "ROUTMAIL-PQ-V1 X25519+MLKEM768 XCHACHA20POLY1305"
//! HKDF IKM  = x25519_shared || mlkem_shared (both required; hybrid AND).
//!
//! Fail-closed: wrong magic/version/length, non-PADME padded_len,
//! trailing bytes, all-zero X25519 shared secret (non-contributory),
//! AEAD failure, or inconsistent inner length all reject with a
//! negative code and no plaintext output.

#![deny(unsafe_code)]

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, KeyExport, TryKeyInit},
    DecapsulationKey768, EncapsulationKey768, Seed,
};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub const MAGIC: &[u8; 8] = b"ROUTPQ1\0";
pub const VERSION: u8 = 1;
pub const X_PUB: usize = 32;
pub const EK_LEN: usize = 1184; // ML-KEM-768 encapsulation key
pub const CT_LEN: usize = 1088; // ML-KEM-768 ciphertext
pub const PUB_BUNDLE: usize = X_PUB + EK_LEN; // 1216
pub const SECRET_BUNDLE: usize = 32 + 64; // x25519 secret || ml-kem seed
pub const RAND_LEN: usize = 32 + 32 + 24; // eph secret || kem m || nonce
pub const HEADER: usize = 8 + 1 + X_PUB + CT_LEN + 24 + 4; // 1157
pub const TAG: usize = 16;
pub const MAX_PLAINTEXT: usize = 16_384;

pub const ERR_LENGTH: i32 = -1;
pub const ERR_MAGIC: i32 = -2;
pub const ERR_PADME: i32 = -3;
pub const ERR_AEAD: i32 = -4;
pub const ERR_NONCONTRIBUTORY: i32 = -5;
pub const ERR_KEY: i32 = -6;
pub const ERR_TOO_LARGE: i32 = -7;

/// PADME length-hiding bucket (the padding scheme used by, e.g., the
/// PADME paper / Tor-style length hiding): round up so the overhead is
/// at most ~12% and the number of distinct lengths grows logarithmically.
pub fn padme_bucket(n: usize) -> usize {
    if n <= 1 {
        return 1.max(n);
    }
    // Standard PADME: e=floor(log2(n)), s=floor(log2(e))+1, z=e-s.
    let e = 63 - (n as u64).leading_zeros() as usize;
    if e < 2 {
        return n.next_power_of_two();
    }
    let s = (63 - (e as u64).leading_zeros() as usize) + 1;
    let z = e - s;
    let mask = (1usize << z) - 1;
    (n + mask) & !mask
}

fn derive_key(
    x_ss: &[u8; 32],
    kem_ss: &[u8],
    eph_pub: &[u8],
    recip_x_pub: &[u8],
    kem_ct: &[u8],
    recip_ek: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(eph_pub);
    h.update(recip_x_pub);
    h.update(kem_ct);
    h.update(recip_ek);
    let salt = h.finalize();
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(x_ss);
    ikm[32..].copy_from_slice(&kem_ss[..32]);
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut key = [0u8; 32];
    hk.expand(b"ROUTMAIL-PQ-V1 X25519+MLKEM768 XCHACHA20POLY1305", &mut key)
        .expect("32-byte HKDF output is always valid");
    ikm.zeroize();
    key
}

/// seed: 96 B (x25519 secret || ml-kem 64 B seed) -> public bundle 1216 B.
pub fn keygen(seed: &[u8]) -> Result<Vec<u8>, i32> {
    if seed.len() != SECRET_BUNDLE {
        return Err(ERR_LENGTH);
    }
    let mut x_secret = [0u8; 32];
    x_secret.copy_from_slice(&seed[..32]);
    let x_pub = PublicKey::from(&StaticSecret::from(x_secret));
    let mut kem_seed = Seed::default();
    kem_seed.copy_from_slice(&seed[32..]);
    let dk = DecapsulationKey768::from_seed(kem_seed);
    let ek_bytes = dk.encapsulation_key().to_bytes();
    let mut out = Vec::with_capacity(PUB_BUNDLE);
    out.extend_from_slice(x_pub.as_bytes());
    out.extend_from_slice(&ek_bytes);
    x_secret.zeroize();
    Ok(out)
}

/// recipient_pub: 1216 B, rand: 88 B host CSPRNG, plaintext <= 16 KiB.
pub fn encrypt(recipient_pub: &[u8], rand: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, i32> {
    if recipient_pub.len() != PUB_BUNDLE || rand.len() != RAND_LEN {
        return Err(ERR_LENGTH);
    }
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(ERR_TOO_LARGE);
    }
    let recip_x = PublicKey::from(<[u8; 32]>::try_from(&recipient_pub[..32]).unwrap());
    let ek = EncapsulationKey768::new_from_slice(&recipient_pub[32..]).map_err(|_| ERR_KEY)?;

    let mut eph_secret = [0u8; 32];
    eph_secret.copy_from_slice(&rand[..32]);
    let eph = StaticSecret::from(eph_secret);
    let eph_pub = PublicKey::from(&eph);
    let x_ss = eph.diffie_hellman(&recip_x);
    if x_ss.as_bytes().iter().all(|&b| b == 0) {
        return Err(ERR_NONCONTRIBUTORY);
    }
    let mut m = ml_kem::B32::default();
    m.copy_from_slice(&rand[32..64]);
    let (kem_ct, kem_ss) = ek.encapsulate_deterministic(&m);

    let padded_len = padme_bucket(4 + plaintext.len());
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.extend_from_slice(eph_pub.as_bytes());
    header.extend_from_slice(&kem_ct);
    header.extend_from_slice(&rand[64..88]); // nonce
    header.extend_from_slice(&(padded_len as u32).to_le_bytes());
    debug_assert_eq!(header.len(), HEADER);

    let mut framed = vec![0u8; padded_len];
    framed[..4].copy_from_slice(&(plaintext.len() as u32).to_le_bytes());
    framed[4..4 + plaintext.len()].copy_from_slice(plaintext);

    let mut key = derive_key(
        x_ss.as_bytes(),
        &kem_ss,
        eph_pub.as_bytes(),
        &recipient_pub[..32],
        &kem_ct,
        &recipient_pub[32..],
    );
    let cipher = XChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(
            &XNonce::try_from(&rand[64..88]).unwrap(),
            Payload { msg: &framed, aad: &header },
        )
        .map_err(|_| ERR_AEAD)?;
    key.zeroize();
    framed.zeroize();
    eph_secret.zeroize();

    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// secret: 96 B seed bundle, envelope as produced by `encrypt`.
pub fn decrypt(secret: &[u8], envelope: &[u8]) -> Result<Vec<u8>, i32> {
    if secret.len() != SECRET_BUNDLE {
        return Err(ERR_LENGTH);
    }
    if envelope.len() < HEADER + TAG {
        return Err(ERR_LENGTH);
    }
    if &envelope[..8] != MAGIC || envelope[8] != VERSION {
        return Err(ERR_MAGIC);
    }
    let eph_pub_bytes = &envelope[9..41];
    let kem_ct = &envelope[41..41 + CT_LEN];
    let nonce = &envelope[41 + CT_LEN..41 + CT_LEN + 24];
    let padded_len =
        u32::from_le_bytes(envelope[HEADER - 4..HEADER].try_into().unwrap()) as usize;
    if padded_len < 4 || padded_len > padme_bucket(4 + MAX_PLAINTEXT) {
        return Err(ERR_PADME);
    }
    if padme_bucket(padded_len) != padded_len {
        return Err(ERR_PADME);
    }
    if envelope.len() != HEADER + padded_len + TAG {
        return Err(ERR_LENGTH); // truncation or trailing bytes
    }

    let mut x_secret = [0u8; 32];
    x_secret.copy_from_slice(&secret[..32]);
    let x_static = StaticSecret::from(x_secret);
    let recip_x_pub = PublicKey::from(&x_static);
    let eph_pub = PublicKey::from(<[u8; 32]>::try_from(eph_pub_bytes).unwrap());
    let x_ss = x_static.diffie_hellman(&eph_pub);
    if x_ss.as_bytes().iter().all(|&b| b == 0) {
        return Err(ERR_NONCONTRIBUTORY);
    }
    let mut kem_seed = Seed::default();
    kem_seed.copy_from_slice(&secret[32..]);
    let dk = DecapsulationKey768::from_seed(kem_seed);
    let ek_bytes = dk.encapsulation_key().to_bytes();
    let kem_ss = dk.decapsulate_slice(kem_ct).map_err(|_| ERR_LENGTH)?;

    let mut key = derive_key(
        x_ss.as_bytes(),
        &kem_ss,
        eph_pub_bytes,
        recip_x_pub.as_bytes(),
        kem_ct,
        &ek_bytes,
    );
    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut framed = cipher
        .decrypt(
            &XNonce::try_from(nonce).unwrap(),
            Payload { msg: &envelope[HEADER..], aad: &envelope[..HEADER] },
        )
        .map_err(|_| ERR_AEAD)?;
    key.zeroize();
    x_secret.zeroize();
    if framed.len() != padded_len {
        framed.zeroize();
        return Err(ERR_LENGTH);
    }
    let orig = u32::from_le_bytes(framed[..4].try_into().unwrap()) as usize;
    if orig > MAX_PLAINTEXT || 4 + orig > padded_len || padme_bucket(4 + orig) != padded_len {
        framed.zeroize();
        return Err(ERR_PADME);
    }
    if framed[4 + orig..].iter().any(|&b| b != 0) {
        framed.zeroize();
        return Err(ERR_PADME);
    }
    let out = framed[4..4 + orig].to_vec();
    framed.zeroize();
    Ok(out)
}

// ---------------------------------------------------------------- WASM ABI
// Static buffers, no allocator exports, no imports. Host writes input,
// calls an op with the input length, reads `output_len` bytes back.
// Ops: 1=keygen(seed96) 2=encrypt(pub1216||rand88||pt) 3=decrypt(secret96||env)
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)] // static-buffer ABI only; all crypto code is safe Rust
mod abi {
    use super::*;
    pub const IN_CAP: usize = 32_768;
    pub const OUT_CAP: usize = 32_768;
    static mut INPUT: [u8; IN_CAP] = [0; IN_CAP];
    static mut OUTPUT: [u8; OUT_CAP] = [0; OUT_CAP];

    #[no_mangle]
    pub extern "C" fn input_ptr() -> *mut u8 {
        core::ptr::addr_of_mut!(INPUT) as *mut u8
    }
    #[no_mangle]
    pub extern "C" fn output_ptr() -> *const u8 {
        core::ptr::addr_of!(OUTPUT) as *const u8
    }
    #[no_mangle]
    pub extern "C" fn input_cap() -> u32 {
        IN_CAP as u32
    }
    #[no_mangle]
    pub extern "C" fn pq_version() -> u32 {
        VERSION as u32
    }
    #[no_mangle]
    pub extern "C" fn pq_padme(n: u32) -> u32 {
        padme_bucket(n as usize) as u32
    }
    /// Returns output length >= 0, or a negative ERR_* code.
    #[no_mangle]
    pub extern "C" fn pq_op(op: u32, len: u32) -> i32 {
        let len = len as usize;
        if len > IN_CAP {
            return ERR_TOO_LARGE;
        }
        // SAFETY: single-threaded WASM, host owns the buffer between calls.
        let input = unsafe { &*core::ptr::addr_of!(INPUT) }[..len].to_vec();
        let result = match op {
            1 => keygen(&input),
            2 => {
                if input.len() < PUB_BUNDLE + RAND_LEN {
                    Err(ERR_LENGTH)
                } else {
                    encrypt(
                        &input[..PUB_BUNDLE],
                        &input[PUB_BUNDLE..PUB_BUNDLE + RAND_LEN],
                        &input[PUB_BUNDLE + RAND_LEN..],
                    )
                }
            }
            3 => {
                if input.len() < SECRET_BUNDLE {
                    Err(ERR_LENGTH)
                } else {
                    decrypt(&input[..SECRET_BUNDLE], &input[SECRET_BUNDLE..])
                }
            }
            _ => Err(ERR_LENGTH),
        };
        match result {
            Ok(out) if out.len() <= OUT_CAP => {
                let buf = unsafe { &mut *core::ptr::addr_of_mut!(OUTPUT) };
                buf[..out.len()].copy_from_slice(&out);
                out.len() as i32
            }
            Ok(_) => ERR_TOO_LARGE,
            Err(e) => e,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> [u8; SECRET_BUNDLE] {
        let mut s = [0u8; SECRET_BUNDLE];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        s
    }
    fn rand() -> [u8; RAND_LEN] {
        let mut r = [0u8; RAND_LEN];
        for (i, b) in r.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(3);
        }
        r
    }

    #[test]
    fn padme_vectors() {
        // PADME reference behaviour: <=12% overhead, log-many buckets.
        assert_eq!(padme_bucket(1), 1);
        assert_eq!(padme_bucket(4), 4);
        assert_eq!(padme_bucket(5), 5); // PADME is exact at small sizes
        assert_eq!(padme_bucket(100), 104);
        assert_eq!(padme_bucket(1024), 1024);
        assert_eq!(padme_bucket(1025), 1088);
        assert_eq!(padme_bucket(16388), 17408);
        for n in 1..20_000usize {
            let b = padme_bucket(n);
            assert!(b >= n && padme_bucket(b) == b, "n={n} b={b}");
            assert!(b * 100 <= n * 113 + 800, "overhead n={n} b={b}");
        }
    }

    #[test]
    fn roundtrip_sizes() {
        let s = seed();
        let pubb = keygen(&s).unwrap();
        assert_eq!(pubb.len(), PUB_BUNDLE);
        for n in [0usize, 1, 31, 100, 1000, 4096, MAX_PLAINTEXT] {
            let pt: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let env = encrypt(&pubb, &rand(), &pt).unwrap();
            assert_eq!(env.len(), HEADER + padme_bucket(4 + n) + TAG, "n={n}");
            assert_eq!(&env[..8], MAGIC);
            assert_eq!(decrypt(&s, &env).unwrap(), pt, "n={n}");
        }
    }

    #[test]
    fn deterministic_envelope_hash_pinned() {
        // Fixed seed+rand+plaintext -> fixed envelope. Hash pinned after
        // first run; any wire-format change must update it deliberately.
        let s = seed();
        let pubb = keygen(&s).unwrap();
        let env = encrypt(&pubb, &rand(), b"Meet at the archive at nine.").unwrap();
        let digest = Sha256::digest(&env);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(env.len(), HEADER + 32 + TAG); // 4+28=32, PADME bucket 32
        assert_eq!(hex, PINNED_ENVELOPE_SHA256);
    }

    #[test]
    fn tamper_every_region_rejected() {
        let s = seed();
        let pubb = keygen(&s).unwrap();
        let env = encrypt(&pubb, &rand(), b"tamper-evidence").unwrap();
        // magic, version, eph pub, kem ct (first/mid/last), nonce,
        // padded_len, ciphertext first/last, tag last
        for pos in [0usize, 8, 9, 40, 41, 500, 1128, 1129, 1152, 1153, 1156, 1157, env.len() - 17, env.len() - 1] {
            let mut bad = env.clone();
            bad[pos] ^= 1;
            assert!(decrypt(&s, &bad).is_err(), "tamper at {pos} accepted");
        }
        // truncation + trailing byte
        assert!(decrypt(&s, &env[..env.len() - 1]).is_err());
        let mut long = env.clone();
        long.push(0);
        assert!(decrypt(&s, &long).is_err());
        assert!(decrypt(&s, &[]).is_err());
    }

    #[test]
    fn wrong_key_and_hybrid_and() {
        let s = seed();
        let pubb = keygen(&s).unwrap();
        let env = encrypt(&pubb, &rand(), b"hybrid AND, not OR").unwrap();
        let mut other = seed();
        other[10] ^= 0x40; // wrong X25519 half only (byte 0 is clamped, flipping it is a no-op)
        assert!(decrypt(&other, &env).is_err());
        let mut other2 = seed();
        other2[40] ^= 1; // wrong ML-KEM half only
        assert!(decrypt(&other2, &env).is_err());
    }

    #[test]
    fn length_hiding_same_bucket() {
        let s = seed();
        let pubb = keygen(&s).unwrap();
        let a = encrypt(&pubb, &rand(), &vec![b'a'; 95]).unwrap();
        let b = encrypt(&pubb, &rand(), &vec![b'b'; 100]).unwrap();
        assert_eq!(a.len(), b.len(), "95B and 100B must share a PADME bucket");
    }

    #[test]
    fn rejects_oversize_and_bad_inputs() {
        let s = seed();
        let pubb = keygen(&s).unwrap();
        assert_eq!(encrypt(&pubb, &rand(), &vec![0u8; MAX_PLAINTEXT + 1]), Err(ERR_TOO_LARGE));
        assert_eq!(keygen(&[0u8; 95]), Err(ERR_LENGTH));
        assert_eq!(encrypt(&pubb[..100], &rand(), b"x"), Err(ERR_LENGTH));
        let mut bad_ek = pubb.clone();
        bad_ek[32..].fill(0xff); // invalid ML-KEM encapsulation key encoding
        assert!(encrypt(&bad_ek, &rand(), b"x").is_err());
    }

    const PINNED_ENVELOPE_SHA256: &str = "4592abfe049df06c4bee37b115b88d77435f59a1c8b5c84a8bc2829d56ee1981";
}
