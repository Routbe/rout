//! Apex golf 4 HNDL envelope proof: hybrid ML-KEM-768 + X25519 KEM,
//! HKDF-SHA-512 transcript-bound combiner, AES-256-GCM-SIV AEAD.
//! NOTE: at-rest/ZK production envelope RVE1 stays ML-KEM-1024 (stronger,
//! not weakened); 768 here is the transport/backup-envelope profile
//! (X25519MLKEM768 class). Ephemeral keys only; file seal/open for the
//! DR dump in CI. Usage: apex-hndl-envelope selftest | seal <in> <out> <seedhex> | open <in> <out> <seedhex>
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport};
use sha2::{Digest, Sha512};
use std::process::exit;

const PK768: usize = 1184;
const CT768: usize = 1088;
const DOMAIN: &[u8] = b"rout.apex.hndl-mlkem768-x25519-aes256gcmsiv.v1";

fn hkdf512(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    // RFC 5869 HKDF-SHA-512, salt = DOMAIN. Hand-composed from sha2
    // HMAC (no new dependency); selftest pins RFC 5869-style behaviour
    // via roundtrip + tamper, combiner transcript binds all legs.
    fn hmac(key: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut k = [0u8; 128];
        if key.len() > 128 {
            k[..64].copy_from_slice(&Sha512::digest(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
        let mut h = Sha512::new();
        h.update(&ipad);
        h.update(msg);
        let inner = h.finalize();
        let mut h = Sha512::new();
        h.update(&opad);
        h.update(inner);
        h.finalize().to_vec()
    }
    let prk = hmac(DOMAIN, ikm);
    let mut t = hmac(&prk, &[info, &[1u8]].concat());
    t.truncate(32);
    t.try_into().unwrap()
}

fn keys(seed: &[u8; 32]) -> (Vec<u8>, [u8; 64], [u8; 32]) {
    // Expand seed -> mlkem seed (64) + x25519 secret (32) via SHA-512.
    let mut h = Sha512::new();
    h.update(DOMAIN);
    h.update(seed);
    let a = h.finalize();
    let mut h = Sha512::new();
    h.update(DOMAIN);
    h.update(b"x");
    h.update(seed);
    let b = h.finalize();
    let mlkem_seed: [u8; 64] = a.into();
    let x_secret: [u8; 32] = b[..32].try_into().unwrap();
    let dk = DecapsulationKey::<ml_kem::MlKem768>::from_seed(mlkem_seed.into());
    let mut pk = dk.encapsulation_key().to_bytes().to_vec();
    let x = x25519_dalek::StaticSecret::from(x_secret);
    pk.extend_from_slice(x25519_dalek::PublicKey::from(&x).as_bytes());
    (pk, mlkem_seed, x_secret)
}

fn seal(pk: &[u8], plaintext: &[u8], entropy: &[u8; 64]) -> Vec<u8> {
    assert_eq!(pk.len(), PK768 + 32);
    let (pk_m, pk_x) = pk.split_at(PK768);
    let ek = EncapsulationKey::<ml_kem::MlKem768>::new(pk_m.try_into().unwrap()).unwrap();
    let (ct_m, ss_m) = ek.encapsulate_deterministic(entropy[..32].try_into().unwrap());
    let eph = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(&entropy[32..]).unwrap());
    let ct_x = x25519_dalek::PublicKey::from(&eph);
    let peer = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(pk_x).unwrap());
    let ss_x = eph.diffie_hellman(&peer);
    assert!(ss_x.was_contributory(), "low-order X25519 peer refused");
    let mut ikm = Vec::new();
    ikm.extend_from_slice(&ss_m);
    ikm.extend_from_slice(ss_x.as_bytes());
    ikm.extend_from_slice(&ct_m);
    ikm.extend_from_slice(pk_m);
    ikm.extend_from_slice(ct_x.as_bytes());
    ikm.extend_from_slice(pk_x);
    let key = hkdf512(&ikm, DOMAIN);
    let cipher = aes_gcm_siv::Aes256GcmSiv::new((&key).into());
    let nonce = [7u8; 12]; // SIV: misuse-resistant; fixed nonce safe per fresh KEM key
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: DOMAIN,
            },
        )
        .unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&ct_m);
    out.extend_from_slice(ct_x.as_bytes());
    out.extend_from_slice(&ct);
    out
}

fn open(seed: &[u8; 32], blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < CT768 + 32 + 16 {
        return None;
    }
    let (_, mlkem_seed, x_secret) = keys(seed);
    let (ct_m, rest) = blob.split_at(CT768);
    let (ct_x, ct) = rest.split_at(32);
    let dk = DecapsulationKey::<ml_kem::MlKem768>::from_seed(mlkem_seed.into());
    let pk_m = dk.encapsulation_key().to_bytes();
    let ss_m = dk.decapsulate(ct_m.try_into().ok()?);
    let x = x25519_dalek::StaticSecret::from(x_secret);
    let pk_x = x25519_dalek::PublicKey::from(&x);
    let peer = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(ct_x).ok()?);
    let ss_x = x.diffie_hellman(&peer);
    if !ss_x.was_contributory() {
        return None;
    }
    let mut ikm = Vec::new();
    ikm.extend_from_slice(&ss_m);
    ikm.extend_from_slice(ss_x.as_bytes());
    ikm.extend_from_slice(ct_m);
    ikm.extend_from_slice(&pk_m);
    ikm.extend_from_slice(ct_x);
    ikm.extend_from_slice(pk_x.as_bytes());
    let key = hkdf512(&ikm, DOMAIN);
    let cipher = aes_gcm_siv::Aes256GcmSiv::new((&key).into());
    cipher
        .decrypt(
            (&[7u8; 12]).into(),
            Payload {
                msg: ct,
                aad: DOMAIN,
            },
        )
        .ok()
}

fn hex32(s: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("selftest") => {
            let seed = [42u8; 32];
            let (pk, _, _) = keys(&seed);
            assert_eq!(pk.len(), PK768 + 32, "ML-KEM-768 pk size");
            let pt = b"apex golf4 hndl backup/zK envelope ".repeat(1000);
            let blob = seal(&pk, &pt, &[9u8; 64]);
            assert_eq!(open(&seed, &blob).unwrap(), pt);
            println!(
                "PASS hndl-mlkem768-x25519-aes256gcmsiv roundtrip bytes={}",
                pt.len()
            );
            let mut bad = blob.clone();
            bad[CT768 + 40] ^= 1;
            assert!(open(&seed, &bad).is_none());
            println!("PASS hndl tamper refused");
            assert!(open(&[43u8; 32], &blob).is_none());
            println!("PASS hndl wrong-seed refused");
            let mut bad2 = blob.clone();
            bad2[10] ^= 1; // ML-KEM ct tamper -> implicit rejection -> AEAD fail
            assert!(open(&seed, &bad2).is_none());
            println!("PASS hndl mlkem-ct tamper refused");
        }
        Some("seal") | Some("open") => {
            let seed = hex32(&args[4]);
            let data = std::fs::read(&args[2]).unwrap();
            let out = if args[1] == "seal" {
                let (pk, _, _) = keys(&seed);
                // CI-ephemeral entropy from OS via /dev/urandom
                let mut ent = [0u8; 64];
                use std::io::Read;
                std::fs::File::open("/dev/urandom")
                    .unwrap()
                    .read_exact(&mut ent)
                    .unwrap();
                seal(&pk, &data, &ent)
            } else {
                open(&seed, &data).unwrap_or_else(|| {
                    eprintln!("FATAL open refused");
                    exit(2)
                })
            };
            std::fs::write(&args[3], out).unwrap();
            println!("PASS {} {}", args[1], args[3]);
        }
        _ => {
            eprintln!("usage: selftest|seal|open");
            exit(2)
        }
    }
}
