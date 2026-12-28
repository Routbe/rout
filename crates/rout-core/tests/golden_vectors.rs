//! KR2-S1 golden-vector parity: 100% of the shared vectors
//! (`ci/keyring-vectors.json`, byte-identical to
//! `src/lib/crypto/keyring-vectors.json` in PR #345 and to the
//! Key-Broker copy; SHA-256 pinned below) must reproduce
//! bit-identically in rout-core: AAD, framed plaintext, base
//! ciphertext, commitment, wire ciphertext and iv — and open back
//! to the exact plaintext. Vector literals below are transcribed
//! from that file; the hash pin fails if the file drifts.

use rout_core::encoding::{base64_decode_canonical, hex_decode, hex_encode};
use rout_core::kr2_s1::{
    context_aad, frame_plaintext, free_form_aad, open, open_context, seal_context_deterministic,
    seal_deterministic, Context, Error, Padding,
};
use sha2::{Digest, Sha256};

const VECTORS_JSON: &str = include_str!("../ci/keyring-vectors.json");
const VECTORS_SHA256: &str = "cbf926760b820d0b9113f308c1378d897ed993e22e4e0e8a0db4e941a6fec671";

#[test]
fn vectors_file_is_the_shared_byte_identical_copy() {
    assert_eq!(
        hex_encode(&Sha256::digest(VECTORS_JSON.as_bytes())),
        VECTORS_SHA256
    );
    assert_eq!(VECTORS_JSON.matches("\"name\":").count(), 5);
}

fn nonce(hex: &str) -> [u8; 12] {
    hex_decode(hex).unwrap().try_into().unwrap()
}

/// Split a wire value and check base ciphertext + commitment
/// against the vector, not just the composed string.
fn check_body(ciphertext: &str, base_hex: &str, commitment_hex: &str) {
    let body = base64_decode_canonical(ciphertext.rsplit('.').next().unwrap()).unwrap();
    let (base, tag) = body.split_at(body.len() - 32);
    assert_eq!(hex_encode(base), base_hex);
    assert_eq!(hex_encode(tag), commitment_hex);
}

#[test]
fn vector_free_form_v2() {
    let aad = free_form_aad("v2", "rout-subscriber-aes", "subscriber:owner-a:root");
    assert_eq!(hex_encode(&aad), "726f75742d6b72322d73312d61616400000002763200000013726f75742d737562736372696265722d61657300000017737562736372696265723a6f776e65722d613a726f6f74");
    let (ct, iv) = seal_deterministic(
        "222222222222222222222222222222222222222222222222",
        "v2",
        "rout-subscriber-aes",
        &aad,
        &nonce("000102030405060708090a0b"),
        "ann@example.org".as_bytes(),
    )
    .unwrap();
    assert_eq!(ct, "kr2.v2.s1.wCz2OsAPyh0ARFd5HE2gfrUkIwHSOsb86tlNbjUXUQmcZ4Fr/vznqgZ3/KuRnuUzsLUMl794CVME850/d4OC");
    assert_eq!(iv, "AAECAwQFBgcICQoL");
    check_body(
        &ct,
        "c02cf63ac00fca1d004457791c4da07eb5242301d23ac6fcead94d6e351751",
        "099c67816bfefce7aa0677fcab919ee533b0b50c97bf78095304f39d3f778382",
    );
    let pt = open(
        "222222222222222222222222222222222222222222222222",
        "v2",
        "rout-subscriber-aes",
        &aad,
        &ct,
        &iv,
    )
    .unwrap();
    assert_eq!(pt, "ann@example.org".as_bytes());
}

#[test]
fn vector_free_form_v1_empty() {
    let aad = free_form_aad("v1", "rout-subscriber-aes", "subscriber:owner-ü:root");
    assert_eq!(hex_encode(&aad), "726f75742d6b72322d73312d61616400000002763100000013726f75742d737562736372696265722d61657300000018737562736372696265723a6f776e65722dc3bc3a726f6f74");
    let (ct, iv) = seal_deterministic(
        "111111111111111111111111111111111111111111111111",
        "v1",
        "rout-subscriber-aes",
        &aad,
        &nonce("ffffffffffffffffffffffff"),
        "".as_bytes(),
    )
    .unwrap();
    assert_eq!(
        ct,
        "kr2.v1.s1.1NJc7qCqcDZYb4u5RVif1hpByZiHMFLpfwSnO+ecVFLn8xEWfbinNfagSLjaqCuS"
    );
    assert_eq!(iv, "////////////////");
    check_body(
        &ct,
        "d4d25ceea0aa7036586f8bb945589fd6",
        "1a41c998873052e97f04a73be79c5452e7f311167db8a735f6a048b8daa82b92",
    );
    let pt = open(
        "111111111111111111111111111111111111111111111111",
        "v1",
        "rout-subscriber-aes",
        &aad,
        &ct,
        &iv,
    )
    .unwrap();
    assert_eq!(pt, "".as_bytes());
}

#[test]
fn vector_context_padme_v2() {
    let ctx = Context {
        purpose: "rout-subscriber-aes",
        padding: Padding::Padme,
        schema_ver: 1,
        table: "subscribers",
        column: "email_enc",
        row_id: "row-1",
        subject_id: "owner-a",
    };
    assert_eq!(hex_encode(&context_aad("v2", &ctx)), "726f75742d6b72322d6374782d763200000002763200000002733100000013726f75742d737562736372696265722d616573000000057061646d6500000001310000000b737562736372696265727300000009656d61696c5f656e6300000005726f772d31000000076f776e65722d61");
    let framed = frame_plaintext("ann@example.org".as_bytes(), Padding::Padme).unwrap();
    assert_eq!(hex_encode(&framed), "0000000f616e6e406578616d706c652e6f7267000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
    let (ct, iv) = seal_context_deterministic(
        "222222222222222222222222222222222222222222222222",
        "v2",
        &ctx,
        &nonce("0c0d0e0f1011121314151617"),
        "ann@example.org".as_bytes(),
    )
    .unwrap();
    assert_eq!(ct, "kr2.v2.s1.0+EpnqjGep6987ci5ZV4dwu1sUQv/vKFvvljxl+vZHLsLc9Kco1dNSV4NUofg8/rTJ3uxqK8cM3/E1qnLgjpUcgAZt40Avgrj5m2Sb9VUcz6AKsKoZITOFzPFusts1OQbIiyuRFFvozFhXOGtqdMgA==");
    assert_eq!(iv, "DA0ODxAREhMUFRYX");
    check_body(&ct, "d3e1299ea8c67a9ebdf3b722e59578770bb5b1442ffef285bef963c65faf6472ec2dcf4a728d5d352578354a1f83cfeb4c9deec6a2bc70cdff135aa72e08e951c80066de3402f82b8f99b649bf5551cc", "fa00ab0aa19213385ccf16eb2db353906c88b2b91145be8cc5857386b6a74c80");
    let pt = open_context(
        "222222222222222222222222222222222222222222222222",
        "v2",
        &ctx,
        &ct,
        &iv,
    )
    .unwrap();
    assert_eq!(pt, "ann@example.org".as_bytes());
}

#[test]
fn vector_context_fixed_v2() {
    let ctx = Context {
        purpose: "rout-subscriber-aes",
        padding: Padding::Fixed,
        schema_ver: 1,
        table: "subscribers",
        column: "email_enc",
        row_id: "row-1",
        subject_id: "owner-a",
    };
    assert_eq!(hex_encode(&context_aad("v2", &ctx)), "726f75742d6b72322d6374782d763200000002763200000002733100000013726f75742d737562736372696265722d61657300000005666978656400000001310000000b737562736372696265727300000009656d61696c5f656e6300000005726f772d31000000076f776e65722d61");
    let framed = frame_plaintext("ann@example.org".as_bytes(), Padding::Fixed).unwrap();
    assert_eq!(hex_encode(&framed), "0000000f616e6e406578616d706c652e6f7267000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
    let (ct, iv) = seal_context_deterministic(
        "222222222222222222222222222222222222222222222222",
        "v2",
        &ctx,
        &nonce("18191a1b1c1d1e1f20212223"),
        "ann@example.org".as_bytes(),
    )
    .unwrap();
    assert_eq!(ct, "kr2.v2.s1.YSyM5ZKyGgprACI8JmVv0tD2aNjDo2+PbFiAhPs7PEEJ8Tt/LHwNkVYczcvFX4ohcqb7g3OJlkSZ3ISflqdffVT+mVj/01+fFa/E10sO1ApzHIe//2izGTf+/QQn3p2ZoxcMXwmUHcD94qDS773++iCGrJpT49sFBvmJbWirjQyl4xUDcWihaqMUqHt8dUlD3k2+34tyC2SEQ1kxM9jo0lPlIuEimXME33kO6FTdqqiqlRkrY/K+Oje2GIBqtQ2PJl8qb8IAacPzciEwInNGGaUSfGDqY42mJincKhz91UqgtiuaLlrAgBtHTaBdvtTJJBUIgtdEbTa/NNGKrm23zCbJ27feHF1YDGHt+L4LM69eVUd7jDybjg//L1UpGUMriv0RqaFyCnPzopHF3sHduA==");
    assert_eq!(iv, "GBkaGxwdHh8gISIj");
    check_body(&ct, "612c8ce592b21a0a6b00223c26656fd2d0f668d8c3a36f8f6c588084fb3b3c4109f13b7f2c7c0d91561ccdcbc55f8a2172a6fb837389964499dc849f96a75f7d54fe9958ffd35f9f15afc4d74b0ed40a731c87bfff68b31937fefd0427de9d99a3170c5f09941dc0fde2a0d2efbdfefa2086ac9a53e3db0506f9896d68ab8d0ca5e315037168a16aa314a87b7c754943de4dbedf8b720b648443593133d8e8d253e522e122997304df790ee854ddaaa8aa95192b63f2be3a37b618806ab50d8f265f2a6fc20069c3f372213022734619a5127c60ea638da62629dc2a1cfdd54aa0b62b9a2e5ac0801b474da05dbed4c924150882d7446d36bf34d18aae6db7cc26c9dbb7de1c5d580c61edf8be0b33af", "5e55477b8c3c9b8e0fff2f552919432b8afd11a9a1720a73f3a291c5dec1ddb8");
    let pt = open_context(
        "222222222222222222222222222222222222222222222222",
        "v2",
        &ctx,
        &ct,
        &iv,
    )
    .unwrap();
    assert_eq!(pt, "ann@example.org".as_bytes());
}

#[test]
fn vector_context_padme_v1_unicode() {
    let ctx = Context {
        purpose: "rout-subscriber-aes",
        padding: Padding::Padme,
        schema_ver: 1,
        table: "subscribers",
        column: "email_enc",
        row_id: "row-1",
        subject_id: "owner-a",
    };
    assert_eq!(hex_encode(&context_aad("v1", &ctx)), "726f75742d6b72322d6374782d763200000002763100000002733100000013726f75742d737562736372696265722d616573000000057061646d6500000001310000000b737562736372696265727300000009656d61696c5f656e6300000005726f772d31000000076f776e65722d61");
    let framed = frame_plaintext("jona@exämple.brussels ✓".as_bytes(), Padding::Padme).unwrap();
    assert_eq!(hex_encode(&framed), "0000001a6a6f6e61406578c3a46d706c652e6272757373656c7320e29c9300000000000000000000000000000000000000000000000000000000000000000000");
    let (ct, iv) = seal_context_deterministic(
        "111111111111111111111111111111111111111111111111",
        "v1",
        &ctx,
        &nonce("070707070707070707070707"),
        "jona@exämple.brussels ✓".as_bytes(),
    )
    .unwrap();
    assert_eq!(ct, "kr2.v1.s1.bXH3i0ISO0fbdEpqSXmXH/Cmugr7yCZFlDspOde/43/HX2XQU1rEPWtavoKodjOHNNF0nfp8Sgg1SFSHXC6iY3AVb7bvNbJC+QHGsLGLL2r9iNYJkWJSRgHoHRuvdAsxAAMyz9lACvysxXsg0DZ7QQ==");
    assert_eq!(iv, "BwcHBwcHBwcHBwcH");
    check_body(&ct, "6d71f78b42123b47db744a6a4979971ff0a6ba0afbc82645943b2939d7bfe37fc75f65d0535ac43d6b5abe82a876338734d1749dfa7c4a08354854875c2ea26370156fb6ef35b242f901c6b0b18b2f6a", "fd88d6099162524601e81d1baf740b31000332cfd9400afcacc57b20d0367b41");
    let pt = open_context(
        "111111111111111111111111111111111111111111111111",
        "v1",
        &ctx,
        &ct,
        &iv,
    )
    .unwrap();
    assert_eq!(pt, "jona@exämple.brussels ✓".as_bytes());
}

#[test]
fn negatives_fail_closed() {
    let aad = free_form_aad("v2", "rout-subscriber-aes", "subscriber:owner-a:root");
    let (ct, iv) = seal_deterministic(
        "222222222222222222222222222222222222222222222222",
        "v2",
        "rout-subscriber-aes",
        &aad,
        &nonce("000102030405060708090a0b"),
        b"ann@example.org",
    )
    .unwrap();
    // Wrong material, wrong AAD, kid relabel, suite downgrade.
    assert_eq!(
        open(
            "333333333333333333333333333333333333333333333333",
            "v2",
            "rout-subscriber-aes",
            &aad,
            &ct,
            &iv
        ),
        Err(Error::CryptoMismatch)
    );
    let other_aad = free_form_aad("v2", "rout-subscriber-aes", "subscriber:owner-b:root");
    assert_eq!(
        open(
            "222222222222222222222222222222222222222222222222",
            "v2",
            "rout-subscriber-aes",
            &other_aad,
            &ct,
            &iv
        ),
        Err(Error::CryptoMismatch)
    );
    assert_eq!(
        open(
            "222222222222222222222222222222222222222222222222",
            "v1",
            "rout-subscriber-aes",
            &aad,
            &ct,
            &iv
        ),
        Err(Error::MalformedWire)
    );
    assert_eq!(
        open(
            "222222222222222222222222222222222222222222222222",
            "v2",
            "rout-subscriber-aes",
            &aad,
            &ct.replace(".s1.", ".s0."),
            &iv
        ),
        Err(Error::MalformedWire)
    );
    // Truncated body and non-canonical base64.
    assert!(open(
        "222222222222222222222222222222222222222222222222",
        "v2",
        "rout-subscriber-aes",
        &aad,
        &ct[..ct.len() - 4],
        &iv
    )
    .is_err());
    assert_eq!(
        open(
            "222222222222222222222222222222222222222222222222",
            "v2",
            "rout-subscriber-aes",
            &aad,
            &ct,
            "AAECAwQFBgcICQo"
        ),
        Err(Error::MalformedWire)
    );
}
