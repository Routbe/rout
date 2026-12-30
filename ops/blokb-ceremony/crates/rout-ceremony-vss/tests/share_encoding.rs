//! Steel share encoding tests: two BIP350 Bech32m chunks of
//! 76 chars each (never one 138-char string outside the BIP350
//! 4-error-detection guarantee), uppercase-valid, roundtrip, and
//! 1-4 character typo detection per half.

use rout_ceremony_vss::feldman::{combine_verified, deal};
use rout_ceremony_vss::share_encoding::{
    decode, decode_and_verify, encode, Error, CHUNK_LEN, CHUNK_LEN_MAX,
};

/// Deterministic PRNG for tests only (xorshift64*), same style as
/// tests/feldman.rs. Fake seeds only.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() >> 56) as u8).collect()
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn deal_2of3(
    rng: &mut Rng,
) -> (
    Vec<u8>,
    Vec<rout_ceremony_vss::feldman::Share>,
    rout_ceremony_vss::feldman::Commitments,
) {
    let seed = rng.bytes(32);
    let rand = rng.bytes(128); // (k-1) * limbs * 64 = 1 * 2 * 64
    let (shares, commitments) = deal(&seed, 2, 3, &rand).unwrap();
    (seed, shares, commitments)
}

#[test]
fn independent_reference_vector() {
    // Payload: version=1, x=3, chunk 0x20/0x21, shape 0x22,
    // tag 01020304, y = 0..30,0 / 32..62,0 (last byte 0 keeps
    // the scalar canonical). Expected strings were
    // produced by an independent Python implementation of the
    // BIP173/BIP350 pseudocode, not by this crate: this pins the
    // charset order, HRP expansion, regrouping and the Bech32m
    // constant 0x2bc830a3 against a second implementation.
    // (y here is not a dealt share, so decode only, no verify.)
    let a = "ROUTA1QYPJQGSPQGPSGQQPQGPSGPGXQUYQJZSTPSXSURCSZYFPX9Q4ZCT3SXG6RVWP68SQFNTNKC";
    let b = "ROUTB1QYPJZGSPQGPSGGPPYG3JGFFXYU5ZJ23T9SKJUTESXYERXDP4XCMNSWF68V7R60SQPPZHLA";
    assert_eq!(a.len(), CHUNK_LEN);
    assert_eq!(b.len(), CHUNK_LEN);
    let decoded = decode(a, b).unwrap();
    assert_eq!(decoded.share.x, 3);
    assert_eq!(decoded.k, 2);
    assert_eq!(decoded.tag, [1, 2, 3, 4]);
    assert_eq!(
        decoded.share.y[0],
        core::array::from_fn(|i| if i < 31 { i as u8 } else { 0 })
    );
    assert_eq!(
        decoded.share.y[1],
        core::array::from_fn(|i| if i < 31 { (i + 32) as u8 } else { 0 })
    );
    // Same payload checksummed with the BIP173 Bech32 constant 1
    // instead of Bech32m: must be rejected as a bad checksum.
    let bech32_a = "ROUTA1QYPJQGSPQGPSGQQPQGPSGPGXQUYQJZSTPSXSURCSZYFPX9Q4ZCT3SXG6RVWP68SQU0MLN6";
    assert_eq!(decode(bech32_a, b), Err(Error::BadChecksum));
}

#[test]
fn roundtrip_uppercase_shape_and_reconstruction() {
    let mut rng = Rng(0x0BE3_2026_1230_0001);
    for case in 0..300 {
        let (seed, shares, commitments) = deal_2of3(&mut rng);
        // Steel slot is share x=3; also rotate over all shares.
        let share = &shares[case % 3];
        let [a, b] = encode(share, &commitments).unwrap();
        for (chunk, hrp) in [(&a, "ROUTA1"), (&b, "ROUTB1")] {
            assert_eq!(chunk.len(), CHUNK_LEN);
            assert!(chunk.len() <= CHUNK_LEN_MAX && chunk.len() <= 90);
            assert!(chunk.starts_with(hrp), "{chunk}");
            assert!(
                chunk
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()),
                "encoder output must be all-uppercase: {chunk}"
            );
        }
        // Uppercase roundtrip, exact share back.
        let decoded = decode_and_verify(&a, &b, &commitments).unwrap();
        assert_eq!(decoded.share.x, share.x);
        assert_eq!(decoded.share.y, share.y);
        assert_eq!(decoded.k, 2);
        // Lowercase transcription of the same plate also decodes.
        let lower = decode_and_verify(&a.to_lowercase(), &b.to_lowercase(), &commitments).unwrap();
        assert_eq!(lower.share.y, share.y);
        // Chunks supplied B-then-A: HRP index decides, still fine.
        let swapped = decode_and_verify(&b, &a, &commitments).unwrap();
        assert_eq!(swapped.share.y, share.y);
        // The decoded steel share reconstructs with one other share.
        let other = shares.iter().find(|s| s.x != share.x).unwrap();
        assert_eq!(
            combine_verified(&[decoded.share.clone(), other.clone()], &commitments).unwrap(),
            seed
        );
    }
    println!("roundtrip cases=300 chunks=600 len_each={CHUNK_LEN}");
}

#[test]
fn encoder_and_acceptance_gate_fail_closed() {
    let mut rng = Rng(0x0BE3_2026_1230_0002);
    let (_seed, shares, commitments) = deal_2of3(&mut rng);
    let steel = &shares[2];
    let [a, b] = encode(steel, &commitments).unwrap();

    // Forged share is never encoded.
    let mut forged = steel.clone();
    forged.y[0][0] ^= 1;
    assert_eq!(encode(&forged, &commitments), Err(Error::ForgedShare));

    // 16-byte and 64-byte seeds are outside this format version.
    for seed_len in [16usize, 64] {
        let seed = rng.bytes(seed_len);
        let limbs = seed_len / 16;
        let rand = rng.bytes(limbs * 64);
        let (s, c) = deal(&seed, 2, 3, &rand).unwrap();
        assert_eq!(
            encode(&s[2], &c),
            Err(Error::BadShape),
            "seed_len={seed_len}"
        );
    }

    // A+A / B+B refused; mixed halves from another dealing and
    // from another share of the same dealing refused.
    assert_eq!(decode(&a, &a), Err(Error::DuplicateChunk));
    assert_eq!(decode(&b, &b), Err(Error::DuplicateChunk));
    let (_s2, shares2, commitments2) = deal_2of3(&mut rng);
    let [_a2, b2] = encode(&shares2[2], &commitments2).unwrap();
    assert_eq!(decode(&a, &b2), Err(Error::ChunkMismatch));
    let [_a1, b1] = encode(&shares[0], &commitments).unwrap();
    assert_eq!(decode(&a, &b1), Err(Error::ChunkMismatch));

    // Whole plate from another dealing: decodes as text, but the
    // acceptance gate (tag + Feldman) refuses it here.
    let [a2, b2] = encode(&shares2[2], &commitments2).unwrap();
    assert!(decode(&a2, &b2).is_ok());
    assert!(decode_and_verify(&a2, &b2, &commitments).is_err());

    // Mixed case, wrong length, excluded charset letters.
    let mut mixed = a.clone();
    mixed.replace_range(10..11, &a[10..11].to_lowercase());
    assert_eq!(decode(&mixed, &b), Err(Error::MixedCase));
    assert_eq!(decode(&a[..75], &b), Err(Error::BadLength));
    // '1' in the data part moves the last-separator position.
    let mut s = a.clone();
    s.replace_range(20..21, "1");
    assert_eq!(decode(&s, &b), Err(Error::BadSeparator));
    for bad in ['B', 'I', 'O'] {
        let mut s = a.clone();
        s.replace_range(20..21, &bad.to_string());
        assert_eq!(decode(&s, &b), Err(Error::BadCharset), "char {bad}");
    }
}

/// Replace the char at `pos` with `c` (must differ).
fn substituted(s: &str, pos: usize, c: u8) -> String {
    let mut bytes = s.as_bytes().to_vec();
    assert_ne!(bytes[pos], c);
    bytes[pos] = c;
    String::from_utf8(bytes).unwrap()
}

#[test]
fn typo_detection_1_to_4_chars_per_half() {
    let mut rng = Rng(0x0BE3_2026_1230_0003);
    let (_seed, shares, commitments) = deal_2of3(&mut rng);
    let chunks = encode(&shares[2], &commitments).unwrap();
    const CHARSET_UPPER: &[u8; 32] = b"QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";
    const ALNUM_UPPER: &[u8; 36] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    let mut counts = [0usize; 5]; // index = number of typo chars

    for half in 0..2 {
        let good = &chunks[half];
        let other = &chunks[1 - half];
        let decode_pair = |mutated: &str| {
            if half == 0 {
                decode(mutated, other)
            } else {
                decode(other, mutated)
            }
        };

        // 1-char typos: EXHAUSTIVE. Every position (HRP,
        // separator, data, checksum) x every other alphanumeric.
        for pos in 0..CHUNK_LEN {
            for &c in ALNUM_UPPER {
                if c == good.as_bytes()[pos] {
                    continue;
                }
                let mutated = substituted(good, pos, c);
                assert!(
                    decode_pair(&mutated).is_err(),
                    "1-char typo accepted: half={half} pos={pos} {good} -> {mutated}"
                );
                counts[1] += 1;
            }
        }

        // Adjacent transpositions (a classic stamping/read-back
        // typo, 2 chars): exhaustive over positions.
        for pos in 0..CHUNK_LEN - 1 {
            if good.as_bytes()[pos] == good.as_bytes()[pos + 1] {
                continue;
            }
            let mut bytes = good.as_bytes().to_vec();
            bytes.swap(pos, pos + 1);
            let mutated = String::from_utf8(bytes).unwrap();
            assert!(
                decode_pair(&mutated).is_err(),
                "transposition accepted at {pos}"
            );
        }

        // Insertion / deletion of one char: fixed length catches
        // every position (this also neutralises the BIP173
        // insertion weakness that BIP350 was created for).
        for pos in 0..CHUNK_LEN {
            let mut deleted = good.clone();
            deleted.remove(pos);
            assert_eq!(decode_pair(&deleted), Err(Error::BadLength));
            let mut inserted = good.clone();
            inserted.insert(pos, 'Q');
            assert_eq!(decode_pair(&inserted), Err(Error::BadLength));
        }

        // 2, 3 and 4-char typos in the data+checksum region:
        // deterministic random sample, distinct positions,
        // substitution always to a different charset char.
        // BIP350 guarantees detection of up to 4 errors at this
        // length (76 <= 90); the sample is the regression net,
        // the guarantee is the proof.
        for (errors, count) in counts.iter_mut().enumerate().skip(2).take(3) {
            for _case in 0..4000 {
                let mut positions: Vec<usize> = Vec::new();
                while positions.len() < errors {
                    let pos = 6 + rng.below(CHUNK_LEN - 6);
                    if !positions.contains(&pos) {
                        positions.push(pos);
                    }
                }
                let mut mutated = good.clone();
                for &pos in &positions {
                    let orig = mutated.as_bytes()[pos];
                    let mut c = CHARSET_UPPER[rng.below(32)];
                    while c == orig {
                        c = CHARSET_UPPER[rng.below(32)];
                    }
                    mutated = substituted(&mutated, pos, c);
                }
                assert!(
                    decode_pair(&mutated).is_err(),
                    "{errors}-char typo accepted: half={half} {good} -> {mutated}"
                );
                *count += 1;
            }
        }
    }
    println!(
        "typo cases rejected: 1-char exhaustive={} 2-char={} 3-char={} 4-char={} (both halves)",
        counts[1], counts[2], counts[3], counts[4]
    );
    assert_eq!(counts[1], 2 * CHUNK_LEN * 35);
    assert_eq!(counts[2], 8000);
    assert_eq!(counts[3], 8000);
    assert_eq!(counts[4], 8000);
}
