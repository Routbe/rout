use rout_ceremony_vss::feldman::*;

/// Deterministic PRNG for tests only (xorshift64*). Production
/// coefficients come from the air-gapped machine's CSPRNG.
struct Rng(u64);
impl Rng {
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len)
            .map(|_| {
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
            })
            .collect()
    }
}

#[test]
fn random_1200_cases_verify_forge_reject_combine() {
    let mut rng = Rng(0x000B_10CB_2026_1230);
    let mut verified = 0usize;
    let mut forged_rejected = 0usize;
    for case in 0..1200 {
        // Rotate shapes; 2-of-3 (the ceremony shape) dominates.
        let (k, n) = match case % 6 {
            0 => (3u8, 5u8),
            1 => (2, 5),
            2 => (3, 3),
            _ => (2, 3),
        };
        let seed_len = [16usize, 32, 32, 64][case % 4];
        let seed = rng.bytes(seed_len);
        let limbs = seed_len / 16;
        let rand = rng.bytes((k as usize - 1) * limbs * 64);
        let (shares, commitments) = deal(&seed, k, n, &rand).unwrap();
        // Every share verifies alone: zero reconstruction.
        for s in &shares {
            verify_share(s, &commitments).unwrap();
            verified += 1;
        }
        verify_set(&shares, &commitments).unwrap();
        // Forgery 1: flip one bit in one limb.
        let mut forged = shares[0].clone();
        forged.y[0][0] ^= 1;
        assert_eq!(verify_share(&forged, &commitments), Err(Error::ForgedShare));
        // Forgery 2: another custodian's y under this x.
        let mut swapped = shares[0].clone();
        swapped.y = shares[1].y.clone();
        assert_eq!(
            verify_share(&swapped, &commitments),
            Err(Error::ForgedShare)
        );
        // Forgery 3: honest share from a DIFFERENT dealing.
        let seed2 = rng.bytes(seed_len);
        let rand2 = rng.bytes((k as usize - 1) * limbs * 64);
        let (other, _) = deal(&seed2, k, n, &rand2).unwrap();
        assert_eq!(
            verify_share(&other[0], &commitments),
            Err(Error::ForgedShare)
        );
        forged_rejected += 3;
        // Any k-subset (first, last, all) reconstructs exactly.
        assert_eq!(
            combine_verified(&shares[..k as usize], &commitments).unwrap(),
            seed
        );
        assert_eq!(
            combine_verified(&shares[n as usize - k as usize..], &commitments).unwrap(),
            seed
        );
        assert_eq!(combine_verified(&shares, &commitments).unwrap(), seed);
        // Forged share inside a combine set aborts, never poisons.
        let mut poisoned = shares[..k as usize].to_vec();
        poisoned[0].y[0][31] ^= 0x40;
        assert!(combine_verified(&poisoned, &commitments).is_err());
    }
    assert!(verified >= 3600, "verified={verified}");
    assert_eq!(forged_rejected, 3600);
    println!("cases=1200 shares_verified={verified} forgeries_rejected={forged_rejected}");
}

#[test]
fn dealer_inconsistency_caught_without_reconstruction() {
    // Dealer deals seed A, then hands custodian 3 a share of seed B
    // under A's commitments. Custodian 3 catches it alone.
    let mut rng = Rng(42);
    let seed_a = rng.bytes(32);
    let (shares_a, comm_a) = deal(&seed_a, 2, 3, &rng.bytes(128)).unwrap();
    let seed_b = rng.bytes(32);
    let (shares_b, _) = deal(&seed_b, 2, 3, &rng.bytes(128)).unwrap();
    assert!(verify_share(&shares_a[0], &comm_a).is_ok());
    assert_eq!(verify_share(&shares_b[2], &comm_a), Err(Error::ForgedShare));
    // Tampered commitment also fails closed.
    let mut comm_bad = comm_a.clone();
    comm_bad.limbs[0][1][0] ^= 1;
    assert!(verify_share(&shares_a[0], &comm_bad).is_err());
}

#[test]
fn malformed_and_threshold_rules() {
    let mut rng = Rng(7);
    let seed = rng.bytes(32);
    assert_eq!(deal(&seed, 0, 3, &[]).unwrap_err(), Error::BadThreshold);
    assert_eq!(
        deal(&seed, 4, 3, &rng.bytes(384)).unwrap_err(),
        Error::BadThreshold
    );
    assert_eq!(
        deal(&[1u8; 20], 2, 3, &rng.bytes(128)).unwrap_err(),
        Error::BadSeedLen
    );
    assert_eq!(
        deal(&seed, 2, 3, &rng.bytes(64)).unwrap_err(),
        Error::BadRandomnessLen
    );
    let (shares, comm) = deal(&seed, 2, 3, &rng.bytes(128)).unwrap();
    assert_eq!(
        combine_verified(&shares[..1], &comm).unwrap_err(),
        Error::InsufficientShares
    );
    let dup = vec![shares[0].clone(), shares[0].clone()];
    assert_eq!(
        combine_verified(&dup, &comm).unwrap_err(),
        Error::DuplicateShare
    );
    let mut zero_x = shares[0].clone();
    zero_x.x = 0;
    assert_eq!(verify_share(&zero_x, &comm), Err(Error::MalformedShare));
    // Non-canonical scalar encoding (>= l) is malformed, not forged.
    let mut noncanon = shares[0].clone();
    noncanon.y[0] = [0xff; 32];
    assert_eq!(verify_share(&noncanon, &comm), Err(Error::MalformedShare));
    // Debug never prints share bytes.
    let dbg = format!("{:?}", shares[0]);
    assert!(dbg.contains("limbs: 2") && !dbg.contains(&format!("{:02x}", shares[0].y[0][0])));
}

#[test]
fn degenerate_and_empty_commitments_rejected() {
    // Regression (Blok B verify): an empty commitment set used to
    // verify any empty share vacuously, k=1 dealt share==seed, and
    // a zero coefficient (identity commitment) silently lowered
    // the threshold. All must fail closed.
    let empty_share = Share { x: 1, y: vec![] };
    let empty_comm = Commitments {
        k: 2,
        limbs: vec![],
    };
    assert_eq!(
        verify_share(&empty_share, &empty_comm),
        Err(Error::MalformedCommitment)
    );
    assert_eq!(
        combine_verified(
            &[empty_share.clone(), Share { x: 2, y: vec![] }],
            &empty_comm
        ),
        Err(Error::MalformedCommitment)
    );
    let mut rng = Rng(99);
    let seed = rng.bytes(32);
    assert_eq!(deal(&seed, 1, 3, &[]).unwrap_err(), Error::BadThreshold);
    // Zero seed limb -> identity C0 -> refused at deal time.
    let mut zero_limb = vec![0u8; 16];
    zero_limb.extend_from_slice(&rng.bytes(16));
    assert_eq!(
        deal(&zero_limb, 2, 3, &rng.bytes(128)).unwrap_err(),
        Error::DegenerateCommitment
    );
    // Identity commitment injected into a valid set -> refused,
    // not merely a forged-share mismatch.
    let (shares, mut comm) = deal(&seed, 2, 3, &rng.bytes(128)).unwrap();
    comm.limbs[0][1] = [0u8; 32]; // Ristretto identity encoding
    assert_eq!(
        verify_share(&shares[0], &comm),
        Err(Error::DegenerateCommitment)
    );
    // 3-limb shape (48 B seed) is not a supported shape.
    let (shares, mut comm) = deal(&seed, 2, 3, &rng.bytes(128)).unwrap();
    comm.limbs.push(comm.limbs[0].clone());
    let mut share3 = shares[0].clone();
    share3.y.push(shares[0].y[0]);
    assert_eq!(
        verify_share(&share3, &comm),
        Err(Error::MalformedCommitment)
    );
}
