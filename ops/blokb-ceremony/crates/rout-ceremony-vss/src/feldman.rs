//! Feldman verifiable secret sharing over Ristretto255.
//!
//! Why not GF(256) (the existing `rout-core-suite` Shamir)? Feldman
//! commitments need a homomorphic group: `C_j = a_j * G`, share check
//! `y * G == sum_j x^j * C_j`. GF(256) has no such group, so hash
//! commitments there can only bind a share to what a dealer published,
//! never prove all shares lie on ONE polynomial (the honest limit the
//! Tier-S ceremony kit already states). Here the polynomial lives in
//! the Ristretto255 scalar field (prime order `l ~ 2^252`), so:
//!
//! - **Per-share, zero-reconstruction verification.** One share plus
//!   the published commitments proves that share lies on the committed
//!   polynomial. No other share, no reconstruction, no secret.
//! - **Dealer binding.** Every share that verifies against the same
//!   commitment set lies on the same polynomial (binding under the
//!   discrete-log assumption in Ristretto255). A dealer who hands out
//!   inconsistent shares is caught by the first custodian who checks.
//! - **Forged-share rejection.** Any `y' != y` fails the equation
//!   unless the forger solves a discrete log.
//!
//! Seed encoding: a 32-byte seed does not fit one scalar (`l < 2^252`,
//! reduction would be lossy), so the seed is split into 16-byte limbs,
//! each an exact scalar `< 2^128 < l`, one polynomial per limb.
//! Supported seed lengths: 16, 32, 64 bytes (1, 2, 4 limbs). This is
//! exact: reconstruction returns the seed bit-for-bit.
//!
//! Honest limits, stated exactly:
//! - Feldman `C_0 = s * G` leaks a public image of each limb. For a
//!   uniform 128-bit limb that enables no feasible guessing, but it
//!   does let anyone confirm a guessed limb. Low-entropy secrets must
//!   NOT use Feldman; use Pedersen (blinding polynomial, hiding `C_0`)
//!   — specified as the upgrade path in `spec/SPEC-2OF3-ROOT.md`, not
//!   implemented here, and not claimed.
//! - `k - 1` shares plus commitments still reveal nothing about `s`
//!   beyond `s * G` (computational, DL), unlike plain Shamir's
//!   information-theoretic guarantee. That trade is the price of
//!   verifiability and is right for a high-entropy root seed.
//! - Randomness is caller-supplied (Sans-IO): 64 uniform bytes per
//!   non-constant coefficient per limb. Reused/biased coefficients
//!   destroy secrecy. The ceremony supplies them from the air-gapped
//!   machine's CSPRNG; tests supply a seeded PRNG and say so.

extern crate alloc;
use alloc::vec::Vec;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use zeroize::Zeroize;

pub const LIMB_LEN: usize = 16;
pub const MAX_SHARES: u8 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    BadThreshold,
    BadSeedLen,
    BadRandomnessLen,
    InsufficientShares,
    DuplicateShare,
    MalformedShare,
    MalformedCommitment,
    /// Share does not satisfy the Feldman equation.
    ForgedShare,
    /// A coefficient is zero: its commitment is the identity and the
    /// effective threshold is lower than `k` (for `k=2`, `a_1=0`
    /// makes every share equal the seed). Dealer must resample.
    DegenerateCommitment,
}

/// Pure shape validation, separated so Kani can prove it without
/// dragging Ristretto arithmetic into CBMC. A commitment set is
/// well-formed iff `2 <= k <= MAX_SHARES`, the limb count is one of
/// the supported seed shapes (1, 2 or 4 limbs = 16/32/64 B; an empty
/// set must never verify vacuously), and every limb row holds
/// exactly `k` commitments.
pub fn commitments_shape_ok(k: u8, limb_count: usize, row_lens: &[usize]) -> bool {
    (2..=MAX_SHARES).contains(&k)
        && matches!(limb_count, 1 | 2 | 4)
        && row_lens.len() == limb_count
        && row_lens.iter().all(|&len| len == k as usize)
}

/// Pure `deal` parameter validation (Kani-provable, see above).
/// `k >= 2`: threshold 1 is not sharing, the sole share IS the seed.
pub fn deal_params_ok(seed_len: usize, k: u8, n: u8, randomness_len: usize) -> bool {
    matches!(seed_len, 16 | 32 | 64)
        && k >= 2
        && n >= k
        && n <= MAX_SHARES
        && randomness_len == (k as usize - 1) * (seed_len / LIMB_LEN) * 64
}

/// Published commitments: `commitments[limb][j] = a_{limb,j} * G`,
/// compressed Ristretto points, `j = 0..k`. Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commitments {
    pub k: u8,
    pub limbs: Vec<Vec<[u8; 32]>>,
}

/// One custodian's share. `y[limb]` is a canonical scalar encoding.
/// Secret material: zeroized on drop, never Debug-printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Share {
    pub x: u8,
    pub y: Vec<[u8; 32]>,
}
impl Drop for Share {
    fn drop(&mut self) {
        for limb in self.y.iter_mut() {
            limb.zeroize();
        }
    }
}
impl core::fmt::Debug for Share {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Share")
            .field("x", &self.x)
            .field("limbs", &self.y.len())
            .finish()
    }
}

fn limb_scalar(limb: &[u8]) -> Scalar {
    let mut b = [0u8; 32];
    b[..LIMB_LEN].copy_from_slice(limb);
    // Value < 2^128 < l, so this is exact, never a reduction.
    Scalar::from_bytes_mod_order(b)
}

fn coeff_scalar(wide: &[u8]) -> Scalar {
    let mut b = [0u8; 64];
    b.copy_from_slice(wide);
    Scalar::from_bytes_mod_order_wide(&b)
}

/// Deal `seed` (16/32/64 B) into `n` shares, threshold `k`, with
/// Feldman commitments. `randomness` is exactly
/// `(k-1) * limbs * 64` uniform bytes.
pub fn deal(
    seed: &[u8],
    k: u8,
    n: u8,
    randomness: &[u8],
) -> Result<(Vec<Share>, Commitments), Error> {
    if !matches!(seed.len(), 16 | 32 | 64) {
        return Err(Error::BadSeedLen);
    }
    if k < 2 || n < k || n > MAX_SHARES {
        return Err(Error::BadThreshold);
    }
    let limbs = seed.len() / LIMB_LEN;
    if randomness.len() != (k as usize - 1) * limbs * 64 {
        return Err(Error::BadRandomnessLen);
    }
    debug_assert!(deal_params_ok(seed.len(), k, n, randomness.len()));
    // coeffs[limb][j], j=0 is the secret limb.
    let mut coeffs: Vec<Vec<Scalar>> = Vec::with_capacity(limbs);
    for limb in 0..limbs {
        let mut row = Vec::with_capacity(k as usize);
        row.push(limb_scalar(&seed[limb * LIMB_LEN..(limb + 1) * LIMB_LEN]));
        for j in 1..k as usize {
            let off = ((limb * (k as usize - 1)) + (j - 1)) * 64;
            row.push(coeff_scalar(&randomness[off..off + 64]));
        }
        coeffs.push(row);
    }
    // A zero coefficient (zero seed limb or a_1=0 from biased/reused
    // randomness) collapses the threshold; refuse to deal it.
    if coeffs.iter().flatten().any(|a| *a == Scalar::ZERO) {
        for row in coeffs.iter_mut() {
            for a in row.iter_mut() {
                *a = Scalar::ZERO;
            }
        }
        return Err(Error::DegenerateCommitment);
    }
    let commitments = Commitments {
        k,
        limbs: coeffs
            .iter()
            .map(|row| {
                row.iter()
                    .map(|a| (a * RISTRETTO_BASEPOINT_POINT).compress().to_bytes())
                    .collect()
            })
            .collect(),
    };
    let mut shares = Vec::with_capacity(n as usize);
    for x in 1..=n {
        let xs = Scalar::from(x as u64);
        let mut y = Vec::with_capacity(limbs);
        for row in &coeffs {
            // Horner.
            let mut acc = Scalar::ZERO;
            for a in row.iter().rev() {
                acc = acc * xs + a;
            }
            y.push(acc.to_bytes());
        }
        shares.push(Share { x, y });
    }
    for row in coeffs.iter_mut() {
        for a in row.iter_mut() {
            *a = Scalar::ZERO;
        }
    }
    Ok((shares, commitments))
}

fn parse_share_scalar(bytes: &[u8; 32]) -> Result<Scalar, Error> {
    let opt = Scalar::from_canonical_bytes(*bytes);
    if opt.is_some().into() {
        Ok(opt.unwrap())
    } else {
        Err(Error::MalformedShare)
    }
}

fn parse_point(bytes: &[u8; 32]) -> Result<RistrettoPoint, Error> {
    CompressedRistretto(*bytes)
        .decompress()
        .ok_or(Error::MalformedCommitment)
}

/// Zero-reconstruction verification of ONE share against the published
/// commitments: `y_l * G == sum_j x^j * C_{l,j}` for every limb `l`.
/// Needs no other share and reveals nothing about the seed.
pub fn verify_share(share: &Share, commitments: &Commitments) -> Result<(), Error> {
    if share.x == 0 || share.x > MAX_SHARES {
        return Err(Error::MalformedShare);
    }
    let row_lens: Vec<usize> = commitments.limbs.iter().map(|r| r.len()).collect();
    if share.y.len() != commitments.limbs.len()
        || !commitments_shape_ok(commitments.k, commitments.limbs.len(), &row_lens)
    {
        return Err(Error::MalformedCommitment);
    }
    let xs = Scalar::from(share.x as u64);
    // Evaluate EVERY limb before deciding: an early exit on limb 0
    // would make accept/reject timing depend on which limb forged.
    let mut forged = false;
    for (limb, row) in commitments.limbs.iter().enumerate() {
        let y = parse_share_scalar(&share.y[limb])?;
        // RHS by Horner over points: ((C_{k-1})*x + C_{k-2})*x + ... + C_0
        let mut rhs = RistrettoPoint::default();
        for c in row.iter().rev() {
            let point = parse_point(c)?;
            if point == RistrettoPoint::default() {
                return Err(Error::DegenerateCommitment);
            }
            rhs = rhs * xs + point;
        }
        if y * RISTRETTO_BASEPOINT_POINT != rhs {
            forged = true;
        }
    }
    if forged {
        return Err(Error::ForgedShare);
    }
    Ok(())
}

/// Verify a whole set against one commitment set. If every share
/// verifies, all lie on the SAME polynomial per limb (dealer binding);
/// this is the ceremony's consistency proof without reconstruction.
pub fn verify_set(shares: &[Share], commitments: &Commitments) -> Result<(), Error> {
    for (i, s) in shares.iter().enumerate() {
        if shares[..i].iter().any(|p| p.x == s.x) {
            return Err(Error::DuplicateShare);
        }
        verify_share(s, commitments)?;
    }
    Ok(())
}

/// Reconstruct the seed from at least `k` shares, but only after every
/// supplied share verifies against the commitments. A forged share in
/// the set aborts reconstruction instead of poisoning it. Extra shares
/// beyond `k` are verified too, then ignored for interpolation.
pub fn combine_verified(shares: &[Share], commitments: &Commitments) -> Result<Vec<u8>, Error> {
    let k = commitments.k as usize;
    let row_lens: Vec<usize> = commitments.limbs.iter().map(|r| r.len()).collect();
    if !commitments_shape_ok(commitments.k, commitments.limbs.len(), &row_lens) {
        return Err(Error::MalformedCommitment);
    }
    if shares.len() < k {
        return Err(Error::InsufficientShares);
    }
    verify_set(shares, commitments)?;
    let limbs = commitments.limbs.len();
    let use_shares = &shares[..k];
    let mut seed = alloc::vec![0u8; limbs * LIMB_LEN];
    for limb in 0..limbs {
        // Lagrange at 0.
        let mut acc = Scalar::ZERO;
        for (i, s) in use_shares.iter().enumerate() {
            let xi = Scalar::from(s.x as u64);
            let mut num = Scalar::ONE;
            let mut den = Scalar::ONE;
            for (j, t) in use_shares.iter().enumerate() {
                if i == j {
                    continue;
                }
                let xj = Scalar::from(t.x as u64);
                num *= -xj;
                den *= xi - xj;
            }
            acc += parse_share_scalar(&s.y[limb])? * num * den.invert();
        }
        let bytes = acc.to_bytes();
        // Honest shares reconstruct a <2^128 limb; anything else means
        // the commitments were not dealt from a limb-encoded seed.
        if bytes[LIMB_LEN..].iter().any(|&b| b != 0) {
            seed.zeroize();
            return Err(Error::MalformedCommitment);
        }
        seed[limb * LIMB_LEN..(limb + 1) * LIMB_LEN].copy_from_slice(&bytes[..LIMB_LEN]);
    }
    Ok(seed)
}
