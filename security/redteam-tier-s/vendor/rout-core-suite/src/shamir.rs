//! Shamir k-of-n secret sharing over GF(256), one independent
//! polynomial per secret byte, evaluated with the branchless
//! arithmetic in [`crate::gf256`].
//!
//! Guarantees, stated exactly:
//! - Any `k` distinct shares reconstruct the secret exactly.
//! - `k - 1` shares give no information about the secret: for every
//!   candidate secret there is a polynomial through those shares with
//!   that constant term (the test suite constructs one explicitly).
//!   This is information-theoretic, not computational.
//! - [`combine`] refuses fewer than `k` shares at the API level too,
//!   so a caller cannot accidentally "reconstruct" garbage from
//!   `k - 1` shares and mistake it for the secret.
//! - More than `k` shares are cross-checked: every extra share must
//!   lie on the polynomial defined by the first `k`, otherwise
//!   [`Error::InconsistentShare`]. A single corrupted share in an
//!   over-threshold set is therefore detected, not silently averaged
//!   into a wrong secret. (With exactly `k` shares a corrupted share
//!   is undetectable by Shamir itself — that is what the checksummed
//!   human encoding in [`crate::encoding`] is for.)
//!
//! Randomness is caller-supplied (Sans-IO): [`split`] needs
//! `(k - 1) * secret.len()` uniform random bytes as polynomial
//! coefficients. Reused or biased coefficients destroy the k-1
//! guarantee. Share x-coordinates are 1..=n (never 0, which would be
//! the secret itself).

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::gf256;

pub const MAX_SHARES: u8 = 255;
pub const MAX_SECRET_LEN: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// k == 0, k > n, or n == 0.
    BadThreshold,
    /// Secret empty or longer than [`MAX_SECRET_LEN`].
    BadSecretLen,
    /// Coefficient buffer is not exactly `(k-1) * secret.len()`.
    BadRandomnessLen,
    /// Fewer than k shares were supplied to [`combine`].
    InsufficientShares,
    /// Two shares carry the same x-coordinate.
    DuplicateShare,
    /// A share has x == 0 or a y-length different from the others.
    MalformedShare,
    /// An over-threshold share does not lie on the polynomial.
    InconsistentShare,
}

/// One share. `y` is secret material: zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Share {
    pub x: u8,
    pub y: Vec<u8>,
}

impl Drop for Share {
    fn drop(&mut self) {
        self.y.zeroize();
    }
}

impl core::fmt::Debug for Share {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print share bytes: they are secret material and logs
        // are not a custody boundary.
        f.debug_struct("Share")
            .field("x", &self.x)
            .field("y_len", &self.y.len())
            .finish()
    }
}

/// Split `secret` into `n` shares, any `k` of which reconstruct it.
/// `randomness` must be exactly `(k - 1) * secret.len()` uniform
/// random bytes from the caller's CSPRNG.
pub fn split(secret: &[u8], k: u8, n: u8, randomness: &[u8]) -> Result<Vec<Share>, Error> {
    if k == 0 || n == 0 || k > n {
        return Err(Error::BadThreshold);
    }
    if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
        return Err(Error::BadSecretLen);
    }
    let coeff_len = (k as usize - 1) * secret.len();
    if randomness.len() != coeff_len {
        return Err(Error::BadRandomnessLen);
    }
    let mut shares = Vec::with_capacity(n as usize);
    for x in 1..=n {
        let mut y = Vec::with_capacity(secret.len());
        for (i, &s) in secret.iter().enumerate() {
            // Horner from the highest coefficient down. Coefficient
            // layout: randomness[(deg-1)*len + i] for degree `deg`.
            let mut acc: u8 = 0;
            let mut deg = k - 1;
            while deg >= 1 {
                let c = randomness[(deg as usize - 1) * secret.len() + i];
                acc = gf256::mul(acc, x) ^ c;
                deg -= 1;
            }
            acc = gf256::mul(acc, x) ^ s;
            y.push(acc);
        }
        shares.push(Share { x, y });
    }
    Ok(shares)
}

/// Lagrange basis value at point `at` for share `i` among `xs`.
/// Denominators are non-zero because x-coordinates are distinct and
/// the caller checks that before calling.
fn lagrange_basis(xs: &[u8], i: usize, at: u8) -> u8 {
    let mut num: u8 = 1;
    let mut den: u8 = 1;
    for (j, &xj) in xs.iter().enumerate() {
        if j == i {
            continue;
        }
        num = gf256::mul(num, at ^ xj);
        den = gf256::mul(den, xs[i] ^ xj);
    }
    gf256::div(num, den)
}

/// Evaluate the polynomial defined by `shares[..k]` at `at`, bytewise.
fn evaluate(shares: &[Share], k: usize, at: u8, out: &mut [u8]) {
    let xs: Vec<u8> = shares[..k].iter().map(|s| s.x).collect();
    for (i, share) in shares.iter().enumerate().take(k) {
        let basis = lagrange_basis(&xs, i, at);
        for (o, &y) in out.iter_mut().zip(share.y.iter()) {
            *o ^= gf256::mul(basis, y);
        }
    }
}

/// Reconstruct the secret from at least `k` shares. Extra shares
/// beyond `k` are verified against the polynomial (see module docs).
/// The returned secret is the caller's to zeroize.
pub fn combine(shares: &[Share], k: u8) -> Result<Vec<u8>, Error> {
    if k == 0 {
        return Err(Error::BadThreshold);
    }
    if shares.len() < k as usize {
        return Err(Error::InsufficientShares);
    }
    let len = shares[0].y.len();
    if len == 0 || len > MAX_SECRET_LEN {
        return Err(Error::MalformedShare);
    }
    for (i, s) in shares.iter().enumerate() {
        if s.x == 0 || s.y.len() != len {
            return Err(Error::MalformedShare);
        }
        if shares[..i].iter().any(|p| p.x == s.x) {
            return Err(Error::DuplicateShare);
        }
    }
    let k = k as usize;
    let mut secret = alloc::vec![0u8; len];
    evaluate(shares, k, 0, &mut secret);
    // Cross-check every over-threshold share against the polynomial.
    // Comparison accumulates differences over all bytes (no early
    // exit on the first mismatching byte).
    for extra in &shares[k..] {
        let mut expect = alloc::vec![0u8; len];
        evaluate(shares, k, extra.x, &mut expect);
        let mut diff: u8 = 0;
        for (a, b) in expect.iter().zip(extra.y.iter()) {
            diff |= a ^ b;
        }
        expect.zeroize();
        if diff != 0 {
            secret.zeroize();
            return Err(Error::InconsistentShare);
        }
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Deterministic byte source for tests only (xorshift64*).
    /// Production callers supply CSPRNG bytes; this exists so tests
    /// are reproducible without an OS RNG.
    fn test_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut s = seed | 1;
        (0..len)
            .map(|_| {
                s ^= s >> 12;
                s ^= s << 25;
                s ^= s >> 27;
                (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
            })
            .collect()
    }

    #[test]
    fn exact_k_recovers_for_many_shapes() {
        for (k, n) in [(1u8, 1u8), (1, 5), (2, 3), (3, 5), (5, 5), (4, 9), (7, 12)] {
            for slen in [1usize, 16, 32, 64] {
                let secret = test_bytes(0xA5A5 + slen as u64, slen);
                let rand = test_bytes(0x1234 + k as u64, (k as usize - 1) * slen);
                let shares = split(&secret, k, n, &rand).unwrap();
                assert_eq!(shares.len(), n as usize);
                // First k, last k, and all n (over-threshold check).
                assert_eq!(combine(&shares[..k as usize], k).unwrap(), secret);
                assert_eq!(
                    combine(&shares[n as usize - k as usize..], k).unwrap(),
                    secret
                );
                assert_eq!(combine(&shares, k).unwrap(), secret);
            }
        }
    }

    #[test]
    fn k_minus_1_is_refused_and_information_theoretically_empty() {
        let secret = test_bytes(7, 32);
        let rand = test_bytes(9, 2 * 32);
        let shares = split(&secret, 3, 5, &rand).unwrap();
        assert_eq!(combine(&shares[..2], 3), Err(Error::InsufficientShares));
        // Ambiguity construction: given only 2 shares of a 3-of-5
        // split of a 1-byte secret, EVERY candidate secret byte is
        // consistent with them. Solve for the quadratic through
        // (0, candidate), (x1, y1), (x2, y2) and check it reproduces
        // both shares. This is the k-1 guarantee made concrete.
        let one = split(&[0x42], 3, 5, &[0x11, 0x77]).unwrap();
        let (s1, s2) = (&one[0], &one[3]);
        for cand in 0u16..=255 {
            let cand = cand as u8;
            // Unknowns a (x^2 coeff), b (x coeff):
            // a*x1^2 ^ b*x1 = y1 ^ cand ; a*x2^2 ^ b*x2 = y2 ^ cand.
            let (x1, x2) = (s1.x, s2.x);
            let (r1, r2) = (s1.y[0] ^ cand, s2.y[0] ^ cand);
            // Eliminate b: multiply eq1 by x2, eq2 by x1, XOR.
            let a = gf256::div(
                gf256::mul(r1, x2) ^ gf256::mul(r2, x1),
                gf256::mul(gf256::mul(x1, x1), x2) ^ gf256::mul(gf256::mul(x2, x2), x1),
            );
            let b = gf256::div(r1 ^ gf256::mul(a, gf256::mul(x1, x1)), x1);
            let eval = |x: u8| gf256::mul(a, gf256::mul(x, x)) ^ gf256::mul(b, x) ^ cand;
            assert_eq!(eval(x1), s1.y[0]);
            assert_eq!(eval(x2), s2.y[0]);
        }
    }

    #[test]
    fn corrupted_extra_share_is_detected() {
        let secret = test_bytes(3, 32);
        let rand = test_bytes(4, 2 * 32);
        let mut shares = split(&secret, 3, 5, &rand).unwrap();
        shares[4].y[0] ^= 1;
        assert_eq!(combine(&shares, 3), Err(Error::InconsistentShare));
        // The first k alone still recover (corruption was extra).
        assert_eq!(combine(&shares[..3], 3).unwrap(), secret);
    }

    #[test]
    fn malformed_inputs_rejected() {
        assert_eq!(split(&[1], 0, 3, &[]), Err(Error::BadThreshold));
        assert_eq!(split(&[1], 4, 3, &[0; 3]), Err(Error::BadThreshold));
        assert_eq!(split(&[], 1, 1, &[]), Err(Error::BadSecretLen));
        assert_eq!(split(&[1, 2], 2, 3, &[0]), Err(Error::BadRandomnessLen));
        let shares = split(&[9u8; 4], 2, 3, &[5u8; 4]).unwrap();
        let dup = vec![shares[0].clone(), shares[0].clone()];
        assert_eq!(combine(&dup, 2), Err(Error::DuplicateShare));
        let zero_x = vec![
            Share {
                x: 0,
                y: vec![1, 2, 3, 4],
            },
            shares[1].clone(),
        ];
        assert_eq!(combine(&zero_x, 2), Err(Error::MalformedShare));
    }

    #[test]
    fn debug_never_prints_share_bytes() {
        let shares = split(&[0xAB; 8], 2, 2, &[0xCD; 8]).unwrap();
        let dbg = alloc::format!("{:?}", shares[0]);
        assert!(!dbg.contains("171") && !dbg.contains("ab"));
        assert!(dbg.contains("y_len: 8"));
    }
}
