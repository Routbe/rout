//! M-of-N Shamir secret sharing over GF(256) (AES field, poly 0x11b),
//! for the offline hardware root-of-trust ceremony.
//!
//! Design intent (full ceremony in the Spoor 2 doc): the ROUT root seed
//! exists in plaintext only inside the offline ceremony machine. It is
//! split into N shares; each share is sealed to a distinct hardware
//! holder (HSM partition / FIDO2 token with a resident key / sealed
//! envelope in a separate location). Any M shares reconstruct; M-1
//! shares give zero information about a uniform secret. Rotation =
//! re-split with fresh coefficients (proactive refresh) or a full new
//! root with a transparency-logged rollover, never "edit a share".
//!
//! PoC limits, explicit: coefficients are caller-supplied (the ceremony
//! machine must feed them from a vetted CSPRNG; tests use fixed bytes),
//! shares are raw bytes (production: SLIP-0039-style checksummed
//! encoding + per-share MAC bound to the ceremony transcript), and this
//! module does not talk to any HSM/FIDO2 device.

use zeroize::Zeroize;

#[derive(Debug, PartialEq, Eq)]
pub enum ShamirError {
    BadThreshold,
    TooManyShares,
    EmptySecret,
    CoefficientLength,
    DuplicateShare,
    ZeroShareIndex,
    ShareLengthMismatch,
    NotEnoughShares,
    InconsistentShare,
}

impl std::fmt::Display for ShamirError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ShamirError {}

// GF(256) arithmetic with generator 3 (AES Rijndael field).
const fn build_tables() -> ([u8; 256], [u8; 256]) {
    let mut exp = [0u8; 256];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        // Multiply by generator 3: x*3 = x ^ (x<<1 reduced).
        let mut x2 = x << 1;
        if x2 & 0x100 != 0 {
            x2 ^= 0x11b;
        }
        x = (x2 ^ x) & 0xff;
        i += 1;
    }
    exp[255] = exp[0];
    (exp, log)
}
const TABLES: ([u8; 256], [u8; 256]) = build_tables();

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        TABLES.0[(TABLES.1[a as usize] as usize + TABLES.1[b as usize] as usize) % 255]
    }
}

fn div(a: u8, b: u8) -> u8 {
    debug_assert!(b != 0);
    if a == 0 {
        0
    } else {
        TABLES.0[((TABLES.1[a as usize] as isize - TABLES.1[b as usize] as isize).rem_euclid(255))
            as usize]
    }
}

/// One share: x coordinate (1..=255, never 0 — x=0 *is* the secret) plus
/// one y byte per secret byte.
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

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print share material, even in tests/logs.
        write!(
            f,
            "Share {{ x: {}, y: <{} bytes redacted> }}",
            self.x,
            self.y.len()
        )
    }
}

/// Split `secret` into `n` shares, any `m` of which reconstruct it.
/// `coefficients` must hold exactly `(m-1) * secret.len()` bytes from a
/// CSPRNG (one polynomial per secret byte); they are zeroized by the
/// caller after the ceremony. Deterministic given coefficients, which is
/// what makes the ceremony transcript reproducible/auditable in tests.
pub fn split(
    secret: &[u8],
    m: usize,
    n: usize,
    coefficients: &[u8],
) -> Result<Vec<Share>, ShamirError> {
    if secret.is_empty() {
        return Err(ShamirError::EmptySecret);
    }
    if m < 2 || m > n {
        return Err(ShamirError::BadThreshold);
    }
    if n > 255 {
        return Err(ShamirError::TooManyShares);
    }
    if coefficients.len() != (m - 1) * secret.len() {
        return Err(ShamirError::CoefficientLength);
    }
    let mut shares = Vec::with_capacity(n);
    for x in 1..=n as u8 {
        let mut y = Vec::with_capacity(secret.len());
        for (i, s) in secret.iter().enumerate() {
            // Horner evaluation of s + c1*x + c2*x^2 + ... at point x.
            let mut acc = 0u8;
            for k in (1..m).rev() {
                acc = mul(acc ^ coefficients[(k - 1) * secret.len() + i], x);
            }
            y.push(acc ^ s);
        }
        shares.push(Share { x, y });
    }
    Ok(shares)
}

/// Reconstruct the secret from at least `m` distinct shares (Lagrange
/// interpolation at x=0). Extra shares beyond `m` are accepted only if
/// consistent — see `combine_checked`; plain `combine` uses all given
/// shares, so an inconsistent extra share corrupts the result, which is
/// why the ceremony must use the checked variant.
pub fn combine(shares: &[Share], m: usize) -> Result<Vec<u8>, ShamirError> {
    if shares.len() < m {
        return Err(ShamirError::NotEnoughShares);
    }
    let len = shares[0].y.len();
    if len == 0 {
        return Err(ShamirError::EmptySecret);
    }
    for (i, s) in shares.iter().enumerate() {
        if s.x == 0 {
            return Err(ShamirError::ZeroShareIndex);
        }
        if s.y.len() != len {
            return Err(ShamirError::ShareLengthMismatch);
        }
        if shares[..i].iter().any(|o| o.x == s.x) {
            return Err(ShamirError::DuplicateShare);
        }
    }
    let mut secret = vec![0u8; len];
    for (i, s) in shares.iter().enumerate() {
        // Lagrange basis at x=0: prod_{j != i} x_j / (x_j ^ x_i).
        let mut basis = 1u8;
        for (j, o) in shares.iter().enumerate() {
            if i != j {
                basis = mul(basis, div(o.x, o.x ^ s.x));
            }
        }
        for (k, byte) in secret.iter_mut().enumerate() {
            *byte ^= mul(s.y[k], basis);
        }
    }
    Ok(secret)
}

/// Checked reconstruction: reconstruct from the first `m` shares, then
/// verify every additional share lies on the same polynomial by
/// re-deriving it. A corrupted/substituted share is detected instead of
/// silently yielding a wrong root. (Full verifiable secret sharing with
/// Feldman commitments is the production upgrade; this catches the
/// operational accident case.)
pub fn combine_checked(shares: &[Share], m: usize) -> Result<Vec<u8>, ShamirError> {
    let secret = combine(shares, m)?;
    if shares.len() > m {
        // Re-split is impossible without coefficients; instead check
        // consistency: every m-subset starting at a different offset must
        // reconstruct the identical secret.
        for start in 1..=shares.len() - m {
            let subset = &shares[start..start + m];
            let other = combine(subset, m)?;
            if !crate::ct_eq(&other, &secret) {
                return Err(ShamirError::InconsistentShare);
            }
        }
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coeffs(m: usize, len: usize) -> Vec<u8> {
        // TEST ONLY deterministic coefficients.
        (0..(m - 1) * len)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
            .collect()
    }

    #[test]
    fn any_m_of_n_reconstructs() {
        let secret: Vec<u8> = (0..32u8).collect();
        for (m, n) in [(2usize, 3usize), (3, 5), (4, 7), (5, 5)] {
            let shares = split(&secret, m, n, &coeffs(m, secret.len())).unwrap();
            assert_eq!(shares.len(), n);
            // Every m-subset (lexicographic combinations).
            let mut idx: Vec<usize> = (0..m).collect();
            loop {
                let subset: Vec<Share> = idx.iter().map(|&i| shares[i].clone()).collect();
                assert_eq!(
                    combine(&subset, m).unwrap(),
                    secret,
                    "m={m} n={n} idx={idx:?}"
                );
                assert_eq!(combine_checked(&shares, m).unwrap(), secret);
                // Advance combination.
                let mut i = m;
                loop {
                    if i == 0 {
                        break;
                    }
                    i -= 1;
                    if idx[i] < n - m + i {
                        idx[i] += 1;
                        for j in i + 1..m {
                            idx[j] = idx[j - 1] + 1;
                        }
                        break;
                    }
                    if i == 0 {
                        idx[0] = n; // exhausted marker
                    }
                }
                if idx[0] >= n {
                    break;
                }
            }
        }
    }

    #[test]
    fn m_minus_one_shares_do_not_reconstruct() {
        let secret = [0x42u8; 32];
        let shares = split(&secret, 3, 5, &coeffs(3, 32)).unwrap();
        assert_eq!(combine(&shares[..2], 3), Err(ShamirError::NotEnoughShares));
        // Even forcing interpolation with 2 shares (wrong threshold)
        // yields something that is not the secret.
        assert_ne!(combine(&shares[..2], 2).unwrap(), secret.to_vec());
    }

    #[test]
    fn corrupted_share_detected_by_checked_combine() {
        let secret = [0xA5u8; 32];
        let mut shares = split(&secret, 3, 5, &coeffs(3, 32)).unwrap();
        shares[4].y[0] ^= 0x01;
        assert!(combine_checked(&shares, 3).is_err());
        // The honest first three still reconstruct.
        assert_eq!(combine(&shares[..3], 3).unwrap(), secret.to_vec());
    }

    #[test]
    fn invalid_inputs_rejected() {
        assert_eq!(split(b"", 2, 3, &[]).unwrap_err(), ShamirError::EmptySecret);
        assert_eq!(
            split(b"x", 1, 3, &[]).unwrap_err(),
            ShamirError::BadThreshold
        );
        assert_eq!(
            split(b"x", 4, 3, &[0; 3]).unwrap_err(),
            ShamirError::BadThreshold
        );
        assert_eq!(
            split(b"xy", 2, 3, &[0; 1]).unwrap_err(),
            ShamirError::CoefficientLength
        );
        let shares = split(b"secret", 2, 3, &coeffs(2, 6)).unwrap();
        let dup = vec![shares[0].clone(), shares[0].clone()];
        assert_eq!(combine(&dup, 2), Err(ShamirError::DuplicateShare));
        let zero = vec![
            Share {
                x: 0,
                y: vec![0; 6],
            },
            shares[1].clone(),
        ];
        assert_eq!(combine(&zero, 2), Err(ShamirError::ZeroShareIndex));
    }

    #[test]
    fn gf256_field_sanity() {
        // AES known answer: 0x57 * 0x83 = 0xc1 (FIPS-197).
        assert_eq!(mul(0x57, 0x83), 0xc1);
        for a in 1..=255u8 {
            assert_eq!(mul(a, 1), a);
            assert_eq!(div(a, a), 1);
            assert_eq!(mul(div(0x53, a), a), 0x53);
        }
    }
}
