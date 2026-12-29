//! GF(2^8) arithmetic over the AES field (reduction polynomial
//! x^8 + x^4 + x^3 + x + 1, 0x11b), written for secret operands.
//!
//! Constant-time contract: no lookup tables (a table index would be a
//! secret-dependent cache access), no branches on operand values, no
//! early exit. Every operation runs a fixed number of iterations with
//! branchless conditional XORs driven by masks. This is the property
//! `examples/dudect_shamir.rs` measures and the Kani harnesses prove
//! functionally (commutativity, identity, inverse) over all inputs.
//!
//! Honest limit: source-level branchlessness is necessary, not
//! sufficient — the compiler/CPU could in principle reintroduce
//! data-dependent timing. The dudect gate is the empirical check;
//! there is no formal constant-time proof (e.g. ct-verif) in v1.

/// Multiply two field elements. Branchless Russian-peasant form:
/// 8 fixed iterations, reduction XOR applied under a mask derived
/// from the shifted-out bit, accumulator XOR under a mask derived
/// from the multiplier bit.
#[inline]
pub fn mul(a: u8, b: u8) -> u8 {
    let mut acc: u8 = 0;
    let mut x = a;
    let mut y = b;
    let mut i = 0;
    while i < 8 {
        // mask = 0xff iff the low bit of y is set, else 0x00.
        let mask = 0u8.wrapping_sub(y & 1);
        acc ^= x & mask;
        // mask = 0xff iff x is about to overflow the field.
        let hi = 0u8.wrapping_sub(x >> 7);
        x = (x << 1) ^ (0x1b & hi);
        y >>= 1;
        i += 1;
    }
    acc
}

/// Raise to a public exponent by square-and-multiply over a fixed
/// 8-bit exponent schedule. The exponent is public in every use here
/// (254 for inversion); the base may be secret. The multiply is
/// always performed and selected branchlessly, so the operation
/// count does not depend on the exponent bits either.
#[inline]
pub fn pow(base: u8, exp: u8) -> u8 {
    let mut acc: u8 = 1;
    let mut x = base;
    let mut e = exp;
    let mut i = 0;
    while i < 8 {
        let mask = 0u8.wrapping_sub(e & 1);
        let cand = mul(acc, x);
        acc = (acc & !mask) | (cand & mask);
        x = mul(x, x);
        e >>= 1;
        i += 1;
    }
    acc
}

/// Multiplicative inverse. `inv(0)` returns 0 by convention (the
/// Fermat chain 0^254 = 0); callers that divide must reject a zero
/// denominator first — Shamir share x-coordinates are non-zero and
/// distinct by construction, and Lagrange denominators are checked.
#[inline]
pub fn inv(a: u8) -> u8 {
    pow(a, 254)
}

/// Division. Caller must guarantee `b != 0` (see [`inv`]).
#[inline]
pub fn div(a: u8, b: u8) -> u8 {
    mul(a, inv(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_products() {
        // FIPS-197 worked examples.
        assert_eq!(mul(0x57, 0x83), 0xc1);
        assert_eq!(mul(0x57, 0x13), 0xfe);
        assert_eq!(mul(0x00, 0xff), 0x00);
        assert_eq!(mul(0x01, 0xff), 0xff);
        assert_eq!(mul(0x02, 0x80), 0x1b);
    }

    #[test]
    fn exhaustive_inverse_and_division() {
        for a in 1u16..=255 {
            let a = a as u8;
            assert_eq!(mul(a, inv(a)), 1, "inv failed for {a:#x}");
            assert_eq!(div(a, a), 1);
            assert_eq!(div(0, a), 0);
        }
        assert_eq!(inv(0), 0);
    }

    #[test]
    fn exhaustive_commutativity_sampled_full() {
        for a in 0u16..=255 {
            for b in 0u16..=255 {
                assert_eq!(mul(a as u8, b as u8), mul(b as u8, a as u8));
            }
        }
    }
}
