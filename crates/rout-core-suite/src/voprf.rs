//! Own RFC 9497 VOPRF implementation, ristretto255-SHA512
//! ciphersuite (§4.1), verifiable mode (§3.3.2) with batched
//! DLEQ proofs (§2.2). This replaces the blind-RSA quota adapter:
//! no RSA, no unaudited blind-signature crate, 32-byte elements
//! instead of 256-byte signatures.
//!
//! What is ours here: the full protocol — context string,
//! expand_message_xmd (RFC 9380 §5.3.1), HashToGroup /
//! HashToScalar domain separation, DeriveKeyPair, Blind,
//! BlindEvaluate (single + batch), Finalize (single + batch),
//! Evaluate, Chaum-Pedersen DLEQ proof generation/verification
//! with composite elements, strict canonical serialization
//! (non-canonical scalars and identity elements rejected).
//! Group arithmetic is curve25519-dalek's ristretto255
//! (constant-time scalar multiplication, canonical encoding);
//! hand-rolling field arithmetic would be theatre, not
//! security, and the official Appendix A.1.2 test vectors in
//! the tests pin the whole construction byte-for-byte.
//!
//! Constant-time discipline: secret scalars (server key, blind,
//! proof nonce) only ever enter dalek scalar multiplication /
//! scalar arithmetic; challenge comparison in proof
//! verification is constant-time (`subtle`); no secret-dependent
//! branching or indexing in this module. Randomness is
//! caller-supplied uniform bytes (Sans-IO, like the rest of the
//! suite): 64 bytes → scalar via wide reduction (RFC 9497
//! §4.7.2 extra-random-bits), zero rejected. The dudect example
//! measures BlindEvaluate/Finalize timing classes.
//!
//! Attribution: ROUT / Delplanche.

use alloc::vec::Vec;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const ELEMENT_LEN: usize = 32;
pub const SCALAR_LEN: usize = 32;
pub const OUTPUT_LEN: usize = 64;
pub const PROOF_LEN: usize = 64;
/// Batch bound: one DLEQ proof covers at most this many
/// evaluations (proof transcript indices are u16 in the RFC;
/// the bound keeps a hostile batch request finite).
pub const MAX_BATCH: usize = 256;

const CONTEXT: &[u8] = b"OPRFV1-\x01-ristretto255-SHA512";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input longer than 65535 bytes (RFC 9497 length prefix).
    InputTooLong,
    /// Serialized element is not canonical ristretto255, or is
    /// the identity where the protocol forbids it.
    InvalidElement,
    /// Serialized scalar is not canonical (< group order).
    InvalidScalar,
    /// Caller-supplied randomness reduced to the zero scalar.
    ZeroScalar,
    /// DLEQ proof verification failed.
    VerifyFailed,
    /// Empty or oversized batch, or mismatched batch lengths.
    BadBatch,
    /// HashToGroup produced the identity (cryptographically
    /// negligible; the RFC requires failing closed).
    InvalidInput,
}

/// expand_message_xmd with SHA-512 (RFC 9380 §5.3.1).
/// `dst` must be ≤ 255 bytes (all DSTs here are constants).
pub fn expand_message_xmd(msg: &[u8], dst: &[u8], len: usize) -> Vec<u8> {
    debug_assert!(dst.len() <= 255);
    debug_assert!(len <= 255 * 64);
    let ell = len.div_ceil(64);
    let mut dst_prime = Vec::with_capacity(dst.len() + 1);
    dst_prime.extend_from_slice(dst);
    dst_prime.push(dst.len() as u8);
    let mut h = Sha512::new();
    h.update([0u8; 128]); // r_in_bytes = 128 for SHA-512
    h.update(msg);
    h.update((len as u16).to_be_bytes());
    h.update([0u8]);
    h.update(&dst_prime);
    let b0 = h.finalize();
    let mut out = Vec::with_capacity(ell * 64);
    let mut b_prev: Vec<u8> = Vec::new();
    for i in 1..=ell {
        let mut h = Sha512::new();
        if i == 1 {
            h.update(b0);
        } else {
            let xored: Vec<u8> = b0.iter().zip(b_prev.iter()).map(|(a, b)| a ^ b).collect();
            h.update(&xored);
        }
        h.update([i as u8]);
        h.update(&dst_prime);
        b_prev = h.finalize().to_vec();
        out.extend_from_slice(&b_prev);
    }
    out.truncate(len);
    out
}

fn dst_with(prefix: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(prefix.len() + CONTEXT.len());
    d.extend_from_slice(prefix);
    d.extend_from_slice(CONTEXT);
    d
}

/// HashToGroup (RFC 9497 §4.1): hash_to_ristretto255 with
/// DST "HashToGroup-" || contextString, expand_message_xmd
/// SHA-512, 64 uniform bytes through the Elligator map
/// (dalek `from_uniform_bytes`).
pub fn hash_to_group(input: &[u8]) -> RistrettoPoint {
    let uniform = expand_message_xmd(input, &dst_with(b"HashToGroup-"), 64);
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(&uniform);
    RistrettoPoint::from_uniform_bytes(&bytes)
}

/// HashToScalar with the default DST "HashToScalar-" ||
/// contextString (RFC 9497 §4.1), or an explicit DST for
/// DeriveKeyPair.
pub fn hash_to_scalar(input: &[u8]) -> Scalar {
    hash_to_scalar_dst(input, &dst_with(b"HashToScalar-"))
}

fn hash_to_scalar_dst(input: &[u8], dst: &[u8]) -> Scalar {
    let uniform = expand_message_xmd(input, dst, 64);
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(&uniform);
    Scalar::from_bytes_mod_order_wide(&bytes)
}

/// RandomScalar from caller-supplied uniform bytes: 64 bytes,
/// wide reduction (§4.7.2), zero rejected. Supplying biased or
/// reused bytes voids the protocol, as everywhere in this
/// suite.
pub fn scalar_from_uniform(bytes: &[u8; 64]) -> Result<Scalar, Error> {
    let s = Scalar::from_bytes_mod_order_wide(bytes);
    if s == Scalar::ZERO {
        return Err(Error::ZeroScalar);
    }
    Ok(s)
}

pub fn serialize_element(p: &RistrettoPoint) -> [u8; ELEMENT_LEN] {
    *p.compress().as_bytes()
}

/// DeserializeElement with the §4.1 input validation:
/// canonical encoding required, identity rejected.
pub fn deserialize_element(bytes: &[u8; ELEMENT_LEN]) -> Result<RistrettoPoint, Error> {
    let point = CompressedRistretto(*bytes)
        .decompress()
        .ok_or(Error::InvalidElement)?;
    if point == RistrettoPoint::default() {
        return Err(Error::InvalidElement);
    }
    Ok(point)
}

pub fn serialize_scalar(s: &Scalar) -> [u8; SCALAR_LEN] {
    s.to_bytes()
}

/// DeserializeScalar: canonical (< group order) required.
/// Zero is a legal scalar encoding here (proof components can
/// be zero); callers that need nonzero check separately.
pub fn deserialize_scalar(bytes: &[u8; SCALAR_LEN]) -> Result<Scalar, Error> {
    Option::from(Scalar::from_canonical_bytes(*bytes)).ok_or(Error::InvalidScalar)
}

/// Server secret key. Zeroized on drop.
pub struct SecretKey {
    scalar: Scalar,
}
impl Drop for SecretKey {
    fn drop(&mut self) {
        self.scalar.zeroize();
    }
}
impl SecretKey {
    pub fn from_scalar(scalar: Scalar) -> Result<SecretKey, Error> {
        if scalar == Scalar::ZERO {
            return Err(Error::ZeroScalar);
        }
        Ok(SecretKey { scalar })
    }
    pub fn from_bytes(bytes: &[u8; SCALAR_LEN]) -> Result<SecretKey, Error> {
        SecretKey::from_scalar(deserialize_scalar(bytes)?)
    }
    pub fn from_uniform(bytes: &[u8; 64]) -> Result<SecretKey, Error> {
        Ok(SecretKey {
            scalar: scalar_from_uniform(bytes)?,
        })
    }
    pub fn public_key(&self) -> [u8; ELEMENT_LEN] {
        serialize_element(&(RISTRETTO_BASEPOINT_POINT * self.scalar))
    }
    /// Serialized secret for custody export. Callers own the
    /// handling of the returned bytes.
    pub fn to_bytes(&self) -> [u8; SCALAR_LEN] {
        serialize_scalar(&self.scalar)
    }
}

/// DeriveKeyPair (RFC 9497 §3.2.1): deterministic from a
/// 32-byte seed and info string.
pub fn derive_key_pair(seed: &[u8; 32], info: &[u8]) -> Result<SecretKey, Error> {
    if info.len() > u16::MAX as usize {
        return Err(Error::InputTooLong);
    }
    let mut derive_input = Vec::with_capacity(32 + 2 + info.len() + 1);
    derive_input.extend_from_slice(seed);
    derive_input.extend_from_slice(&(info.len() as u16).to_be_bytes());
    derive_input.extend_from_slice(info);
    let dst = dst_with(b"DeriveKeyPair");
    for counter in 0..=255u8 {
        let mut input = derive_input.clone();
        input.push(counter);
        let sk = hash_to_scalar_dst(&input, &dst);
        if sk != Scalar::ZERO {
            return Ok(SecretKey { scalar: sk });
        }
    }
    Err(Error::ZeroScalar)
}

/// Client blind state. The blind scalar is secret; zeroized on
/// drop. Store it only client-side, only until Finalize.
pub struct BlindState {
    blind: Scalar,
    pub blinded_element: [u8; ELEMENT_LEN],
}
impl Drop for BlindState {
    fn drop(&mut self) {
        self.blind.zeroize();
    }
}
impl BlindState {
    /// Serialized blind for test vectors / state persistence.
    /// This is secret material.
    pub fn blind_bytes(&self) -> [u8; SCALAR_LEN] {
        serialize_scalar(&self.blind)
    }
}

fn check_input(input: &[u8]) -> Result<(), Error> {
    if input.len() > u16::MAX as usize {
        Err(Error::InputTooLong)
    } else {
        Ok(())
    }
}

/// Blind with an explicit scalar (test vectors, and callers
/// that manage scalar generation themselves).
pub fn blind_with_scalar(input: &[u8], blind: Scalar) -> Result<BlindState, Error> {
    check_input(input)?;
    if blind == Scalar::ZERO {
        return Err(Error::ZeroScalar);
    }
    let input_element = hash_to_group(input);
    if input_element == RistrettoPoint::default() {
        return Err(Error::InvalidInput);
    }
    let blinded = input_element * blind;
    Ok(BlindState {
        blind,
        blinded_element: serialize_element(&blinded),
    })
}

/// Blind (RFC 9497 §3.3.1) with caller-supplied uniform bytes
/// for the blind scalar.
pub fn blind(input: &[u8], uniform: &[u8; 64]) -> Result<BlindState, Error> {
    blind_with_scalar(input, scalar_from_uniform(uniform)?)
}

/// DLEQ proof (c, s), serialized as 64 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proof(pub [u8; PROOF_LEN]);

fn composite_seed(b: &RistrettoPoint) -> [u8; 64] {
    let bm = serialize_element(b);
    let seed_dst = dst_with(b"Seed-");
    let mut transcript = Vec::with_capacity(2 + 32 + 2 + seed_dst.len());
    transcript.extend_from_slice(&(bm.len() as u16).to_be_bytes());
    transcript.extend_from_slice(&bm);
    transcript.extend_from_slice(&(seed_dst.len() as u16).to_be_bytes());
    transcript.extend_from_slice(&seed_dst);
    Sha512::digest(&transcript).into()
}

fn composite_scalar(seed: &[u8; 64], i: usize, c: &RistrettoPoint, d: &RistrettoPoint) -> Scalar {
    let ci = serialize_element(c);
    let di = serialize_element(d);
    let mut transcript = Vec::with_capacity(2 + 64 + 2 + 2 + 32 + 2 + 32 + 9);
    transcript.extend_from_slice(&(seed.len() as u16).to_be_bytes());
    transcript.extend_from_slice(seed);
    transcript.extend_from_slice(&(i as u16).to_be_bytes());
    transcript.extend_from_slice(&(ci.len() as u16).to_be_bytes());
    transcript.extend_from_slice(&ci);
    transcript.extend_from_slice(&(di.len() as u16).to_be_bytes());
    transcript.extend_from_slice(&di);
    transcript.extend_from_slice(b"Composite");
    hash_to_scalar(&transcript)
}

/// ComputeComposites (verifier side) / Fast (prover side,
/// Z = k*M). Returns (M, Z).
fn compute_composites(
    b: &RistrettoPoint,
    c_list: &[RistrettoPoint],
    d_list: &[RistrettoPoint],
    k: Option<&Scalar>,
) -> (RistrettoPoint, RistrettoPoint) {
    let seed = composite_seed(b);
    let mut m = RistrettoPoint::default();
    let mut z = RistrettoPoint::default();
    for (i, (c, d)) in c_list.iter().zip(d_list.iter()).enumerate() {
        let di = composite_scalar(&seed, i, c, d);
        m += c * di;
        if k.is_none() {
            z += d * di;
        }
    }
    if let Some(k) = k {
        z = m * k;
    }
    (m, z)
}

fn challenge(
    b: &RistrettoPoint,
    m: &RistrettoPoint,
    z: &RistrettoPoint,
    t2: &RistrettoPoint,
    t3: &RistrettoPoint,
) -> Scalar {
    let mut transcript = Vec::with_capacity(5 * (2 + 32) + 9);
    for p in [b, m, z, t2, t3] {
        let bytes = serialize_element(p);
        transcript.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        transcript.extend_from_slice(&bytes);
    }
    transcript.extend_from_slice(b"Challenge");
    hash_to_scalar(&transcript)
}

/// GenerateProof (§2.2.1) with explicit proof nonce scalar
/// (test vectors). Production callers use
/// [`blind_evaluate_batch`], which takes uniform bytes.
fn generate_proof(
    k: &Scalar,
    a: &RistrettoPoint,
    b: &RistrettoPoint,
    c_list: &[RistrettoPoint],
    d_list: &[RistrettoPoint],
    r: Scalar,
) -> Proof {
    let (m, z) = compute_composites(b, c_list, d_list, Some(k));
    let t2 = a * r;
    let t3 = m * r;
    let c = challenge(b, &m, &z, &t2, &t3);
    let s = r - c * k;
    let mut out = [0u8; PROOF_LEN];
    out[..32].copy_from_slice(&serialize_scalar(&c));
    out[32..].copy_from_slice(&serialize_scalar(&s));
    Proof(out)
}

/// VerifyProof (§2.2.2). Challenge comparison is constant-time.
fn verify_proof(
    a: &RistrettoPoint,
    b: &RistrettoPoint,
    c_list: &[RistrettoPoint],
    d_list: &[RistrettoPoint],
    proof: &Proof,
) -> Result<(), Error> {
    let mut c_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    c_bytes.copy_from_slice(&proof.0[..32]);
    s_bytes.copy_from_slice(&proof.0[32..]);
    let c = deserialize_scalar(&c_bytes)?;
    let s = deserialize_scalar(&s_bytes)?;
    let (m, z) = compute_composites(b, c_list, d_list, None);
    let t2 = a * s + b * c;
    let t3 = m * s + z * c;
    let expected = challenge(b, &m, &z, &t2, &t3);
    if serialize_scalar(&expected).ct_eq(&c_bytes).unwrap_u8() != 1 {
        return Err(Error::VerifyFailed);
    }
    Ok(())
}

/// BlindEvaluate, batched (§3.3.2): evaluate each blinded
/// element under the server key and produce one DLEQ proof for
/// the batch. `uniform` supplies the proof nonce scalar.
pub fn blind_evaluate_batch(
    sk: &SecretKey,
    blinded: &[[u8; ELEMENT_LEN]],
    uniform: &[u8; 64],
) -> Result<(Vec<[u8; ELEMENT_LEN]>, Proof), Error> {
    blind_evaluate_batch_with_nonce(sk, blinded, scalar_from_uniform(uniform)?)
}

/// BlindEvaluate with explicit proof nonce (test vectors).
pub fn blind_evaluate_batch_with_nonce(
    sk: &SecretKey,
    blinded: &[[u8; ELEMENT_LEN]],
    nonce: Scalar,
) -> Result<(Vec<[u8; ELEMENT_LEN]>, Proof), Error> {
    if blinded.is_empty() || blinded.len() > MAX_BATCH {
        return Err(Error::BadBatch);
    }
    if nonce == Scalar::ZERO {
        return Err(Error::ZeroScalar);
    }
    let mut blinded_points = Vec::with_capacity(blinded.len());
    let mut evaluated_points = Vec::with_capacity(blinded.len());
    for b in blinded {
        let point = deserialize_element(b)?;
        blinded_points.push(point);
        evaluated_points.push(point * sk.scalar);
    }
    let pk = RISTRETTO_BASEPOINT_POINT * sk.scalar;
    let proof = generate_proof(
        &sk.scalar,
        &RISTRETTO_BASEPOINT_POINT,
        &pk,
        &blinded_points,
        &evaluated_points,
        nonce,
    );
    Ok((
        evaluated_points.iter().map(serialize_element).collect(),
        proof,
    ))
}

/// BlindEvaluate, single element.
pub fn blind_evaluate(
    sk: &SecretKey,
    blinded: &[u8; ELEMENT_LEN],
    uniform: &[u8; 64],
) -> Result<([u8; ELEMENT_LEN], Proof), Error> {
    let (mut evaluated, proof) = blind_evaluate_batch(sk, &[*blinded], uniform)?;
    Ok((evaluated.remove(0), proof))
}

fn finalize_hash(input: &[u8], unblinded: &RistrettoPoint) -> [u8; OUTPUT_LEN] {
    let element = serialize_element(unblinded);
    let mut transcript = Vec::with_capacity(2 + input.len() + 2 + 32 + 8);
    transcript.extend_from_slice(&(input.len() as u16).to_be_bytes());
    transcript.extend_from_slice(input);
    transcript.extend_from_slice(&(element.len() as u16).to_be_bytes());
    transcript.extend_from_slice(&element);
    transcript.extend_from_slice(b"Finalize");
    Sha512::digest(&transcript).into()
}

/// Finalize, batched (§3.3.2): verify the batch DLEQ proof
/// against the server public key, unblind, hash. Any failure
/// rejects the whole batch (no partial outputs to misuse).
pub fn finalize_batch(
    inputs: &[&[u8]],
    states: &[BlindState],
    evaluated: &[[u8; ELEMENT_LEN]],
    public_key: &[u8; ELEMENT_LEN],
    proof: &Proof,
) -> Result<Vec<[u8; OUTPUT_LEN]>, Error> {
    if inputs.is_empty()
        || inputs.len() > MAX_BATCH
        || inputs.len() != states.len()
        || inputs.len() != evaluated.len()
    {
        return Err(Error::BadBatch);
    }
    let pk = deserialize_element(public_key)?;
    let mut blinded_points = Vec::with_capacity(inputs.len());
    let mut evaluated_points = Vec::with_capacity(inputs.len());
    for (state, ev) in states.iter().zip(evaluated.iter()) {
        blinded_points.push(deserialize_element(&state.blinded_element)?);
        evaluated_points.push(deserialize_element(ev)?);
    }
    verify_proof(
        &RISTRETTO_BASEPOINT_POINT,
        &pk,
        &blinded_points,
        &evaluated_points,
        proof,
    )?;
    let mut out = Vec::with_capacity(inputs.len());
    for ((input, state), ev_point) in inputs
        .iter()
        .zip(states.iter())
        .zip(evaluated_points.iter())
    {
        check_input(input)?;
        let unblinded = ev_point * state.blind.invert();
        out.push(finalize_hash(input, &unblinded));
    }
    Ok(out)
}

/// Finalize, single element.
pub fn finalize(
    input: &[u8],
    state: &BlindState,
    evaluated: &[u8; ELEMENT_LEN],
    public_key: &[u8; ELEMENT_LEN],
    proof: &Proof,
) -> Result<[u8; OUTPUT_LEN], Error> {
    // Borrow-splitting: build a one-element state view without
    // moving the caller's state.
    let states = [BlindState {
        blind: state.blind,
        blinded_element: state.blinded_element,
    }];
    let mut out = finalize_batch(&[input], &states, &[*evaluated], public_key, proof)?;
    Ok(out.remove(0))
}

/// Evaluate (§3.3.1): direct PRF evaluation by the key holder.
/// This is what a spend verifier runs to check a presented
/// output; it must be rate-limited like any key oracle
/// (RFC 9497 §7.2.3 static-DH considerations).
pub fn evaluate(sk: &SecretKey, input: &[u8]) -> Result<[u8; OUTPUT_LEN], Error> {
    check_input(input)?;
    let input_element = hash_to_group(input);
    if input_element == RistrettoPoint::default() {
        return Err(Error::InvalidInput);
    }
    Ok(finalize_hash(input, &(input_element * sk.scalar)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn arr32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }
    fn hex(b: &[u8]) -> alloc::string::String {
        b.iter().map(|x| alloc::format!("{x:02x}")).collect()
    }

    // RFC 9497 Appendix A.1.2 (VOPRF mode, ristretto255-SHA512).
    const SEED: &str = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
    const SK: &str = "e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909";
    const PK: &str = "c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e";
    const BLIND: &str = "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706";
    const PROOF_NONCE: &str = "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e";

    #[test]
    fn rfc9497_a12_key_derivation() {
        let sk = derive_key_pair(&arr32(SEED), b"test key").unwrap();
        assert_eq!(hex(&sk.to_bytes()), SK);
        assert_eq!(hex(&sk.public_key()), PK);
    }

    #[test]
    fn rfc9497_a12_vector1_and_2() {
        let sk = SecretKey::from_bytes(&arr32(SK)).unwrap();
        let blind = deserialize_scalar(&arr32(BLIND)).unwrap();
        let nonce = deserialize_scalar(&arr32(PROOF_NONCE)).unwrap();
        let cases: [(&[u8], &str, &str, &str, &str); 2] = [
            (
                &[0x00],
                "863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
                "aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
                "ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd066d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d",
                "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c",
            ),
            (
                &[0x5a; 17],
                "cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c",
                "60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468",
                "401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02",
                "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6",
            ),
        ];
        for (input, blinded, evaluated, proof, output) in cases {
            let state = blind_with_scalar(input, blind).unwrap();
            assert_eq!(hex(&state.blinded_element), blinded);
            let (ev, pr) =
                blind_evaluate_batch_with_nonce(&sk, &[state.blinded_element], nonce).unwrap();
            assert_eq!(hex(&ev[0]), evaluated);
            assert_eq!(hex(&pr.0), proof);
            let out = finalize(input, &state, &ev[0], &sk.public_key(), &pr).unwrap();
            assert_eq!(hex(&out), output);
            // Direct evaluation agrees.
            assert_eq!(hex(&evaluate(&sk, input).unwrap()), output);
        }
    }

    #[test]
    fn rfc9497_a12_vector3_batch2() {
        let sk = SecretKey::from_bytes(&arr32(SK)).unwrap();
        let blind1 = deserialize_scalar(&arr32(BLIND)).unwrap();
        let blind2 = deserialize_scalar(&arr32(PROOF_NONCE)).unwrap();
        let nonce = deserialize_scalar(&arr32(
            "419c4f4f5052c53c45f3da494d2b67b220d02118e0857cdbcf037f9ea84bbe0c",
        ))
        .unwrap();
        let inputs: [&[u8]; 2] = [&[0x00], &[0x5a; 17]];
        let states = [
            blind_with_scalar(inputs[0], blind1).unwrap(),
            blind_with_scalar(inputs[1], blind2).unwrap(),
        ];
        assert_eq!(
            hex(&states[1].blinded_element),
            "90a0145ea9da29254c3a56be4fe185465ebb3bf2a1801f7124bbbadac751e654"
        );
        let blinded = [states[0].blinded_element, states[1].blinded_element];
        let (evaluated, proof) = blind_evaluate_batch_with_nonce(&sk, &blinded, nonce).unwrap();
        assert_eq!(
            hex(&evaluated[1]),
            "cc5ac221950a49ceaa73c8db41b82c20372a4c8d63e5dded2db920b7eee36a2a"
        );
        assert_eq!(
            hex(&proof.0),
            "cc203910175d786927eeb44ea847328047892ddf8590e723c37205cb74600b0a5ab5337c8eb4ceae0494c2cf89529dcf94572ed267473d567aeed6ab873dee08"
        );
        let outputs =
            finalize_batch(&inputs, &states, &evaluated, &sk.public_key(), &proof).unwrap();
        assert_eq!(
            hex(&outputs[0]),
            "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c"
        );
        assert_eq!(
            hex(&outputs[1]),
            "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"
        );
    }

    #[test]
    fn negative_cases() {
        let sk = derive_key_pair(&[7u8; 32], b"rout").unwrap();
        let other = derive_key_pair(&[8u8; 32], b"rout").unwrap();
        let state = blind(b"token", &[3u8; 64]).unwrap();
        let (ev, proof) = blind_evaluate(&sk, &state.blinded_element, &[4u8; 64]).unwrap();
        // Wrong public key: proof must fail.
        assert_eq!(
            finalize(b"token", &state, &ev, &other.public_key(), &proof),
            Err(Error::VerifyFailed)
        );
        // Tampered evaluated element.
        let mut bad_ev = ev;
        bad_ev[0] ^= 1;
        assert!(finalize(b"token", &state, &bad_ev, &sk.public_key(), &proof).is_err());
        // Tampered proof.
        let mut bad_proof = proof;
        bad_proof.0[40] ^= 1;
        assert_eq!(
            finalize(b"token", &state, &ev, &sk.public_key(), &bad_proof),
            Err(Error::VerifyFailed)
        );
        // Identity element and non-canonical scalar rejected.
        assert_eq!(deserialize_element(&[0u8; 32]), Err(Error::InvalidElement));
        assert_eq!(deserialize_scalar(&[0xffu8; 32]), Err(Error::InvalidScalar));
        // Zero uniform bytes -> zero scalar rejected... wide
        // reduction of all-zero is zero.
        assert_eq!(
            scalar_from_uniform(&[0u8; 64]).err(),
            Some(Error::ZeroScalar)
        );
        // Batch bounds.
        assert_eq!(
            blind_evaluate_batch(&sk, &[], &[1u8; 64]).err(),
            Some(Error::BadBatch)
        );
    }

    #[test]
    fn expand_message_xmd_shape() {
        // RFC 9380 expand_message_xmd invariants: DST binding and
        // length prefixing (different DST/length -> unrelated
        // output; prefix property does NOT hold across lengths).
        let a = expand_message_xmd(b"msg", b"DST1", 64);
        let b = expand_message_xmd(b"msg", b"DST2", 64);
        let c = expand_message_xmd(b"msg", b"DST1", 32);
        assert_ne!(a, b);
        assert_ne!(&a[..32], c.as_slice());
        assert_eq!(a.len(), 64);
    }
}
