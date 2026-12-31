#![forbid(unsafe_code)]
//! FROST(Ed25519, SHA-512) RFC 9591 core subset, exactly 2-of-3,
//! CROSS-DOMAIN ONLY: this module exposes a SINGLE-participant
//! API. There is deliberately no function that generates or
//! holds >= 2 shares, no trusted dealer, and no reconstruction.
//! Each leg (see `domain`) runs its own `Participant` in its own
//! domain; dealing shares for peers are sealed to the peer's
//! transport key; the coordinator only ever sees public data
//! (commitments, nonce commitments, partial signatures).
//!
//! Honest limits: sealing here is rehearsal-grade ECDH+XOR
//! keystream (production: HPKE to KMS/enclave keys, BLOCKED
//! until those legs exist); no preprocessing nonce pools;
//! identifiable abort = share-verification failure only.
//! Nonce material must be fresh CSPRNG per session in real use.
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT as B;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

fn hash_scalar(domain: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new();
    h.update(domain);
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
}
pub fn pt(p: &EdwardsPoint) -> [u8; 32] {
    p.compress().to_bytes()
}
pub fn unpt(b: &[u8; 32]) -> Result<EdwardsPoint, String> {
    CompressedEdwardsY(*b)
        .decompress()
        .ok_or_else(|| "bad point".to_string())
}
fn seal(
    peer_pk: &[u8; 32],
    ephemeral_seed: &[u8; 32],
    plain: &[u8; 32],
) -> Result<([u8; 32], [u8; 32]), String> {
    let e = hash_scalar(b"ROUT-SEAL-EPHEMERAL", &[ephemeral_seed]);
    let big_e = B * e;
    let shared = unpt(peer_pk)? * e;
    let mut h = Sha512::new();
    h.update(b"ROUT-SEAL-V0");
    h.update(pt(&shared));
    h.update(pt(&big_e));
    let ks = h.finalize();
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = plain[i] ^ ks[i];
    }
    Ok((pt(&big_e), ct))
}
fn unseal(transport_secret: &Scalar, big_e: &[u8; 32], ct: &[u8; 32]) -> Result<[u8; 32], String> {
    let shared = unpt(big_e)? * transport_secret;
    let mut h = Sha512::new();
    h.update(b"ROUT-SEAL-V0");
    h.update(pt(&shared));
    h.update(big_e);
    let ks = h.finalize();
    let mut plain = [0u8; 32];
    for i in 0..32 {
        plain[i] = ct[i] ^ ks[i];
    }
    Ok(plain)
}

/// One participant in ONE domain. Holds only its own dealing
/// polynomial and, after assembly, only its own share x_id.
pub struct Participant {
    pub id: u64,
    a0: Scalar,
    a1: Scalar,
    transport_secret: Scalar,
    pub transport_pk: [u8; 32],
    share: Option<Scalar>,
}
pub struct Dealing {
    pub dealer_id: u64,
    pub commitments: [[u8; 32]; 2], // C0, C1 public
    /// Sealed share for each peer id 1..=3: (ephemeral, ct).
    pub sealed: [([u8; 32], [u8; 32]); 3],
}

impl Participant {
    /// `seed` is generated inside this leg's domain and never
    /// leaves it. Refuses ids outside 1..=3.
    pub fn new(id: u64, seed: &[u8; 32]) -> Result<Self, String> {
        if !(1..=3).contains(&id) {
            return Err("participant id must be 1..=3".into());
        }
        let transport_secret = hash_scalar(b"ROUT-TRANSPORT", &[seed, &[id as u8]]);
        Ok(Participant {
            id,
            a0: hash_scalar(b"ROUT-FROST-DKG-A0", &[seed, &[id as u8]]),
            a1: hash_scalar(b"ROUT-FROST-DKG-A1", &[seed, &[id as u8]]),
            transport_pk: pt(&(B * transport_secret)),
            transport_secret,
            share: None,
        })
    }
    pub fn deal(
        &self,
        peer_transport_pks: &[[u8; 32]; 3],
        ephemeral_seeds: &[[u8; 32]; 3],
    ) -> Result<Dealing, String> {
        let mut sealed = [([0u8; 32], [0u8; 32]); 3];
        for j in 1..=3u64 {
            let s = self.a0 + self.a1 * Scalar::from(j);
            sealed[(j - 1) as usize] = seal(
                &peer_transport_pks[(j - 1) as usize],
                &ephemeral_seeds[(j - 1) as usize],
                &s.to_bytes(),
            )?;
        }
        Ok(Dealing {
            dealer_id: self.id,
            commitments: [pt(&(B * self.a0)), pt(&(B * self.a1))],
            sealed,
        })
    }
    /// Assemble ONLY own share from the 3 dealings (own dealing
    /// included), Feldman-verifying every contribution.
    pub fn assemble_own_share(&mut self, dealings: &[Dealing; 3]) -> Result<[u8; 32], String> {
        let mut x = Scalar::ZERO;
        let mut y = curve25519_dalek::traits::Identity::identity();
        for d in dealings {
            let (eph, ct) = d.sealed[(self.id - 1) as usize];
            let s_bytes = unseal(&self.transport_secret, &eph, &ct)?;
            let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes))
                .ok_or("non-canonical dealt share")?;
            let expect =
                unpt(&d.commitments[0])? + unpt(&d.commitments[1])? * Scalar::from(self.id);
            if B * s != expect {
                return Err(format!(
                    "feldman verification failed for dealer {}",
                    d.dealer_id
                ));
            }
            x += s;
            y += expect;
        }
        self.share = Some(x);
        Ok(pt(&y))
    }
    /// Round 1 nonce commitments (public). Nonce secrets are
    /// re-derived in round 2 from the same seed+msg inside this
    /// domain only; seed must be fresh per session.
    pub fn nonce_commitments(&self, nonce_seed: &[u8; 32], msg: &[u8]) -> ([u8; 32], [u8; 32]) {
        let (d, e) = self.nonces(nonce_seed, msg);
        (pt(&(B * d)), pt(&(B * e)))
    }
    fn nonces(&self, seed: &[u8; 32], msg: &[u8]) -> (Scalar, Scalar) {
        (
            hash_scalar(b"ROUT-FROST-NONCE-D", &[seed, &[self.id as u8], msg]),
            hash_scalar(b"ROUT-FROST-NONCE-E", &[seed, &[self.id as u8], msg]),
        )
    }
    /// Round 2 partial signature z_id (public once emitted).
    pub fn partial_sign(
        &self,
        nonce_seed: &[u8; 32],
        signers: [u64; 2],
        commitments: &[([u8; 32], [u8; 32]); 2],
        group_pk: &[u8; 32],
        msg: &[u8],
    ) -> Result<[u8; 32], String> {
        let share = self.share.ok_or("own share not assembled")?;
        if !signers.contains(&self.id) {
            return Err("not in signer set".into());
        }
        let (r_point, rhos, c) = coordinator_values(signers, commitments, group_pk, msg)?;
        let _ = r_point;
        let k = if signers[0] == self.id { 0 } else { 1 };
        let (d, e) = self.nonces(nonce_seed, msg);
        let lam = lagrange(self.id, &signers);
        let z = d + e * rhos[k] + lam * share * c;
        Ok(z.to_bytes())
    }
}

fn lagrange(id: u64, set: &[u64; 2]) -> Scalar {
    let other = if set[0] == id { set[1] } else { set[0] };
    Scalar::from(other) * (Scalar::from(other) - Scalar::from(id)).invert()
}
fn coordinator_values(
    signers: [u64; 2],
    commitments: &[([u8; 32], [u8; 32]); 2],
    group_pk: &[u8; 32],
    msg: &[u8],
) -> Result<(EdwardsPoint, [Scalar; 2], Scalar), String> {
    if signers[0] == signers[1] || signers.iter().any(|i| !(1..=3).contains(i)) {
        return Err("need 2 distinct signers in 1..=3".into());
    }
    let mut list = Vec::new();
    for k in 0..2 {
        list.push(signers[k] as u8);
        list.extend_from_slice(&commitments[k].0);
        list.extend_from_slice(&commitments[k].1);
    }
    let mut r = curve25519_dalek::traits::Identity::identity();
    let mut rhos = [Scalar::ZERO; 2];
    for k in 0..2 {
        rhos[k] = hash_scalar(
            b"FROST-ED25519-SHA512-v1rho",
            &[&[signers[k] as u8], msg, &list],
        );
        r += unpt(&commitments[k].0)? + unpt(&commitments[k].1)? * rhos[k];
    }
    let mut h = Sha512::new();
    h.update(pt(&r));
    h.update(group_pk);
    h.update(msg);
    let c = Scalar::from_bytes_mod_order_wide(&h.finalize().into());
    Ok((r, rhos, c))
}

/// Coordinator: public data only. Verifies each partial against
/// the signer's public share key Y_id, aggregates to a standard
/// Ed25519 signature. Holds no share, ever.
pub fn aggregate(
    signers: [u64; 2],
    commitments: &[([u8; 32], [u8; 32]); 2],
    share_pks: &[[u8; 32]; 2],
    partials: &[[u8; 32]; 2],
    group_pk: &[u8; 32],
    msg: &[u8],
) -> Result<[u8; 64], String> {
    let (r, rhos, c) = coordinator_values(signers, commitments, group_pk, msg)?;
    let mut z = Scalar::ZERO;
    for k in 0..2 {
        let zi = Option::<Scalar>::from(Scalar::from_canonical_bytes(partials[k]))
            .ok_or("non-canonical partial")?;
        let lam = lagrange(signers[k], &signers);
        let expect = unpt(&commitments[k].0)?
            + unpt(&commitments[k].1)? * rhos[k]
            + unpt(&share_pks[k])? * (lam * c);
        if B * zi != expect {
            return Err(format!("partial {} verification failed", signers[k]));
        }
        z += zi;
    }
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&pt(&r));
    sig[32..].copy_from_slice(&z.to_bytes());
    Ok(sig)
}
/// Group public key from public dealing commitments only.
pub fn group_pk(dealings: &[Dealing; 3]) -> Result<[u8; 32], String> {
    let mut g = curve25519_dalek::traits::Identity::identity();
    for d in dealings {
        g += unpt(&d.commitments[0])?;
    }
    Ok(pt(&g))
}
/// Public share key Y_id from public commitments only.
pub fn share_pk(dealings: &[Dealing; 3], id: u64) -> Result<[u8; 32], String> {
    let mut y = curve25519_dalek::traits::Identity::identity();
    for d in dealings {
        y += unpt(&d.commitments[0])? + unpt(&d.commitments[1])? * Scalar::from(id);
    }
    Ok(pt(&y))
}
pub fn verify(group_pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(group_pk)
        .map(|vk| {
            vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
                .is_ok()
        })
        .unwrap_or(false)
}
