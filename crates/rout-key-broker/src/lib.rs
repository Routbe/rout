//! Shared canonical encodings + release-gate verification.
//!
//! The broker never signs caller-supplied bytes. Every signature is
//! over a canonical byte string built here from typed fields, with a
//! domain separator and the monotone epoch bound in. There is no
//! generic-sign, export, decrypt or unwrap operation anywhere.
//! `kr2` is the kr2 s1 seal/open core (hardware AES only,
//! golden-vector pinned) exposed only as typed, allowlisted
//! seal/open ops on the kr2 zone socket; `ipc` is the binary
//! canonical length-prefixed frame v2 every zone speaks.
#![forbid(unsafe_code)]

pub mod blind;
pub mod ipc;
pub mod kr2;

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Trust zones. Each zone has its own Unix socket, its own key and
/// its own peer-uid allowlist; an opcode valid in one zone is
/// meaningless (and refused) in another.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Zone {
    Identity,
    Audit,
    Release,
    Transparency,
    Admin,
    Kr2,
}

impl Zone {
    pub const ALL: [Zone; 6] = [
        Zone::Identity,
        Zone::Audit,
        Zone::Release,
        Zone::Transparency,
        Zone::Admin,
        Zone::Kr2,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Zone::Identity => "identity",
            Zone::Audit => "audit",
            Zone::Release => "release",
            Zone::Transparency => "transparency",
            Zone::Admin => "admin",
            Zone::Kr2 => "kr2",
        }
    }
    /// Zones that hold a signing key (admin and kr2 hold none:
    /// admin advances the epoch, kr2 holds AEAD material instead).
    pub fn key_index(self) -> Option<usize> {
        match self {
            Zone::Identity => Some(0),
            Zone::Audit => Some(1),
            Zone::Release => Some(2),
            Zone::Transparency => Some(3),
            Zone::Admin | Zone::Kr2 => None,
        }
    }
}

fn canon(domain: &[u8], epoch: u64, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + fields.iter().map(|f| f.len()).sum::<usize>());
    out.extend_from_slice(domain);
    out.push(0);
    out.extend_from_slice(&epoch.to_be_bytes());
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Identity zone: session assertion. Audience is a closed enum byte
/// validated by the broker, never free text.
pub fn canon_identity(
    epoch: u64,
    subject_hash: &[u8; 32],
    audience: u8,
    expiry: u64,
    nonce: &[u8; 16],
) -> Vec<u8> {
    canon(
        b"rout.id.session.v1",
        epoch,
        &[subject_hash, &[audience], &expiry.to_be_bytes(), nonce],
    )
}

/// Audit zone: daily checkpoint, same shape as the live #286 signer.
pub fn canon_audit(
    epoch: u64,
    day: u32,
    last_id: u64,
    row_count: u64,
    head_hash: &[u8; 32],
) -> Vec<u8> {
    canon(
        b"rout.audit.checkpoint.v1",
        epoch,
        &[
            &day.to_be_bytes(),
            &last_id.to_be_bytes(),
            &row_count.to_be_bytes(),
            head_hash,
        ],
    )
}

/// Release zone: binds artifact digest to the exact git commit.
pub fn canon_release(epoch: u64, artifact_digest: &[u8; 32], git_sha: &[u8; 20]) -> Vec<u8> {
    canon(
        b"rout.release.artifact.v1",
        epoch,
        &[artifact_digest, git_sha],
    )
}

/// Transparency zone: signed tree head (checkpoint) for the log.
pub fn canon_checkpoint(epoch: u64, tree_size: u64, root: &[u8; 32]) -> Vec<u8> {
    canon(
        b"rout.tlog.checkpoint.v1",
        epoch,
        &[&tree_size.to_be_bytes(), root],
    )
}

/// The statement the hardware key signs and the log leaf commits to.
/// Distinct domain from the broker release signature so a broker
/// signature can never be replayed as a hardware signature.
pub fn release_statement(epoch: u64, artifact_digest: &[u8; 32], git_sha: &[u8; 20]) -> Vec<u8> {
    canon(
        b"rout.release.hardware.v1",
        epoch,
        &[artifact_digest, git_sha],
    )
}

/// HMAC-SHA256 (RFC 2104), shared by kr2 HKDF and blind/pepper.
/// Key block is zeroized; callers zeroize derived keys.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> zeroize::Zeroizing<[u8; 32]> {
    let mut block = zeroize::Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner_hash);
    zeroize::Zeroizing::new(outer.finalize().into())
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// RFC 6962 leaf hash.
pub fn leaf_hash(statement: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + statement.len());
    buf.push(0x00);
    buf.extend_from_slice(statement);
    sha256(&buf)
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..].copy_from_slice(right);
    sha256(&buf)
}

/// Verify an RFC 6962 inclusion proof. `index` is the leaf index,
/// `tree_size` the checkpoint size, `proof` the audit path bottom-up.
/// Fails closed on any structural inconsistency (wrong proof length
/// for the claimed size/index, index out of range, empty tree).
pub fn verify_inclusion(
    leaf: &[u8; 32],
    index: u64,
    tree_size: u64,
    proof: &[[u8; 32]],
    root: &[u8; 32],
) -> Result<(), &'static str> {
    if tree_size == 0 || index >= tree_size {
        return Err("leaf index out of range");
    }
    let (mut fn_, mut sn) = (index, tree_size - 1);
    let mut r = *leaf;
    for p in proof {
        if sn == 0 {
            return Err("proof too long");
        }
        if fn_ % 2 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            while fn_ % 2 == 0 && fn_ != 0 {
                fn_ /= 2;
                sn /= 2;
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ /= 2;
        sn /= 2;
    }
    if sn != 0 {
        return Err("proof too short");
    }
    if &r != root {
        return Err("inclusion root mismatch");
    }
    Ok(())
}

pub fn verify_sig(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), &'static str> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| "bad public key")?;
    vk.verify_strict(msg, &Signature::from_bytes(sig))
        .map_err(|_| "signature verification failed")
}

/// Everything the release gate checks, in one place so the binary
/// and the tests exercise identical logic. All inputs are pinned by
/// the caller (hardware + log public keys come from the release
/// policy, never from the artifact being gated).
pub struct ReleaseEvidence<'a> {
    pub epoch: u64,
    pub git_sha: &'a [u8; 20],
    /// Digest of the artifact bytes as presented to the gate.
    pub artifact_digest: &'a [u8; 32],
    /// Digests from two independent reproducible builds.
    pub build_digest_a: &'a [u8; 32],
    pub build_digest_b: &'a [u8; 32],
    pub hardware_pubkey: &'a [u8; 32],
    pub hardware_sig: &'a [u8; 64],
    pub log_pubkey: &'a [u8; 32],
    pub tree_size: u64,
    pub checkpoint_root: &'a [u8; 32],
    pub checkpoint_sig: &'a [u8; 64],
    pub leaf_index: u64,
    pub inclusion_proof: &'a [[u8; 32]],
}

pub fn verify_release(ev: &ReleaseEvidence) -> Result<(), &'static str> {
    // 1. Reproducible digest: two clean builds and the presented
    //    artifact must be byte-identical.
    if ev.build_digest_a != ev.build_digest_b {
        return Err("reproducible builds diverge");
    }
    if ev.build_digest_a != ev.artifact_digest {
        return Err("artifact does not match reproducible digest");
    }
    let statement = release_statement(ev.epoch, ev.artifact_digest, ev.git_sha);
    // 2. Hardware signature over the reproducible digest statement.
    verify_sig(ev.hardware_pubkey, &statement, ev.hardware_sig)
        .map_err(|_| "hardware signature invalid")?;
    // 3. Transparency: signed checkpoint + inclusion of this exact
    //    statement under that checkpoint root.
    let checkpoint = canon_checkpoint(ev.epoch, ev.tree_size, ev.checkpoint_root);
    verify_sig(ev.log_pubkey, &checkpoint, ev.checkpoint_sig)
        .map_err(|_| "checkpoint signature invalid")?;
    verify_inclusion(
        &leaf_hash(&statement),
        ev.leaf_index,
        ev.tree_size,
        ev.inclusion_proof,
        ev.checkpoint_root,
    )
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex<const N: usize>(s: &str) -> Result<[u8; N], &'static str> {
    let s = s.trim();
    if s.len() != N * 2 {
        return Err("hex length mismatch");
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "bad hex")?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// Build a real RFC 6962 tree over `leaves`, return (root, proof).
    fn tree(leaves: &[[u8; 32]], index: usize) -> ([u8; 32], Vec<[u8; 32]>) {
        fn root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
            match leaves.len() {
                1 => leaves[0],
                n => {
                    let mut k = 1;
                    while k * 2 < n {
                        k *= 2;
                    }
                    node_hash(&root_of(&leaves[..k]), &root_of(&leaves[k..]))
                }
            }
        }
        fn proof_of(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
            if leaves.len() == 1 {
                return vec![];
            }
            let n = leaves.len();
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            if index < k {
                let mut p = proof_of(&leaves[..k], index);
                p.push(root_of(&leaves[k..]));
                p
            } else {
                let mut p = proof_of(&leaves[k..], index - k);
                p.push(root_of(&leaves[..k]));
                p
            }
        }
        (root_of(leaves), proof_of(leaves, index))
    }

    #[test]
    fn inclusion_all_sizes_and_indices() {
        for size in 1..=17usize {
            let leaves: Vec<[u8; 32]> = (0..size).map(|i| leaf_hash(&[i as u8; 8])).collect();
            for index in 0..size {
                let (root, proof) = tree(&leaves, index);
                verify_inclusion(&leaves[index], index as u64, size as u64, &proof, &root)
                    .unwrap_or_else(|e| panic!("size {size} index {index}: {e}"));
                // Negative: wrong leaf, wrong index, truncated proof.
                assert!(verify_inclusion(
                    &leaf_hash(b"evil"),
                    index as u64,
                    size as u64,
                    &proof,
                    &root
                )
                .is_err());
                if size > 1 {
                    assert!(verify_inclusion(
                        &leaves[index],
                        index as u64,
                        size as u64,
                        &proof[..proof.len() - 1],
                        &root
                    )
                    .is_err());
                }
            }
        }
        assert!(verify_inclusion(&[0; 32], 0, 0, &[], &[0; 32]).is_err());
        assert!(verify_inclusion(&[0; 32], 5, 5, &[], &[0; 32]).is_err());
    }

    #[test]
    fn release_gate_happy_and_every_negative() {
        // Ephemeral test keys only; production hardware/log keys are
        // pinned by policy and never generated by this code.
        let hw = key(7);
        let log = key(9);
        let digest = sha256(b"artifact-bytes");
        let git = [3u8; 20];
        let statement = release_statement(4, &digest, &git);
        let hw_sig = hw.sign(&statement).to_bytes();
        let leaves: Vec<[u8; 32]> = (0..8)
            .map(|i| {
                if i == 5 {
                    leaf_hash(&statement)
                } else {
                    leaf_hash(&[i; 4])
                }
            })
            .collect();
        let (root, proof) = tree(&leaves, 5);
        let ck_sig = log.sign(&canon_checkpoint(4, 8, &root)).to_bytes();
        let hw_pk = hw.verifying_key().to_bytes();
        let log_pk = log.verifying_key().to_bytes();
        let base = ReleaseEvidence {
            epoch: 4,
            git_sha: &git,
            artifact_digest: &digest,
            build_digest_a: &digest,
            build_digest_b: &digest,
            hardware_pubkey: &hw_pk,
            hardware_sig: &hw_sig,
            log_pubkey: &log_pk,
            tree_size: 8,
            checkpoint_root: &root,
            checkpoint_sig: &ck_sig,
            leaf_index: 5,
            inclusion_proof: &proof,
        };
        verify_release(&base).unwrap();
        let other = sha256(b"other");
        let bad_sig = key(8).sign(&statement).to_bytes();
        // Each single-field corruption must refuse.
        assert!(verify_release(&ReleaseEvidence {
            build_digest_b: &other,
            ..base
        })
        .is_err());
        assert!(verify_release(&ReleaseEvidence {
            artifact_digest: &other,
            ..base
        })
        .is_err());
        assert!(verify_release(&ReleaseEvidence {
            hardware_sig: &bad_sig,
            ..base
        })
        .is_err());
        assert!(verify_release(&ReleaseEvidence { epoch: 5, ..base }).is_err());
        assert!(verify_release(&ReleaseEvidence {
            leaf_index: 4,
            ..base
        })
        .is_err());
        assert!(verify_release(&ReleaseEvidence {
            checkpoint_sig: &bad_sig,
            ..base
        })
        .is_err());
        assert!(verify_release(&ReleaseEvidence {
            tree_size: 9,
            ..base
        })
        .is_err());
    }

    #[test]
    fn domains_are_separated() {
        let d = [1u8; 32];
        let g = [2u8; 20];
        assert_ne!(canon_release(1, &d, &g), release_statement(1, &d, &g));
        assert_ne!(canon_release(1, &d, &g), canon_release(2, &d, &g));
    }
}
