//! rout-activate gate: networkless decision combining every
//! leg. Accept is a conjunction; there is no partial accept,
//! no override flag, and epoch/generation must strictly
//! advance (anti-rollback). The decision struct reports each
//! leg so a refusal is diagnosable without weakening the gate.
use crate::fsimg::FsType;
use crate::glance::GlanceImage;
use crate::routmf03::RootFrame;
use crate::{refuse, sha256, R};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Decision {
    pub root_quorum: bool,
    pub witness_quorum: bool,
    pub glance_match: bool,
    pub image_hash: bool,
    pub verity_root: bool,
    pub fs_superblock: bool,
    pub epoch_advances: bool,
    pub generation_advances: bool,
}

impl Decision {
    pub fn accepts(&self) -> bool {
        self.root_quorum
            && self.witness_quorum
            && self.glance_match
            && self.image_hash
            && self.verity_root
            && self.fs_superblock
            && self.epoch_advances
            && self.generation_advances
    }
    pub fn legs_passed(&self) -> u32 {
        [
            self.root_quorum,
            self.witness_quorum,
            self.glance_match,
            self.image_hash,
            self.verity_root,
            self.fs_superblock,
            self.epoch_advances,
            self.generation_advances,
        ]
        .iter()
        .filter(|&&x| x)
        .count() as u32
    }
}

pub struct ActivateInputs<'a> {
    pub frame: &'a RootFrame<'a>,
    pub glance: &'a GlanceImage,
    pub image: &'a [u8],
    pub verity_salt: &'a [u8],
    pub current_epoch: u64,
    pub current_generation: u64,
    /// Result of witness::verify_witness_quorum run by caller
    /// with pinned keys (kept separate so pinning stays explicit).
    pub witness_verified_count: Option<usize>,
}

/// Evaluate every leg; never short-circuits into accept.
/// Crypto/quorum legs that error count as failed legs, and the
/// overall result refuses unless all 8 legs pass.
pub fn evaluate(inp: &ActivateInputs) -> Decision {
    let frame = inp.frame;
    let root_quorum = crate::routmf03::verify_root_quorum(frame).is_ok();
    let witness_quorum = matches!(inp.witness_verified_count, Some(n) if n >= 2);
    let fs = FsType::from_code(frame.fs_type);
    let glance_match = inp.glance.size == frame.image_size
        && inp.glance.epoch == frame.epoch
        && Some(inp.glance.fs) == fs
        && crate::ct_eq(&inp.glance.sha256, frame.image_sha256)
        && crate::ct_eq(&inp.glance.verity_root, frame.verity_root)
        && inp.image.len() as u64 == frame.image_size;
    let image_hash = crate::ct_eq(&sha256(inp.image), frame.image_sha256);
    let verity_root = crate::verity::root_hash(inp.image, inp.verity_salt)
        .map(|r| crate::ct_eq(&r, frame.verity_root))
        .unwrap_or(false);
    let fs_superblock = fs
        .map(|f| crate::fsimg::validate_fs(inp.image, f).is_ok())
        .unwrap_or(false);
    Decision {
        root_quorum,
        witness_quorum,
        glance_match,
        image_hash,
        verity_root,
        fs_superblock,
        epoch_advances: frame.epoch > inp.current_epoch,
        generation_advances: frame.generation > inp.current_generation,
    }
}

pub fn activate(inp: &ActivateInputs) -> R<Decision> {
    let d = evaluate(inp);
    if d.accepts() {
        Ok(d)
    } else {
        refuse("rout-activate gate: not all legs pass")
    }
}
