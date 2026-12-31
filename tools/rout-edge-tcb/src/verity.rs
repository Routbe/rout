//! dm-verity (format 1, SHA-256) hash tree + veritysetup
//! superblock. Kernel semantics: every hash is
//! SHA256(salt || block); hashes pack 128 per 4096-byte hash
//! block (zero padded); levels repeat until one hash block
//! remains; root hash = SHA256(salt || top hash block).
//! Cross-checked against an independent Python implementation
//! in ci/verity_crosscheck.py.
use crate::{refuse, sha256_2, R};

pub const BLOCK: usize = 4096;
pub const HASHES_PER_BLOCK: usize = BLOCK / 32; // 128
pub const MAX_DATA_BLOCKS: u64 = 1 << 24; // 64 GiB edge image cap
pub const MAX_SALT: usize = 256;

/// Number of hash-tree levels for `data_blocks` (0 if none).
pub fn levels(data_blocks: u64) -> u32 {
    // Closed form (no loop): 128 hashes per block, so level
    // thresholds are powers of 128. data_blocks is capped at
    // 2^24 by the parsers, i.e. at most 4 levels.
    match data_blocks {
        0 => 0,
        1..=128 => 1,
        129..=16_384 => 2,
        16_385..=2_097_152 => 3,
        _ => 4,
    }
}

/// Total hash blocks across all levels.
pub fn hash_blocks(data_blocks: u64) -> u64 {
    // Sum of per-level hash blocks, closed form.
    if data_blocks == 0 {
        return 0;
    }
    let l1 = data_blocks.div_ceil(HASHES_PER_BLOCK as u64);
    if l1 == 1 {
        return l1;
    }
    let l2 = l1.div_ceil(HASHES_PER_BLOCK as u64);
    if l2 == 1 {
        return l1 + l2;
    }
    let l3 = l2.div_ceil(HASHES_PER_BLOCK as u64);
    if l3 == 1 {
        return l1 + l2 + l3;
    }
    let l4 = l3.div_ceil(HASHES_PER_BLOCK as u64);
    l1 + l2 + l3 + l4
}

fn hash_block(salt: &[u8], hashes: &[[u8; 32]]) -> [u8; BLOCK] {
    let mut block = [0u8; BLOCK];
    for (i, h) in hashes.iter().enumerate() {
        block[i * 32..i * 32 + 32].copy_from_slice(h);
    }
    let _ = salt;
    block
}

/// Compute the dm-verity root hash over `image`
/// (length must be a non-zero multiple of 4096).
pub fn root_hash(image: &[u8], salt: &[u8]) -> R<[u8; 32]> {
    if image.is_empty() || image.len() % BLOCK != 0 {
        return refuse("verity image not a non-zero 4096 multiple");
    }
    if salt.len() > MAX_SALT {
        return refuse("verity salt too long");
    }
    let data_blocks = (image.len() / BLOCK) as u64;
    if data_blocks > MAX_DATA_BLOCKS {
        return refuse("verity image too large");
    }
    let mut cur: Vec<[u8; 32]> = image
        .chunks_exact(BLOCK)
        .map(|b| sha256_2(salt, b))
        .collect();
    loop {
        let blocks: Vec<[u8; BLOCK]> = cur
            .chunks(HASHES_PER_BLOCK)
            .map(|c| hash_block(salt, c))
            .collect();
        if blocks.len() == 1 {
            return Ok(sha256_2(salt, &blocks[0]));
        }
        cur = blocks.iter().map(|b| sha256_2(salt, b)).collect();
    }
}

/// Verify one data block against the root using the hash blocks
/// on its path (level 0 first). Each proof block is a full
/// 4096-byte hash block; the slot for this block must match at
/// every level and the top block must hash to the root.
pub fn verify_block(
    block: &[u8],
    index: u64,
    data_blocks: u64,
    salt: &[u8],
    proof: &[[u8; BLOCK]],
    root: &[u8; 32],
) -> R<()> {
    if block.len() != BLOCK
        || index >= data_blocks
        || data_blocks == 0
        || data_blocks > MAX_DATA_BLOCKS
    {
        return refuse("verity block index/length");
    }
    if proof.len() as u32 != levels(data_blocks) {
        return refuse("verity proof depth");
    }
    let mut digest = sha256_2(salt, block);
    let mut idx = index;
    for hb in proof {
        let slot = (idx % HASHES_PER_BLOCK as u64) as usize;
        if hb[slot * 32..slot * 32 + 32] != digest {
            return refuse("verity proof slot mismatch");
        }
        digest = sha256_2(salt, hb);
        idx /= HASHES_PER_BLOCK as u64;
    }
    if !crate::ct_eq(&digest, root) {
        return refuse("verity root mismatch");
    }
    Ok(())
}

/// veritysetup superblock (512 bytes, little-endian fields):
/// signature "verity\0\0" 8, version u32=1, hash_type u32=1,
/// uuid 16, algorithm 32 ("sha256" zero-padded),
/// data_block_size u32, hash_block_size u32, data_blocks u64,
/// salt_size u16, reserved6, salt 256, padding to 512.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Superblock {
    pub uuid: [u8; 16],
    pub data_blocks: u64,
    pub salt: Vec<u8>,
}

pub fn parse_superblock(b: &[u8]) -> R<Superblock> {
    if b.len() != 512 {
        return refuse("verity superblock length");
    }
    if &b[0..8] != b"verity\0\0" {
        return refuse("verity superblock signature");
    }
    let u32le = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    if u32le(8) != 1 {
        return refuse("verity superblock version");
    }
    if u32le(12) != 1 {
        return refuse("verity hash_type must be 1 (normal)");
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&b[16..32]);
    if uuid == [0u8; 16] {
        return refuse("verity uuid zero");
    }
    let mut alg = [0u8; 32];
    alg[..6].copy_from_slice(b"sha256");
    if b[32..64] != alg {
        return refuse("verity algorithm must be sha256");
    }
    if u32le(64) != BLOCK as u32 || u32le(68) != BLOCK as u32 {
        return refuse("verity block sizes must be 4096");
    }
    let data_blocks = u64::from_le_bytes(b[72..80].try_into().unwrap());
    if data_blocks == 0 || data_blocks > MAX_DATA_BLOCKS {
        return refuse("verity data_blocks range");
    }
    let salt_size = u16::from_le_bytes(b[80..82].try_into().unwrap()) as usize;
    if salt_size > MAX_SALT {
        return refuse("verity salt_size range");
    }
    if b[82..88] != [0u8; 6] {
        return refuse("verity reserved non-zero");
    }
    if b[88 + salt_size..512].iter().any(|&x| x != 0) {
        return refuse("verity salt padding non-zero");
    }
    Ok(Superblock {
        uuid,
        data_blocks,
        salt: b[88..88 + salt_size].to_vec(),
    })
}

pub fn encode_superblock(sb: &Superblock) -> R<[u8; 512]> {
    if sb.salt.len() > MAX_SALT || sb.data_blocks == 0 {
        return refuse("verity encode range");
    }
    let mut b = [0u8; 512];
    b[0..8].copy_from_slice(b"verity\0\0");
    b[8..12].copy_from_slice(&1u32.to_le_bytes());
    b[12..16].copy_from_slice(&1u32.to_le_bytes());
    b[16..32].copy_from_slice(&sb.uuid);
    b[32..38].copy_from_slice(b"sha256");
    b[64..68].copy_from_slice(&(BLOCK as u32).to_le_bytes());
    b[68..72].copy_from_slice(&(BLOCK as u32).to_le_bytes());
    b[72..80].copy_from_slice(&sb.data_blocks.to_le_bytes());
    b[80..82].copy_from_slice(&(sb.salt.len() as u16).to_le_bytes());
    b[88..88 + sb.salt.len()].copy_from_slice(&sb.salt);
    Ok(b)
}
