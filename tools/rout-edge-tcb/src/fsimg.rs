//! erofs and squashfs superblock validation. Layouts are the
//! kernel on-disk formats (fs/erofs/erofs_fs.h struct
//! erofs_super_block at offset 1024; fs/squashfs/squashfs_fs.h
//! struct squashfs_super_block at offset 0). Policy is stricter
//! than the kernel: unknown incompat flags refuse, block size
//! pinned to 4096 (dm-verity block), squashfs compression
//! pinned to zstd, all table offsets inside the image.
use crate::{refuse, R};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsType {
    Erofs,
    Squashfs,
}

impl FsType {
    pub fn code(self) -> u8 {
        match self {
            FsType::Erofs => 1,
            FsType::Squashfs => 2,
        }
    }
    pub fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(FsType::Erofs),
            2 => Some(FsType::Squashfs),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            FsType::Erofs => "erofs",
            FsType::Squashfs => "squashfs",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErofsInfo {
    pub blocks: u32,
    pub inos: u64,
    pub root_nid: u16,
    pub meta_blkaddr: u32,
    pub uuid: [u8; 16],
    pub volume_name: [u8; 16],
    pub feature_incompat: u32,
}

/// Known erofs incompat bits (kernel EROFS_FEATURE_INCOMPAT_*):
/// ZERO_PADDING 0x1, COMPR_CFGS 0x2, BIG_PCLUSTER 0x4,
/// CHUNKED_FILE 0x8, DEVICE_TABLE 0x10, COMPR_HEAD2 0x20,
/// ZTAILPACKING 0x40, FRAGMENTS 0x80, DEDUPE 0x100,
/// XATTR_PREFIXES 0x200. Anything else refuses. DEVICE_TABLE
/// also refuses by policy: single-device edge image only.
pub const EROFS_INCOMPAT_KNOWN: u32 = 0x3ff;
pub const EROFS_INCOMPAT_DEVICE_TABLE: u32 = 0x10;

pub fn parse_erofs(image: &[u8]) -> R<ErofsInfo> {
    if image.len() < 1024 + 128 || image.len() % 4096 != 0 {
        return refuse("erofs image length");
    }
    parse_erofs_sb(&image[1024..1024 + 128], (image.len() / 4096) as u64)
}

/// Superblock-only parser (128 bytes), split out so Kani can
/// model-check it symbolically without a 4096-byte image array.
pub fn parse_erofs_sb(b: &[u8], image_blocks: u64) -> R<ErofsInfo> {
    if b.len() != 128 {
        return refuse("erofs superblock length");
    }
    let u16le = |o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap());
    let u32le = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64le = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    if u32le(0) != 0xE0F5_E1E2 {
        return refuse("erofs magic");
    }
    // b[4..8] checksum: mkfs.erofs CRC32C of superblock; not
    // recomputed here (verity root covers the whole image).
    let blkszbits = b[12];
    if blkszbits != 12 {
        return refuse("erofs blkszbits must be 12 (4096)");
    }
    if b[13] > 16 {
        return refuse("erofs sb_extslots range");
    }
    let root_nid = u16le(14);
    let inos = u64le(16);
    if inos == 0 || inos > (1 << 32) {
        return refuse("erofs inos range");
    }
    let blocks = u32le(36);
    if blocks == 0 || blocks as u64 > image_blocks {
        return refuse("erofs blocks beyond image");
    }
    let meta_blkaddr = u32le(40);
    if meta_blkaddr >= blocks {
        return refuse("erofs meta_blkaddr beyond blocks");
    }
    let xattr_blkaddr = u32le(44);
    if xattr_blkaddr != 0 && xattr_blkaddr >= blocks {
        return refuse("erofs xattr_blkaddr beyond blocks");
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&b[48..64]);
    if uuid == [0u8; 16] {
        return refuse("erofs uuid zero");
    }
    let mut volume_name = [0u8; 16];
    volume_name.copy_from_slice(&b[64..80]);
    // Printable ASCII then zero padding only.
    let mut seen_zero = false;
    for &c in &volume_name {
        if c == 0 {
            seen_zero = true;
        } else if seen_zero || !(0x21..=0x7e).contains(&c) {
            return refuse("erofs volume_name not canonical");
        }
    }
    let feature_incompat = u32le(80);
    if feature_incompat & !EROFS_INCOMPAT_KNOWN != 0 {
        return refuse("erofs unknown incompat feature");
    }
    if feature_incompat & EROFS_INCOMPAT_DEVICE_TABLE != 0 {
        return refuse("erofs device table refused (single device)");
    }
    let extra_devices = u16le(86);
    if extra_devices != 0 {
        return refuse("erofs extra_devices must be 0");
    }
    Ok(ErofsInfo {
        blocks,
        inos,
        root_nid,
        meta_blkaddr,
        uuid,
        volume_name,
        feature_incompat,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquashfsInfo {
    pub inodes: u32,
    pub block_size: u32,
    pub compression: u16,
    pub bytes_used: u64,
}

/// Squashfs flags known mask (kernel SQUASHFS_*): UNCOMPRESSED
/// _INODES 0x1, _DATA 0x2, CHECK 0x4, _FRAGMENTS 0x8,
/// NO_FRAGMENTS 0x10, ALWAYS_FRAGMENTS 0x20, DUPLICATES 0x40,
/// EXPORTABLE 0x80, _XATTRS 0x100, NO_XATTRS 0x200,
/// COMPRESSOR_OPTIONS 0x400, _ID 0x800.
pub const SQUASHFS_FLAGS_KNOWN: u16 = 0x0fff;
pub const SQUASHFS_COMP_ZSTD: u16 = 6;

pub fn parse_squashfs(image: &[u8]) -> R<SquashfsInfo> {
    if image.len() < 4096 || image.len() % 4096 != 0 {
        return refuse("squashfs image length");
    }
    parse_squashfs_sb(&image[..96], image.len() as u64)
}

/// Superblock-only parser (96 bytes) for Kani symbolic checks.
pub fn parse_squashfs_sb(b: &[u8], image_len: u64) -> R<SquashfsInfo> {
    if b.len() != 96 {
        return refuse("squashfs superblock length");
    }
    let u16le = |o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap());
    let u32le = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64le = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    if u32le(0) != 0x7371_7368 {
        return refuse("squashfs magic");
    }
    let inodes = u32le(4);
    if inodes == 0 {
        return refuse("squashfs inodes zero");
    }
    let block_size = u32le(12);
    if block_size != 4096 {
        return refuse("squashfs block_size must be 4096");
    }
    let compression = u16le(20);
    if compression != SQUASHFS_COMP_ZSTD {
        return refuse("squashfs compression must be zstd");
    }
    if u16le(22) != 12 {
        return refuse("squashfs block_log must be 12");
    }
    let flags = u16le(24);
    if flags & !SQUASHFS_FLAGS_KNOWN != 0 {
        return refuse("squashfs unknown flags");
    }
    if u16le(28) != 4 || u16le(30) != 0 {
        return refuse("squashfs version must be 4.0");
    }
    let bytes_used = u64le(40);
    if bytes_used < 96 || bytes_used > image_len {
        return refuse("squashfs bytes_used beyond image");
    }
    // Table starts: id 48, xattr 56, inode 64, directory 72,
    // fragment 80, export 88. Each is < bytes_used, except xattr
    // and export may be 0xffffffffffffffff (absent).
    for (off, absent_ok) in [
        (48, false),
        (56, true),
        (64, false),
        (72, false),
        (80, false),
        (88, true),
    ] {
        let v = u64le(off);
        if absent_ok && v == u64::MAX {
            continue;
        }
        if v < 96 || v >= bytes_used {
            return refuse("squashfs table start outside image");
        }
    }
    Ok(SquashfsInfo {
        inodes,
        block_size,
        compression,
        bytes_used,
    })
}

/// Validate exactly the declared filesystem type; the other
/// magic being present does not substitute.
pub fn validate_fs(image: &[u8], fs: FsType) -> R<()> {
    match fs {
        FsType::Erofs => parse_erofs(image).map(|_| ()),
        FsType::Squashfs => parse_squashfs(image).map(|_| ()),
    }
}
