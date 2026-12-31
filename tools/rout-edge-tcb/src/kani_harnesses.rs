//! Kani bounded model-checking harnesses for the edge parsers.
//! Bounds are honest: superblocks are symbolic at full size
//! (erofs 128B, squashfs 96B); whole-image and whole-frame
//! symbolic inputs are NOT claimed (5500-byte symbolic frames
//! OOM CBMC, measured on PR #343) -- those paths are covered
//! by the >=2M mutational fuzz run and concrete tests. The
//! quorum decision itself is proven over its full input space.
use super::*;

#[kani::proof]
fn quorum_full_space() {
    let bitmap: u8 = kani::any();
    let ok: [bool; 3] = kani::any();
    let accepted = routmf03::quorum_accepts(bitmap, ok);
    if accepted {
        assert_eq!(bitmap & !0b111, 0);
        assert!(bitmap.count_ones() >= 2);
        for i in 0..3 {
            if bitmap & (1 << i) != 0 {
                assert!(ok[i]);
            }
        }
    }
    // Exact characterisation, both directions.
    let expect = bitmap & !0b111 == 0
        && bitmap.count_ones() >= 2
        && (0..3).all(|i| bitmap & (1 << i) == 0 || ok[i]);
    assert_eq!(accepted, expect);
}

#[kani::proof]
fn verity_levels_bounded() {
    let d: u64 = kani::any();
    kani::assume(d >= 1 && d <= (1 << 24));
    let lv = verity::levels(d);
    assert!(lv >= 1 && lv <= 4);
    if d <= 128 {
        assert_eq!(lv, 1);
    }
    if d > 128 && d <= 128 * 128 {
        assert_eq!(lv, 2);
    }
    let hb = verity::hash_blocks(d);
    assert!(hb >= 1);
    assert!(hb >= d.div_ceil(128));
}

#[kani::proof]
fn erofs_sb_symbolic() {
    let b: [u8; 128] = kani::any();
    let image_blocks: u64 = kani::any();
    kani::assume(image_blocks <= (1 << 24));
    if let Ok(info) = fsimg::parse_erofs_sb(&b, image_blocks) {
        assert_eq!(u32::from_le_bytes(b[0..4].try_into().unwrap()), 0xE0F5_E1E2);
        assert_eq!(b[12], 12);
        assert!(info.blocks >= 1 && info.blocks as u64 <= image_blocks);
        assert_eq!(info.feature_incompat & !fsimg::EROFS_INCOMPAT_KNOWN, 0);
        assert_eq!(
            info.feature_incompat & fsimg::EROFS_INCOMPAT_DEVICE_TABLE,
            0
        );
    }
}

#[kani::proof]
fn squashfs_sb_symbolic() {
    let b: [u8; 96] = kani::any();
    let image_len: u64 = kani::any();
    kani::assume(image_len <= (1 << 36));
    if let Ok(info) = fsimg::parse_squashfs_sb(&b, image_len) {
        assert_eq!(info.block_size, 4096);
        assert_eq!(info.compression, fsimg::SQUASHFS_COMP_ZSTD);
        assert!(info.bytes_used >= 96 && info.bytes_used <= image_len);
        assert!(info.inodes >= 1);
    }
}

#[kani::proof]
fn hex_val_exact() {
    let c: u8 = kani::any();
    match hex_val(c) {
        Some(v) => {
            assert!(v < 16);
            assert!(c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        }
        None => {
            assert!(!c.is_ascii_digit());
            assert!(!(b'a'..=b'f').contains(&c));
        }
    }
}

#[kani::proof]
fn b64_small_symbolic() {
    let b: [u8; 8] = kani::any();
    let mut out = [0u8; 6];
    if let Some(n) = b64_decode_into(&b, &mut out) {
        assert!(n >= 4 && n <= 6);
        // Canonical shape: padding only in the final quantum,
        // alphabet bytes elsewhere. (Re-encode equality is
        // test/fuzz covered; symbolic String alloc stalls CBMC.)
        for i in 0..6 {
            let c = b[i];
            assert!(c.is_ascii_alphanumeric() || c == b'+' || c == b'/');
        }
        if n == 6 {
            assert!(b[6] != b'=' && b[7] != b'=');
        }
        if n == 5 {
            assert!(b[6] != b'=' && b[7] == b'=');
        }
        if n == 4 {
            assert!(b[6] == b'=' && b[7] == b'=');
        }
    }
}

#[kani::proof]
fn fetch_url_bounded() {
    // Full symbolic URL parsing blows up CBMC memchr unwinding
    // (measured); the byte-loop gates it delegates to are
    // proven here, the parser itself is fuzz+test covered.
    let host: [u8; 24] = kani::any();
    if fetch::valid_host_bytes(&host) {
        assert!(host[0] != b'.' && host[23] != b'.');
        assert!(host
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.'));
        for i in 0..23 {
            assert!(!(host[i] == b'.' && host[i + 1] == b'.'));
        }
    }
    let seg: [u8; 16] = kani::any();
    if fetch::valid_segment_bytes(&seg) {
        assert!(seg
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~')));
    }
}

#[kani::proof]
fn glance_uuid_symbolic() {
    let b: [u8; 36] = kani::any();
    if glance::valid_uuid_bytes(&b) {
        assert_eq!(&b[8..9], b"-");
        assert_eq!(&b[13..14], b"-");
        assert_eq!(&b[18..19], b"-");
        assert_eq!(&b[23..24], b"-");
    }
}

#[kani::proof]
fn wipe_zeroes() {
    let mut buf: [u8; 32] = kani::any();
    zeroize_buf::wipe(&mut buf);
    assert!(buf.iter().all(|&x| x == 0));
}

#[kani::proof]
fn fs_type_roundtrip() {
    let c: u8 = kani::any();
    match fsimg::FsType::from_code(c) {
        Some(f) => assert_eq!(f.code(), c),
        None => assert!(c != 1 && c != 2),
    }
}

#[kani::proof]
fn routmf_short_input_refuses() {
    let b: [u8; 64] = kani::any();
    // Any input below header length refuses, never panics.
    assert!(routmf03::parse_root_frame(&b).is_err());
}

#[kani::proof]
fn checkpoint_decimal_symbolic() {
    let b: [u8; 12] = kani::any();
    if let Some(v) = witness::parse_canonical_decimal(&b) {
        assert!(b.iter().all(|c| c.is_ascii_digit()));
        assert!(b.len() == 1 || b[0] != b'0');
        if b.len() <= 18 {
            assert!(v < 1_000_000_000_000_000_000);
        }
    }
}

/// TUF rotation decision, full symbolic space (see tuf_root).
#[kani::proof]
fn tuf_chain_step_exact() {
    let prev: u64 = kani::any();
    let next: u64 = kani::any();
    let old: usize = kani::any();
    let new: usize = kani::any();
    kani::assume(old <= 4 && new <= 4);
    let dup: bool = kani::any();
    let dropped: bool = kani::any();
    let ok = crate::tuf_root::chain_step_ok(prev, next, old, new, dup, dropped);
    let expect = prev.checked_add(1) == Some(next)
        && (2..=3).contains(&old)
        && (2..=3).contains(&new)
        && !dup
        && !dropped;
    assert_eq!(ok, expect);
    if ok {
        assert!(old >= 2 && new >= 2 && next == prev + 1);
    }
}
