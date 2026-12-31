//! ROUT / Delplanche — Track A assembly-audit subjects.
//! Complement to Draft #393 (ctgrind dynamic taint): this crate is the
//! static LLVM-IR + machine-code subject. It does NOT re-claim ctgrind
//! results and does NOT audit XChaCha/ML-DSA library code. TEST only,
//! no secrets, no live wiring, hardware_claim=false.
#![no_std]
use core::hint::black_box;
use core::ptr::{read_volatile, write_volatile};

/// Constant-time 32-byte equality: xor-or fold over all bytes, no
/// early exit. Returns 1 iff equal.
#[no_mangle]
pub extern "C" fn rout_ct_eq_32(a: *const u8, b: *const u8) -> u8 {
    let mut acc: u8 = 0;
    let mut i = 0usize;
    while i < 32 {
        // SAFETY: caller contract is two readable 32-byte buffers (audit subject).
        acc |= unsafe { read_volatile(a.add(i)) ^ read_volatile(b.add(i)) };
        i += 1;
    }
    let acc = black_box(acc);
    // branchless acc==0 -> 1 : ((acc-1) >> 7) & 1 for u8 acc
    ((acc.wrapping_sub(1) >> 7) & 1) as u8
}

/// Branchless select: choice 0 -> x, choice 1 -> y (mask arithmetic).
#[no_mangle]
pub extern "C" fn rout_ct_select_u64(choice: u64, x: u64, y: u64) -> u64 {
    let mask = black_box(choice).wrapping_neg(); // 0 or 0xffff..
    black_box(x ^ (mask & (x ^ y)))
}

/// Branchless range check |v| <= bound (bound >= 0), the fold shape
/// demonstrated for ML-DSA is_in_range in Draft #393, isolated here
/// for static audit. Returns 1 iff in range.
#[no_mangle]
pub extern "C" fn rout_ct_range_i32(v: i32, bound: i32) -> u8 {
    let shifted = black_box(v).wrapping_add(bound) as u32;
    let width = (bound as u32).wrapping_mul(2);
    // shifted <= width, branchless via wrapping subtraction sign bit
    let diff = shifted.wrapping_sub(width).wrapping_sub(1);
    ((diff >> 31) & 1) as u8
}

/// Volatile zeroize of 32 bytes (compiler may not elide the stores).
#[no_mangle]
pub extern "C" fn rout_ct_zeroize_32(p: *mut u8) {
    let mut i = 0usize;
    while i < 32 {
        // SAFETY: caller contract is a writable 32-byte buffer.
        unsafe { write_volatile(p.add(i), 0) };
        i += 1;
    }
    black_box(p);
}

// ---- Leaky canaries: the audit MUST flag these, else it proves nothing.

/// CANARY (deliberately leaky): early-exit compare.
#[no_mangle]
pub extern "C" fn rout_canary_early_exit_eq(a: *const u8, b: *const u8) -> u8 {
    let mut i = 0usize;
    while i < 32 {
        // SAFETY: same caller contract as rout_ct_eq_32.
        if unsafe { read_volatile(a.add(i)) } != unsafe { read_volatile(b.add(i)) } {
            return 0;
        }
        i += 1;
    }
    1
}

/// CANARY (deliberately leaky): secret-dependent branch.
#[no_mangle]
pub extern "C" fn rout_canary_secret_branch(secret: u64) -> u64 {
    if black_box(secret) & 1 == 1 {
        black_box(0x1111_1111_1111_1111u64)
    } else {
        black_box(0x2222_2222_2222_2222u64)
    }
}

/// CANARY (deliberately leaky): variable-time division.
#[no_mangle]
pub extern "C" fn rout_canary_div(a: u64, b: u64) -> u64 {
    black_box(a) / black_box(b)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop { core::hint::spin_loop(); }
}
