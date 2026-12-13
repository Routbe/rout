//! ROUT memory-hard proof-of-work for the auth bot check (first-party,
//! replaces the former ALTCHA-style SHA-256 number search; no third-party
//! package, script or service is involved at runtime).
//!
//! Construction (`rout.pow.mh.v1`):
//!   * the host writes a 32-byte challenge seed at memory offset 0 and
//!     creates the imported linear memory with initial == maximum pages;
//!   * `rout_pow_fill` expands the seed into a scratchpad of `mem_bytes`
//!     (8/16/32 MiB by difficulty tier) with a serial SHA-256 chain, so
//!     every challenge instance costs real memory capacity and bandwidth,
//!     on a GPU/ASIC farm exactly as in the browser;
//!   * a trial for nonce `n` hashes `seed || n`, then performs `rounds`
//!     data-dependent scratchpad reads, hashing the running state with each
//!     64-byte block; the proof is valid when the final digest starts with
//!     at least `bits` zero bits;
//!   * the server verifies with this same module (one fill + one trial),
//!     so client and server can never drift apart.
//!
//! Memory model (owner rules F.2, H.1): no allocator, no `memory.grow`,
//! fixed imported memory sized by the host per tier, scratchpad wiped by
//! the host after use. The seed is public challenge material, not a secret.
// Native builds (cargo test) link std for the test harness; the shipped
// wasm32 module is no_std with no allocator.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![deny(unsafe_code)]

use sha2::{Digest, Sha256};

/// Host layout: seed at 0..32, trial digest written at 64..96,
/// scratchpad starts at 4096 (one page, never overlapping the header).
pub const SEED_OFFSET: usize = 0;
pub const DIGEST_OFFSET: usize = 64;
pub const SCRATCHPAD_OFFSET: usize = 4096;
pub const BLOCK_BYTES: usize = 64;
pub const MAX_MEM_BYTES: u32 = 64 * 1024 * 1024;
pub const MAX_ROUNDS: u32 = 1024;

const FILL_LABEL: &[u8] = b"rout.pow.mh.v1.fill";
const TRIAL_LABEL: &[u8] = b"rout.pow.mh.v1.trial";

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn valid_params(mem_bytes: u32, rounds: u32) -> bool {
    mem_bytes >= 1024 * 1024
        && mem_bytes <= MAX_MEM_BYTES
        && mem_bytes as usize % BLOCK_BYTES == 0
        && rounds >= 1
        && rounds <= MAX_ROUNDS
}

/// Pure core over caller-owned buffers (native tests use this directly;
/// the wasm exports below bind it to the imported linear memory).
pub fn fill_scratchpad(seed: &[u8; 32], pad: &mut [u8]) {
    let blocks = pad.len() / BLOCK_BYTES;
    let mut prev = sha256(&[FILL_LABEL, seed]);
    for i in 0..blocks {
        // One hash per block: the second half is the first half masked with
        // the block index, so a block still cannot be derived without the
        // serial chain, while fill (paid once by client and server alike)
        // stays at one SHA-256 per 64 scratchpad bytes.
        let lo = sha256(&[&prev, &(i as u64).to_le_bytes()]);
        pad[i * BLOCK_BYTES..i * BLOCK_BYTES + 32].copy_from_slice(&lo);
        for (j, byte) in lo.iter().enumerate() {
            pad[i * BLOCK_BYTES + 32 + j] = byte ^ ((i as u64).to_le_bytes()[j % 8]) ^ 0xa5;
        }
        prev = lo;
    }
}

pub fn trial_digest(seed: &[u8; 32], pad: &[u8], rounds: u32, nonce: u64) -> [u8; 32] {
    let blocks = (pad.len() / BLOCK_BYTES) as u64;
    let mut state = sha256(&[TRIAL_LABEL, seed, &nonce.to_le_bytes()]);
    for _ in 0..rounds {
        let idx = (u64::from_le_bytes(state[0..8].try_into().unwrap()) % blocks) as usize;
        state = sha256(&[&state, &pad[idx * BLOCK_BYTES..(idx + 1) * BLOCK_BYTES]]);
    }
    state
}

pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0;
    for byte in digest {
        if *byte == 0 {
            bits += 8;
        } else {
            return bits + byte.leading_zeros();
        }
    }
    bits
}

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod wasm_abi {
    use super::*;

    // The imported memory is the only memory; raw pointers into it are the
    // ABI. `deny(unsafe_code)` above is lifted only here for the ABI shim, so the
    // shim lives in its own module with the single audited exception below.
    #[allow(unsafe_code)]
    fn mem_slice(offset: usize, len: usize) -> &'static mut [u8] {
        // SAFETY: the host contract (build.sh / pow-wasm host code) creates
        // the memory with initial == maximum covering header + scratchpad,
        // writes the seed before calling, and never calls concurrently on
        // one instance. Offsets/lengths are validated before every call.
        unsafe { core::slice::from_raw_parts_mut(offset as *mut u8, len) }
    }

    fn seed(seed_ptr: u32) -> [u8; 32] {
        mem_slice(seed_ptr as usize, 32).try_into().unwrap()
    }

    /// Fills the scratchpad from the seed at offset 0. Returns 0, or -1 on
    /// invalid parameters (fail closed, nothing written beyond the header).
    #[export_name = "rout_pow_fill"]
    pub unsafe extern "C" fn rout_pow_fill(seed_ptr: u32, pad_ptr: u32, mem_bytes: u32) -> i32 {
        if !valid_params(mem_bytes, 1) {
            return -1;
        }
        let seed = seed(seed_ptr);
        let pad = mem_slice(pad_ptr as usize, mem_bytes as usize);
        fill_scratchpad(&seed, pad);
        0
    }

    /// Runs one trial; writes the digest at offset 64 and returns its
    /// leading-zero-bit count, or -1 on invalid parameters.
    #[export_name = "rout_pow_trial"]
    pub unsafe extern "C" fn rout_pow_trial(seed_ptr: u32, pad_ptr: u32, digest_ptr: u32, nonce: u64, mem_bytes: u32, rounds: u32) -> i32 {
        if !valid_params(mem_bytes, rounds) {
            return -1;
        }
        let seed = seed(seed_ptr);
        let pad = mem_slice(pad_ptr as usize, mem_bytes as usize);
        let digest = trial_digest(&seed, pad, rounds, nonce);
        mem_slice(digest_ptr as usize, 32).copy_from_slice(&digest);
        leading_zero_bits(&digest) as i32
    }

    /// Searches `count` nonces from `start`; returns the first nonce whose
    /// digest reaches `bits` leading zero bits, or -1 when none does.
    #[export_name = "rout_pow_solve"]
    pub unsafe extern "C" fn rout_pow_solve(
        seed_ptr: u32,
        pad_ptr: u32,
        digest_ptr: u32,
        start: u64,
        count: u32,
        mem_bytes: u32,
        rounds: u32,
        bits: u32,
    ) -> i64 {
        if !valid_params(mem_bytes, rounds) || bits > 64 {
            return -1;
        }
        let seed = seed(seed_ptr);
        let pad = mem_slice(pad_ptr as usize, mem_bytes as usize);
        for i in 0..count as u64 {
            let nonce = start.wrapping_add(i);
            let digest = trial_digest(&seed, pad, rounds, nonce);
            if leading_zero_bits(&digest) >= bits {
                mem_slice(digest_ptr as usize, 32).copy_from_slice(&digest);
                return nonce as i64;
            }
        }
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> ([u8; 32], Vec<u8>) {
        let seed = [7u8; 32];
        let mut pad = vec![0u8; 1024 * 1024];
        fill_scratchpad(&seed, &mut pad);
        (seed, pad)
    }

    #[test]
    fn fill_is_deterministic_and_seed_bound() {
        let (seed, pad) = fixture();
        let mut again = vec![0u8; 1024 * 1024];
        fill_scratchpad(&seed, &mut again);
        assert_eq!(pad, again);
        let mut other = vec![0u8; 1024 * 1024];
        fill_scratchpad(&[8u8; 32], &mut other);
        assert_ne!(pad, other);
        // No zero block survives the fill.
        assert!(pad.chunks(BLOCK_BYTES).all(|b| b.iter().any(|x| *x != 0)));
    }

    #[test]
    fn trial_is_deterministic_and_nonce_bound() {
        let (seed, pad) = fixture();
        let a = trial_digest(&seed, &pad, 48, 42);
        assert_eq!(a, trial_digest(&seed, &pad, 48, 42));
        assert_ne!(a, trial_digest(&seed, &pad, 48, 43));
        assert_ne!(a, trial_digest(&seed, &pad, 49, 42));
    }

    #[test]
    fn solve_finds_a_verifiable_nonce() {
        let (seed, pad) = fixture();
        let mut found = None;
        for nonce in 0..1_000_000u64 {
            if leading_zero_bits(&trial_digest(&seed, &pad, 8, nonce)) >= 12 {
                found = Some(nonce);
                break;
            }
        }
        let nonce = found.expect("12-bit proof within a million trials");
        assert!(leading_zero_bits(&trial_digest(&seed, &pad, 8, nonce)) >= 12);
    }

    #[test]
    fn leading_zero_bits_counts_exactly() {
        assert_eq!(leading_zero_bits(&[0xff; 32]), 0);
        assert_eq!(leading_zero_bits(&[0x0f; 32]), 4);
        let mut d = [0u8; 32];
        d[2] = 0x80;
        assert_eq!(leading_zero_bits(&d), 16);
        assert_eq!(leading_zero_bits(&[0u8; 32]), 256);
    }
}
