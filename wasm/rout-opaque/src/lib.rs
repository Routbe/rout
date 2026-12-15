//! ROUT OPAQUE engine ABI shim: RFC 9807 OPAQUE-3DH (opaque-ke
//! 4.0.1, ristretto255 + SHA-512) with Argon2id (RFC 9106) KSF,
//! plus Shamir secret sharing (sss.rs). All protocol logic lives
//! in `crates/rout-crypto-core` (`opaque_engine`); this crate is
//! only the fixed-memory WASM boundary the TS host already speaks
//! (ABI 2, unchanged exports and error codes).
//!
//! Memory model (owner rules F.2, H.1, I.6):
//!   * linear memory is imported; the host creates it per operation
//!     with initial == maximum and zero-fills all of it in `finally`;
//!   * a bump allocator serves the core from the fixed memory above
//!     the host scratch + Argon2 block region — no `memory.grow`,
//!     no free list, the instance is discarded after one call;
//!   * Argon2id block memory is allocated by the core inside that
//!     same fixed memory (the host `blocks` pointer is accepted
//!     for ABI compatibility and bounds-checked, not used);
//!   * randomness comes from the host CSPRNG import `rout_random`.
//!
//! ABI: every export returns 0 on success or a negative error code
//! (-1 args, -2 decode, -3 protocol, -4 ksf; SSS -5/-6). Pointers
//! are byte offsets in the imported memory; fixed-size outputs are
//! written to the given offsets. Sizes come from `rout_len`.
#![no_std]
// ABI exports are unsafe extern "C" by construction; the host
// contract (fixed imported memory, bounds-checked regions) is
// documented at the top of this file.
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

use core::slice;

mod sss;

use rout_crypto_core::opaque_engine as engine;
use rout_crypto_core::opaque_engine::OpaqueEngineError;

// ------------------------------------------------------------------ host

#[link(wasm_import_module = "env")]
extern "C" {
    /// Fills `len` bytes at `ptr` from the host CSPRNG (crypto.getRandomValues).
    fn rout_random(ptr: *mut u8, len: usize);
}

extern "C" {
    /// Linker-defined: first byte after the stack and static data.
    static __heap_base: u8;
}

fn heap_base() -> usize {
    unsafe { &__heap_base as *const u8 as usize }
}

fn mem_bytes() -> usize {
    core::arch::wasm32::memory_size(0) * 65_536
}

/// Bump allocator over the fixed imported memory. Allocations
/// start above the host scratch (64 KiB above heap base) so they
/// can never alias host inputs/outputs; the Argon2 block Vec then
/// occupies the region the host sized the memory for. One call
/// per instance, so freeing is
/// a no-op and exhaustion returns null (allocation failure traps
/// in alloc, which the host maps to one unavailable error).
const HOST_RESERVED: usize = 64 * 1024 + 1024;

struct BumpAlloc {
    next: core::sync::atomic::AtomicUsize,
}

unsafe impl core::alloc::GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        use core::sync::atomic::Ordering;
        let start = heap_base() + HOST_RESERVED;
        let mut cur = self.next.load(Ordering::Relaxed);
        if cur < start {
            cur = start;
        }
        let aligned = (cur + layout.align() - 1) & !(layout.align() - 1);
        let end = match aligned.checked_add(layout.size()) {
            Some(end) if end <= mem_bytes() => end,
            _ => return core::ptr::null_mut(),
        };
        self.next.store(end, Ordering::Relaxed);
        aligned as *mut u8
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: core::alloc::Layout) {}
}

#[global_allocator]
static ALLOCATOR: BumpAlloc = BumpAlloc {
    next: core::sync::atomic::AtomicUsize::new(0),
};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

struct HostRng;
impl HostRng {
    fn fill(&mut self, dest: &mut [u8]) {
        if !dest.is_empty() {
            unsafe { rout_random(dest.as_mut_ptr(), dest.len()) }
        }
    }
}
impl engine::RngCore for HostRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.fill(dest)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), engine::RandError> {
        self.fill(dest);
        Ok(())
    }
}
impl engine::CryptoRng for HostRng {}

// ------------------------------------------------------------------ helpers

const OK: i32 = 0;
const E_ARGS: i32 = -1;

fn region_ok(ptr: usize, len: usize) -> bool {
    match ptr.checked_add(len) {
        Some(end) => ptr >= heap_base() && end <= mem_bytes(),
        None => false,
    }
}

unsafe fn input<'a>(ptr: usize, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if !region_ok(ptr, len) {
        return None;
    }
    Some(slice::from_raw_parts(ptr as *const u8, len))
}

unsafe fn output<'a>(ptr: usize, len: usize) -> Option<&'a mut [u8]> {
    if !region_ok(ptr, len) {
        return None;
    }
    Some(slice::from_raw_parts_mut(ptr as *mut u8, len))
}

unsafe fn write(ptr: usize, bytes: &[u8]) -> Result<(), i32> {
    let out = output(ptr, bytes.len()).ok_or(E_ARGS)?;
    out.copy_from_slice(bytes);
    Ok(())
}

fn code(r: Result<(), i32>) -> i32 {
    match r {
        Ok(()) => OK,
        Err(e) => e,
    }
}

fn map<T>(r: Result<T, OpaqueEngineError>) -> Result<T, i32> {
    r.map_err(|e| e.code())
}

fn len_of(which: u32) -> usize {
    match which {
        1 => engine::LEN_REGISTRATION_REQUEST,
        2 => engine::LEN_REGISTRATION_RESPONSE,
        3 => engine::LEN_REGISTRATION_UPLOAD,
        4 => engine::LEN_KE1,
        5 => engine::LEN_KE2,
        6 => engine::LEN_KE3,
        7 => engine::LEN_SESSION_KEY,
        8 => engine::LEN_EXPORT_KEY,
        9 => engine::LEN_PUBLIC_KEY,
        10 => engine::STATE_MAX,
        _ => 0,
    }
}

unsafe fn write_sized(ptr: usize, len_ptr: usize, bytes: &[u8]) -> Result<(), i32> {
    if bytes.len() > engine::STATE_MAX {
        return Err(E_ARGS);
    }
    write(ptr, bytes)?;
    write(len_ptr, &(bytes.len() as u32).to_le_bytes())
}

unsafe fn sized_input<'a>(ptr: usize, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 || len > engine::STATE_MAX {
        return Err(E_ARGS);
    }
    input(ptr, len).ok_or(E_ARGS)
}

/// The host block region must lie inside the fixed memory (ABI
/// compatibility); the core allocates its own blocks above it.
fn blocks_ok(blocks: usize, m_kib: u32) -> bool {
    let need = (m_kib as usize).saturating_mul(1024);
    blocks.is_multiple_of(1024) && region_ok(blocks, need)
}

// ------------------------------------------------------------------ exports

#[no_mangle]
pub extern "C" fn rout_abi_version() -> u32 {
    // 2: OPAQUE/Argon2id + rout_sss_split / rout_sss_combine (Stap 6).
    2
}

#[no_mangle]
pub extern "C" fn rout_heap_base() -> usize {
    heap_base()
}

#[no_mangle]
pub extern "C" fn rout_len(which: u32) -> usize {
    len_of(which)
}

/// Raw Argon2id (RFC 9106, v1.3). Used for known-answer tests against an
/// independent implementation and for vault key derivation; any parameters.
#[no_mangle]
pub unsafe extern "C" fn rout_argon2id(
    pwd: usize,
    pwd_len: usize,
    salt: usize,
    salt_len: usize,
    out: usize,
    out_len: usize,
    m_kib: u32,
    t: u32,
    p: u32,
    blocks: usize,
) -> i32 {
    code((|| {
        if !blocks_ok(blocks, m_kib) {
            return Err(E_ARGS);
        }
        let pwd = input(pwd, pwd_len).ok_or(E_ARGS)?;
        let salt = input(salt, salt_len).ok_or(E_ARGS)?;
        let out = output(out, out_len).ok_or(E_ARGS)?;
        map(engine::argon2id_into(pwd, salt, out, m_kib, t, p))
    })())
}

// --- client

#[no_mangle]
pub unsafe extern "C" fn rout_client_register_start(
    pwd: usize,
    pwd_len: usize,
    out_request: usize,
    out_state: usize,
    out_state_len: usize,
) -> i32 {
    code((|| {
        let pwd = input(pwd, pwd_len).ok_or(E_ARGS)?;
        let (request, state) = map(engine::client_register_start(&mut HostRng, pwd))?;
        write(out_request, &request)?;
        write_sized(out_state, out_state_len, &state)
    })())
}

#[no_mangle]
pub unsafe extern "C" fn rout_client_register_finish(
    pwd: usize,
    pwd_len: usize,
    state: usize,
    state_len: usize,
    response: usize,
    m_kib: u32,
    t: u32,
    p: u32,
    blocks: usize,
    out_upload: usize,
    out_export_key: usize,
    out_server_pk: usize,
) -> i32 {
    code((|| {
        if !blocks_ok(blocks, m_kib) {
            return Err(E_ARGS);
        }
        let pwd = input(pwd, pwd_len).ok_or(E_ARGS)?;
        let state = sized_input(state, state_len)?;
        let response = input(response, engine::LEN_REGISTRATION_RESPONSE).ok_or(E_ARGS)?;
        let (upload, export_key, server_pk) = map(engine::client_register_finish(
            &mut HostRng,
            pwd,
            state,
            response,
            m_kib,
            t,
            p,
        ))?;
        write(out_upload, &upload)?;
        write(out_export_key, &export_key)?;
        write(out_server_pk, &server_pk)
    })())
}

#[no_mangle]
pub unsafe extern "C" fn rout_client_login_start(
    pwd: usize,
    pwd_len: usize,
    out_ke1: usize,
    out_state: usize,
    out_state_len: usize,
) -> i32 {
    code((|| {
        let pwd = input(pwd, pwd_len).ok_or(E_ARGS)?;
        let (ke1, state) = map(engine::client_login_start(&mut HostRng, pwd))?;
        write(out_ke1, &ke1)?;
        write_sized(out_state, out_state_len, &state)
    })())
}

#[no_mangle]
pub unsafe extern "C" fn rout_client_login_finish(
    pwd: usize,
    pwd_len: usize,
    state: usize,
    state_len: usize,
    ke2: usize,
    ctx: usize,
    ctx_len: usize,
    m_kib: u32,
    t: u32,
    p: u32,
    blocks: usize,
    out_ke3: usize,
    out_session_key: usize,
    out_export_key: usize,
    out_server_pk: usize,
) -> i32 {
    code((|| {
        if !blocks_ok(blocks, m_kib) {
            return Err(E_ARGS);
        }
        let pwd = input(pwd, pwd_len).ok_or(E_ARGS)?;
        let state = sized_input(state, state_len)?;
        let ke2 = input(ke2, engine::LEN_KE2).ok_or(E_ARGS)?;
        let context = input(ctx, ctx_len).ok_or(E_ARGS)?;
        let (ke3, session_key, export_key, server_pk) = map(engine::client_login_finish(
            &mut HostRng,
            pwd,
            state,
            ke2,
            context,
            m_kib,
            t,
            p,
        ))?;
        write(out_ke3, &ke3)?;
        write(out_session_key, &session_key)?;
        write(out_export_key, &export_key)?;
        write(out_server_pk, &server_pk)
    })())
}

// --- server

#[no_mangle]
pub unsafe extern "C" fn rout_server_setup_new(out_setup: usize, out_setup_len: usize) -> i32 {
    code((|| {
        let setup = map(engine::server_setup_new(&mut HostRng))?;
        write_sized(out_setup, out_setup_len, &setup)
    })())
}

#[no_mangle]
pub unsafe extern "C" fn rout_server_public_key(
    setup: usize,
    setup_len: usize,
    out_pk: usize,
) -> i32 {
    code((|| {
        let setup = sized_input(setup, setup_len)?;
        let pk = map(engine::server_public_key(setup))?;
        write(out_pk, &pk)
    })())
}

#[no_mangle]
pub unsafe extern "C" fn rout_server_register_start(
    setup: usize,
    setup_len: usize,
    request: usize,
    cred: usize,
    cred_len: usize,
    out_response: usize,
) -> i32 {
    code((|| {
        let setup = sized_input(setup, setup_len)?;
        let request = input(request, engine::LEN_REGISTRATION_REQUEST).ok_or(E_ARGS)?;
        let cred = input(cred, cred_len).ok_or(E_ARGS)?;
        let response = map(engine::server_register_start(setup, request, cred))?;
        write(out_response, &response)
    })())
}

/// Validates an upload (all points decode) and returns the password file.
#[no_mangle]
pub unsafe extern "C" fn rout_server_register_finish(upload: usize, out_record: usize) -> i32 {
    code((|| {
        let upload = input(upload, engine::LEN_REGISTRATION_UPLOAD).ok_or(E_ARGS)?;
        let record = map(engine::server_register_finish(upload))?;
        write(out_record, &record)
    })())
}

/// `record == 0` runs the RFC 9807 fake-record path (unknown account): the
/// response is indistinguishable and the later finish always fails.
#[no_mangle]
pub unsafe extern "C" fn rout_server_login_start(
    setup: usize,
    setup_len: usize,
    record: usize,
    ke1: usize,
    cred: usize,
    cred_len: usize,
    ctx: usize,
    ctx_len: usize,
    out_ke2: usize,
    out_state: usize,
    out_state_len: usize,
) -> i32 {
    code((|| {
        let setup = sized_input(setup, setup_len)?;
        let record = if record == 0 {
            None
        } else {
            Some(input(record, engine::LEN_REGISTRATION_UPLOAD).ok_or(E_ARGS)?)
        };
        let ke1 = input(ke1, engine::LEN_KE1).ok_or(E_ARGS)?;
        let cred = input(cred, cred_len).ok_or(E_ARGS)?;
        let context = input(ctx, ctx_len).ok_or(E_ARGS)?;
        let (ke2, state) = map(engine::server_login_start(
            &mut HostRng,
            setup,
            record,
            ke1,
            cred,
            context,
        ))?;
        write(out_ke2, &ke2)?;
        write_sized(out_state, out_state_len, &state)
    })())
}

#[no_mangle]
pub unsafe extern "C" fn rout_server_login_finish(
    state: usize,
    state_len: usize,
    ke3: usize,
    ctx: usize,
    ctx_len: usize,
    out_session_key: usize,
) -> i32 {
    code((|| {
        let state = sized_input(state, state_len)?;
        let ke3 = input(ke3, engine::LEN_KE3).ok_or(E_ARGS)?;
        let context = input(ctx, ctx_len).ok_or(E_ARGS)?;
        let session_key = map(engine::server_login_finish(state, ke3, context))?;
        write(out_session_key, &session_key)
    })())
}

// --- Shamir secret sharing (Stap 6, recovery v4)

/// Splits `secret` (1..=64 bytes) into n shares, threshold k (2 <= k <= n <= 16).
/// Writes n * (1 + len) share bytes and n * 32 commitment bytes. The random
/// coefficients come from the host CSPRNG into a stack buffer that is zeroized.
#[no_mangle]
pub unsafe extern "C" fn rout_sss_split(
    secret: usize,
    secret_len: usize,
    k: u32,
    n: u32,
    ctx: usize,
    ctx_len: usize,
    out_shares: usize,
    out_commits: usize,
) -> i32 {
    code((|| {
        let (k, n) = (k as usize, n as usize);
        if !sss::args_ok(secret_len, k, n, ctx_len) {
            return Err(E_ARGS);
        }
        let secret = input(secret, secret_len).ok_or(E_ARGS)?;
        let ctx = input(ctx, ctx_len).ok_or(E_ARGS)?;
        let shares = output(out_shares, n * (1 + secret_len)).ok_or(E_ARGS)?;
        let commits = output(out_commits, n * sss::COMMIT_LEN).ok_or(E_ARGS)?;
        let mut random = [0u8; sss::MAX_SECRET * (sss::MAX_SHARES - 1)];
        let need = (k - 1) * secret_len;
        HostRng.fill(&mut random[..need]);
        let ok = sss::split(secret, k, n, ctx, &mut random[..need], shares, commits);
        zeroize::Zeroize::zeroize(&mut random[..]);
        if ok {
            Ok(())
        } else {
            Err(E_ARGS)
        }
    })())
}

/// Rebuilds the secret from m >= k shares whose commitments all match.
/// -5: fewer than k shares; -6: a commitment does not match.
#[no_mangle]
pub unsafe extern "C" fn rout_sss_combine(
    shares: usize,
    m: u32,
    secret_len: usize,
    k: u32,
    commits: usize,
    ctx: usize,
    ctx_len: usize,
    out_secret: usize,
) -> i32 {
    code((|| {
        let m = m as usize;
        if m == 0
            || m > sss::MAX_SHARES
            || secret_len == 0
            || secret_len > sss::MAX_SECRET
            || ctx_len == 0
            || ctx_len > sss::CONTEXT_MAX
        {
            return Err(E_ARGS);
        }
        let shares = input(shares, m * (1 + secret_len)).ok_or(E_ARGS)?;
        let commits = input(commits, m * sss::COMMIT_LEN).ok_or(E_ARGS)?;
        let ctx = input(ctx, ctx_len).ok_or(E_ARGS)?;
        let out = output(out_secret, secret_len).ok_or(E_ARGS)?;
        sss::combine(shares, m, secret_len, k as usize, commits, ctx, out).inspect_err(|_e| {
            out.fill(0);
        })
    })())
}
