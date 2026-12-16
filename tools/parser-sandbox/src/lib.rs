//! Ephemeral Wasmtime sandbox for untrusted parser input.
//!
//! One call = one fresh `Store` + `Instance`, dropped afterwards.
//! The guest module is embedded, hash-pinned and import-free: there
//! is no WASI, so a compromised or malicious guest has no filesystem,
//! no network, no clock and no host function to call. The only things
//! it can do are burn its fuel budget, hit the epoch deadline, grow
//! memory into the limiter, or trap — every one of those is a
//! rejection, never an acceptance and never a host crash.

#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use wasmtime::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// The committed guest module, rebuilt and compared in CI
/// (`guest/build.sh --check`).
pub const GUEST_WASM: &[u8] = include_bytes!("../guest/rout-parsers.wasm");

/// SHA-256 of `GUEST_WASM`. The host refuses to run anything else,
/// so swapping the embedded bytes without updating this pin (and the
/// review that comes with it) fails closed at startup.
pub const GUEST_SHA256_HEX: &str =
    "5e71c4a19f58c482de636c3ac07989def1c61437dcdf72efbf223a9170ca3ae1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    CborAttestation,
    Svg,
    PadesPdf,
}

impl Kind {
    pub fn from_name(name: &str) -> Option<Kind> {
        match name {
            "cbor-attestation" => Some(Kind::CborAttestation),
            "svg" => Some(Kind::Svg),
            "pades-pdf" => Some(Kind::PadesPdf),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::CborAttestation => "cbor-attestation",
            Kind::Svg => "svg",
            Kind::PadesPdf => "pades-pdf",
        }
    }

    fn abi_id(self) -> u32 {
        match self {
            Kind::CborAttestation => 1,
            Kind::Svg => 2,
            Kind::PadesPdf => 3,
        }
    }

    /// Input cap, mirrored in the guest. Enforced before any copy.
    pub fn max_bytes(self) -> usize {
        match self {
            Kind::CborAttestation => 64 * 1024,
            Kind::Svg => 1024 * 1024,
            Kind::PadesPdf => 8 * 1024 * 1024,
        }
    }

    /// Fuel budget. Generous for the bounded guest algorithms
    /// (linear scans, capped item counts), far too small for a
    /// denial-of-service loop to matter.
    fn fuel(self) -> u64 {
        match self {
            Kind::CborAttestation => 20_000_000,
            Kind::Svg => 200_000_000,
            Kind::PadesPdf => 500_000_000,
        }
    }

    /// Wall-clock deadline via epoch interruption, independent of
    /// fuel accounting quirks.
    fn deadline(self) -> Duration {
        match self {
            Kind::CborAttestation => Duration::from_millis(500),
            Kind::Svg => Duration::from_millis(2_000),
            Kind::PadesPdf => Duration::from_millis(5_000),
        }
    }
}

/// Hard ceiling on guest linear memory, whatever the input kind.
pub const MAX_GUEST_MEMORY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    /// Guest returned a rejection code (see guest/src/lib.rs).
    Reject(i32),
    /// Input exceeded the kind cap before entering the sandbox.
    TooLarge,
    /// Trap, fuel exhaustion, epoch deadline, memory limit, bad
    /// module: the sandbox refused. Always a rejection.
    SandboxFault(String),
}

impl Verdict {
    pub fn accepted(&self) -> bool {
        matches!(self, Verdict::Accept)
    }
}

struct HostState {
    limits: StoreLimits,
}

fn engine() -> Result<Engine, Verdict> {
    let mut config = Config::new();
    config.consume_fuel(true);
    config.epoch_interruption(true);
    // Nothing the guest does not need: no threads, no SIMD, no
    // memory64, no multi-memory, no reference types beyond the
    // minimum the compiler emits, no component model.
    // Threads, reference types and function references are not
    // even compiled in (their Cargo features stay off); the rest is
    // disabled explicitly here.
    config.wasm_simd(false);
    config.wasm_relaxed_simd(false);
    config.wasm_memory64(false);
    config.wasm_multi_memory(false);
    config.wasm_gc(false);
    Engine::new(&config).map_err(|e| Verdict::SandboxFault(format!("engine: {e}")))
}

fn guest_hash_ok() -> bool {
    let digest = Sha256::digest(GUEST_WASM);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    hex == GUEST_SHA256_HEX
}

/// Parse `input` in a fresh sandbox instance. This is the only
/// production entry point and it only ever runs the pinned guest.
pub fn parse(kind: Kind, input: &[u8]) -> Verdict {
    if input.len() > kind.max_bytes() {
        return Verdict::TooLarge;
    }
    if !guest_hash_ok() {
        return Verdict::SandboxFault("guest module hash mismatch".to_string());
    }
    run_module(kind, GUEST_WASM, input)
}

/// Run an arbitrary module under exactly the production limits.
/// Exposed for the escape tests; production code must use `parse`,
/// which pins the guest bytes. A module with any import is refused
/// before instantiation: there is nothing to link against.
pub fn run_module(kind: Kind, module_bytes: &[u8], input: &[u8]) -> Verdict {
    if input.len() > kind.max_bytes() {
        return Verdict::TooLarge;
    }
    let engine = match engine() {
        Ok(e) => e,
        Err(v) => return v,
    };
    let module = match Module::new(&engine, module_bytes) {
        Ok(m) => m,
        Err(e) => return Verdict::SandboxFault(format!("module: {e}")),
    };
    // Escape hatch closed by construction: any import (WASI
    // fd_write, env.*, sockets, clocks) refuses the module.
    if let Some(import) = module.imports().next() {
        return Verdict::SandboxFault(format!(
            "guest import refused: {}.{}",
            import.module(),
            import.name()
        ));
    }
    let limits = StoreLimitsBuilder::new()
        .memory_size(MAX_GUEST_MEMORY_BYTES)
        .instances(1)
        .memories(1)
        .tables(1)
        .table_elements(1024)
        .build();
    let mut store = Store::new(&engine, HostState { limits });
    store.limiter(|state| &mut state.limits);
    if let Err(e) = store.set_fuel(kind.fuel()) {
        return Verdict::SandboxFault(format!("fuel: {e}"));
    }
    // Epoch deadline: a ticker thread advances the engine epoch
    // until the call returns; the store traps past its deadline.
    store.set_epoch_deadline(1);
    let stop = Arc::new(AtomicBool::new(false));
    let ticker = {
        let engine = engine.clone();
        let stop = Arc::clone(&stop);
        let tick = Duration::from_millis(10);
        let deadline_ticks = (kind.deadline().as_millis() / tick.as_millis()).max(1);
        std::thread::spawn(move || {
            for _ in 0..deadline_ticks {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(tick);
            }
            engine.increment_epoch();
        })
    };
    let verdict = run_instance(&engine, &module, &mut store, kind, input);
    stop.store(true, Ordering::Relaxed);
    let _ = ticker.join();
    verdict
}

fn run_instance(
    engine: &Engine,
    module: &Module,
    store: &mut Store<HostState>,
    kind: Kind,
    input: &[u8],
) -> Verdict {
    let linker = Linker::new(engine);
    let instance = match linker.instantiate(&mut *store, module) {
        Ok(i) => i,
        Err(e) => return Verdict::SandboxFault(format!("instantiate: {e}")),
    };
    let memory = match instance.get_memory(&mut *store, "memory") {
        Some(m) => m,
        None => return Verdict::SandboxFault("guest exports no memory".to_string()),
    };
    let alloc = match instance.get_typed_func::<u32, u32>(&mut *store, "alloc") {
        Ok(f) => f,
        Err(e) => return Verdict::SandboxFault(format!("alloc export: {e}")),
    };
    let parse_fn = match instance.get_typed_func::<(u32, u32, u32), i32>(&mut *store, "parse") {
        Ok(f) => f,
        Err(e) => return Verdict::SandboxFault(format!("parse export: {e}")),
    };
    let len = match u32::try_from(input.len()) {
        Ok(l) => l,
        Err(_) => return Verdict::TooLarge,
    };
    let ptr = match alloc.call(&mut *store, len) {
        Ok(p) => p,
        Err(e) => return Verdict::SandboxFault(format!("alloc trap: {e}")),
    };
    if let Err(e) = memory.write(&mut *store, ptr as usize, input) {
        return Verdict::SandboxFault(format!("input copy: {e}"));
    }
    match parse_fn.call(&mut *store, (kind.abi_id(), ptr, len)) {
        Ok(0) => Verdict::Accept,
        Ok(code) => Verdict::Reject(code),
        Err(e) => Verdict::SandboxFault(format!("parse trap: {e}")),
    }
}
