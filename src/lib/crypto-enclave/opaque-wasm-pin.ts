/**
 * SHA-384 of the committed OPAQUE + Argon2id + Shamir (ABI 2) engine, logic in crates/rout-crypto-core
 * (src/lib/crypto-enclave/wasm/rout-opaque.wasm), built deterministically by
 * wasm/rout-opaque/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2, Cargo.lock). The loader refuses any
 * other bytes before compiling; CI rebuilds from source and compares (F.2).
 */
export const ROUT_OPAQUE_WASM_SHA384 =
  "4b0c934b7aacae59d206ffeea8d38ed82ba66b30faf53e042784e740ab06c97402be10ff660ce47abad65deace092dc3";
