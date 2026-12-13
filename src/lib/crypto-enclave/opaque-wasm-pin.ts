/**
 * SHA-384 of the committed OPAQUE + Argon2id + Shamir (ABI 2) engine
 * (src/lib/crypto-enclave/wasm/rout-opaque.wasm), built deterministically by
 * wasm/rout-opaque/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2, Cargo.lock). The loader refuses any
 * other bytes before compiling; CI rebuilds from source and compares (F.2).
 */
export const ROUT_OPAQUE_WASM_SHA384 = "3f54e2d89f0c684a0d8fd7db7c9e27492add2a2b4d55b792b13e8b2e718ded5c7f70140c83e1a4ac85b55552c9e3a8db";
