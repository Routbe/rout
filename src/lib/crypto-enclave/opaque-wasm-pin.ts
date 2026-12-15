/**
 * SHA-384 of the committed OPAQUE + Argon2id + Shamir (ABI 2) engine, logic in crates/rout-crypto-core
 * (src/lib/crypto-enclave/wasm/rout-opaque.wasm), built deterministically by
 * wasm/rout-opaque/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2, Cargo.lock). The loader refuses any
 * other bytes before compiling; CI rebuilds from source and compares (F.2).
 */
export const ROUT_OPAQUE_WASM_SHA384 =
  "e334443c10393153acd107ecc7f6e09a067adc2724088fc1c18c1f623d40f02a1fb163ab011dfda9e340e1858844dd4d";
