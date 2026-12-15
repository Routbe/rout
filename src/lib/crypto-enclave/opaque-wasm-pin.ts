/**
 * SHA-384 of the committed OPAQUE + Argon2id + Shamir (ABI 2) engine, logic in crates/rout-crypto-core
 * (src/lib/crypto-enclave/wasm/rout-opaque.wasm), built deterministically by
 * wasm/rout-opaque/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2, Cargo.lock). The loader refuses any
 * other bytes before compiling; CI rebuilds from source and compares (F.2).
 */
export const ROUT_OPAQUE_WASM_SHA384 =
  "363617bbdfad2de278b986d465e3972a2dd837b6e169d7bb90f400d1f8c4686b62509edd4dc17547a13b7b5f38729ef5";
