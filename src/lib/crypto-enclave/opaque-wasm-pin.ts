/**
 * SHA-384 of the committed OPAQUE + Argon2id + Shamir (ABI 2) engine, logic in crates/rout-crypto-core
 * (src/lib/crypto-enclave/wasm/rout-opaque.wasm), built deterministically by
 * wasm/rout-opaque/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2, Cargo.lock). The loader refuses any
 * other bytes before compiling; CI rebuilds from source and compares (F.2).
 */
export const ROUT_OPAQUE_WASM_SHA384 =
  "11e9d9d42a915aaf59770acf2d218a33611f5fddf28e5d49bfda8ea4c175bd1d4ce01e19447baa46e6a74f53e00ac23e";
