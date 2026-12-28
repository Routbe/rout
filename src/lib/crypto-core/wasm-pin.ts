/**
 * SHA-384 of the committed consolidated crypto engine
 * (src/lib/crypto-core/wasm/rout-crypto.wasm), built deterministically by
 * wasm/rout-crypto/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2,
 * Cargo.lock). The loader refuses any other bytes before compiling; CI
 * rebuilds from source and compares (F.2).
 */
export const ROUT_CRYPTO_WASM_SHA384 =
  "6acc8ffaca55311245f8692d6849cc415024ca8a0fb5e34d802d5825126763398ef5f4deadca64c0db99a4cb457c3032";
