/**
 * SHA-384 of the committed consolidated crypto engine
 * (src/lib/crypto-core/wasm/rout-crypto.wasm), built deterministically by
 * wasm/rout-crypto/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2,
 * Cargo.lock). The loader refuses any other bytes before compiling; CI
 * rebuilds from source and compares (F.2).
 */
export const ROUT_CRYPTO_WASM_SHA384 =
  "393d321266ade919282ffe47a84023ec9ce1911bd19392ed4f0e27ccf203597436e7b8024054b48a78e52e4815411f14";
