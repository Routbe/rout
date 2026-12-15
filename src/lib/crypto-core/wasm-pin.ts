/**
 * SHA-384 of the committed consolidated crypto engine
 * (src/lib/crypto-core/wasm/rout-crypto.wasm), built deterministically by
 * wasm/rout-crypto/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2,
 * Cargo.lock). The loader refuses any other bytes before compiling; CI
 * rebuilds from source and compares (F.2).
 */
export const ROUT_CRYPTO_WASM_SHA384 =
  "2ab0a45a96701f618690578a8f26de6ac6b2bb4ade8d84b02a3a9d9060dfbe8275110da934ccc4f2d1b06f28c4fa3a73";
