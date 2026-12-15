/**
 * SHA-384 of the committed consolidated crypto engine
 * (src/lib/crypto-core/wasm/rout-crypto.wasm), built deterministically by
 * wasm/rout-crypto/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2,
 * Cargo.lock). The loader refuses any other bytes before compiling; CI
 * rebuilds from source and compares (F.2).
 */
export const ROUT_CRYPTO_WASM_SHA384 =
  "072acce10418e3a045c4db70215a90981a6a1439d30c2ddcf61cc8ab010a62f13a74222c82ae9029ee74bad5544b88fe";
