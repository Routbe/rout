/**
 * SHA-384 of the committed consolidated crypto engine
 * (src/lib/crypto-core/wasm/rout-crypto.wasm), built deterministically by
 * wasm/rout-crypto/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2,
 * Cargo.lock). The loader refuses any other bytes before compiling; CI
 * rebuilds from source and compares (F.2).
 */
export const ROUT_CRYPTO_WASM_SHA384 =
  "6eee228d95565ef333bbd1ec6876c59558bc16b09ee7a11ff911926c46a21c8f27e08cdeb5c797142f4309a866155a9a";
