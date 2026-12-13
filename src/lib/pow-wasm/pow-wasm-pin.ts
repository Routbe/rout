/**
 * SHA-384 of the committed memory-hard proof-of-work engine
 * (src/lib/pow-wasm/rout-pow.wasm), built deterministically by
 * wasm/rout-pow/build.sh (official rustup rustc 1.95.0 with LLVM 22.1.2,
 * Cargo.lock). The host refuses any other bytes before compiling; CI
 * rebuilds from source and compares (owner rule F.2, as for rout-opaque).
 */
export const ROUT_POW_WASM_SHA384 =
  "ab163ab4fe598891f7a171c106412f8e971378179e6cb719438247a67ac64eeef686add457d82781c55874b1553a211e";
