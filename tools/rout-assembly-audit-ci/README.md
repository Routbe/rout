# rout-assembly-audit-ci — ROUT / Delplanche

Track A static assembly audit. Draft-only, TEST only, v0-software,
`hardware_claim=false`, no live wiring, gen59/main frozen, 0 merges.

## What this adds (and does not re-claim)

Draft #393 proved ctgrind (dynamic taint) root-cause for
XChaCha20-Poly1305 + ML-DSA-65. This track adds the missing static
layer for isolated branchless primitives: LLVM IR (`br i1`, `udiv`/
`sdiv`) plus machine code disassembled by BOTH GNU objdump and
llvm-objdump, which must agree exactly per symbol per category
(conditional jumps, div/idiv, cmov, setcc, instruction count).
It does not audit XChaCha/ML-DSA library code and does not repeat
the ctgrind claim.

Subjects (`src/lib.rs`, `#[no_mangle]`, opt-level 3, fat LTO):
`rout_ct_eq_32` (xor-or fold), `rout_ct_select_u64` (mask select),
`rout_ct_range_i32` (branchless range fold, the shape demonstrated
for ML-DSA `is_in_range` in #393), `rout_ct_zeroize_32` (volatile).

Negative proof (canaries MUST be flagged or the audit fails):
`rout_canary_early_exit_eq`, `rout_canary_secret_branch`
(conditional jump required), `rout_canary_div` (div required).
Missing tool/symbol/function is FAIL, never PASS (fail-closed).

## Honest limits

Static disassembly of these subjects on x86_64 only. Zero conditional
jumps in a subject does not prove constant-time execution of any
larger system (caches, speculative execution, other targets and
library code are out of scope; ctgrind in #393 covers the dynamic
side for the named library paths). Re-run on every toolchain bump:
codegen can reintroduce branches, which is exactly what this gate
exists to catch.

Run: `bash tools/rout-assembly-audit-ci/run.sh` (needs cargo,
objdump, llvm-objdump).
