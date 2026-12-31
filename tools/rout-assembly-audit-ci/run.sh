#!/usr/bin/env bash
# ROUT / Delplanche Track A assembly audit — fail-closed, draft-only.
set -euo pipefail
cd "$(dirname "$0")"
command -v objdump >/dev/null || { echo "FAIL objdump missing"; exit 1; }
command -v llvm-objdump >/dev/null || { echo "FAIL llvm-objdump missing"; exit 1; }
python3 tests/test_audit_parse.py
cargo build --release --locked
cargo rustc --release --locked --lib -- --emit=llvm-ir=target/release/rout-assembly-audit.ll
python3 scripts/audit_assembly.py target/release/librout_assembly_audit.a target/release/rout-assembly-audit.ll
