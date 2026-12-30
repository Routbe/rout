#!/bin/sh
# Tier-SSS reproducible build. ROUT / Delplanche.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1767052800}"
(cd wasm && cargo test --release ${CARGO_OFFLINE:-} && cargo build --release ${CARGO_OFFLINE:-} --target wasm32-unknown-unknown)
python3 tools/build.py
python3 tools/validate.py
node tools/wasm-smoke.mjs dist/routmail-eu/assets/pq.*.wasm
