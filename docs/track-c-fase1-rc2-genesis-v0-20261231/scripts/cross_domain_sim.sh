#!/bin/sh
# Cross-domain SIMULATION: 3 separate leg processes, each holding
# exactly one share in its own state dir; coordinator aggregates
# public data only. Same machine => this is NOT genesis and must
# never be labelled as such. Real genesis needs leg1 GitHub
# OIDC/SLSA, leg2 independent build/EU-KMS, leg3 owner enclave
# outside sandbox: BLOCKED/OWNER-ONLY until those exist.
set -eu
BIN_DIR=${1:-genesis-v0/target/debug}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf 'rout genesis v0 cross-domain rehearsal\n' > "$T/msg.txt"
export ROUT_LEG_COUNT=1
"$BIN_DIR/genesis-leg" init --id 1 --leg github-oidc-slsa --state "$T/leg1"
"$BIN_DIR/genesis-leg" init --id 2 --leg independent-build-eu-kms --state "$T/leg2"
"$BIN_DIR/genesis-leg" init --id 3 --leg owner-device-enclave --state "$T/leg3"
cat "$T/leg1/transport-pk.hex" "$T/leg2/transport-pk.hex" "$T/leg3/transport-pk.hex" > "$T/peer-pks.txt"
for i in 1 2 3; do
  "$BIN_DIR/genesis-leg" deal --state "$T/leg$i" --peer-pks "$T/peer-pks.txt" --out "$T/dealing$i.txt"
done
cat "$T/dealing1.txt" "$T/dealing2.txt" "$T/dealing3.txt" > "$T/dealings.txt"
for pair in "1,2" "1,3" "2,3"; do
  a=${pair%,*}; b=${pair#*,}
  # Fresh nonce seed per signing session per leg (rotate state).
  for i in $a $b; do
    "$BIN_DIR/genesis-leg" nonce --state "$T/leg$i" --msg "$T/msg.txt" --out "$T/nonce$i.txt"
  done
  cat "$T/nonce$a.txt" "$T/nonce$b.txt" > "$T/nonces.txt"
  for i in $a $b; do
    "$BIN_DIR/genesis-leg" partial --state "$T/leg$i" --dealings "$T/dealings.txt" \
      --nonces "$T/nonces.txt" --signers "$pair" --msg "$T/msg.txt" --out "$T/partial$i.txt"
  done
  cat "$T/partial$a.txt" "$T/partial$b.txt" > "$T/partials.txt"
  "$BIN_DIR/genesis-v0" aggregate --dealings "$T/dealings.txt" --nonces "$T/nonces.txt" \
    --partials "$T/partials.txt" --signers "$pair" --msg "$T/msg.txt"
  echo "PASS simulation pair $pair (separate leg processes, public coordinator)"
done
"$BIN_DIR/genesis-v0" status
echo "SIMULATION ONLY: same machine, NOT genesis. Real cross-domain genesis BLOCKED/OWNER-ONLY."
