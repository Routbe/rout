#!/usr/bin/env bash
# #104 composition-Tamarin runner entrypoint (runs ON the ephemeral VM).
# NOT to be executed without: Level 2 + dc4-a answers + operator akkoord.
# Deadman (90 min) is set by cloud-init before this script starts; this
# script re-arms a second wall and budgets 75 min for the proof so
# signed artefacts export before shutdown. No GitHub token on the VM:
# the #104 checkout arrives as a tarball whose sha256 the operator pins.
set -euo pipefail

DEADMAN_MIN=90
RUN_BUDGET_MIN=75
WORK="${TAMARIN_WORK:-/opt/tamarin104}"
mkdir -p "$WORK/artefacts"

# Second deadman wall (cloud-init systemd timer is the first).
if command -v systemd-run >/dev/null; then
  systemd-run --on-active="${DEADMAN_MIN}min" --unit=tamarin104-deadman-2 \
    /sbin/shutdown -h now "tamarin104 deadman ${DEADMAN_MIN}min" || true
fi
( sleep $((DEADMAN_MIN * 60)); /sbin/shutdown -h now "tamarin104 deadman" ) &
echo $! > "$WORK/deadman.pid"

# Pinned toolchain: identical pins to .github/workflows/
# tamarin-composition.yml on PR #104 (fb537adb). Fail closed on mismatch.
TAMARIN_URL="https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0-linux64-ubuntu.tar.gz"
TAMARIN_SHA256="201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6"
MAUDE_URL="https://github.com/maude-lang/Maude/releases/download/Maude3.5.1/Maude-3.5.1-linux-x86_64.zip"
MAUDE_SHA256="72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c"
: "${CHECKOUT_TARBALL:?pad naar #104-checkout-tarball (fb537adb), meegeleverd zonder token}"
: "${CHECKOUT_SHA256:?sha256 van die tarball, door operator gepind}"
: "${ARTEFACT_SIGNING_KEY:?pad naar minisign/cosign private key, alleen op de VM, wordt mee vernietigd}"

cd "$WORK"
curl -fsSL -o tamarin.tgz "$TAMARIN_URL"
echo "$TAMARIN_SHA256  tamarin.tgz" | sha256sum --check --strict
mkdir -p tools && tar xzf tamarin.tgz --no-same-owner -C tools
curl -fsSL -o maude.zip "$MAUDE_URL"
echo "$MAUDE_SHA256  maude.zip" | sha256sum --check --strict
python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" \
  maude.zip tools/maude
chmod +x tools/tamarin-prover tools/maude/maude

echo "$CHECKOUT_SHA256  $CHECKOUT_TARBALL" | sha256sum --check --strict
mkdir -p checkout && tar xzf "$CHECKOUT_TARBALL" --no-same-owner -C checkout

export TAMARIN="$WORK/tools/tamarin-prover"
export MAUDE_LIB="$WORK/tools/maude"
export TAMARIN_OUT="$WORK/artefacts/tamarin-composition"
export PATH="$WORK/tools/maude:$PATH"
"$TAMARIN" --version | head -1 | tee "$WORK/artefacts/toolchain.txt"

# Full composition suite (all shards sequentially on 8 vCPU/32 GB:
# the 3 revocation shards that OOM/timeout on 16 GB CI are the point).
set +e
timeout --signal=TERM --kill-after=60s "${RUN_BUDGET_MIN}m" \
  checkout/formal/composition/run-tamarin.sh \
  > "$WORK/artefacts/run.log" 2>&1
rc=$?
set -e
echo "run-tamarin rc=$rc" | tee -a "$WORK/artefacts/toolchain.txt"
grep -E "verified|falsified|PASS|FAIL" "$WORK/artefacts/run.log" | tail -n 80 \
  > "$WORK/artefacts/summary.txt" || true

# Signed artefacts: manifest of sha256 over every artefact, signed with
# the operator key. Verification happens off-VM (verify-artefacts.sh).
"$(dirname "$0")/sign-artefacts.sh" "$WORK/artefacts" "$ARTEFACT_SIGNING_KEY"
echo "Klaar (rc=$rc). Exporteer $WORK/artefacts NU; deadman blijft lopen." >&2
echo "Verwijder de VM daarna provider-side; shutdown alleen stopt billing niet overal." >&2
exit "$rc"
