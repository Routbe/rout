#!/usr/bin/env bash
# AVIF generation + verification (ROUT / Delplanche).
# Encodes the committed source PNG to AVIF with libaom-av1, verifies
# ftypavif brand, codec/dimensions via ffprobe, decode roundtrip, and
# that a truncated AVIF is rejected. Emits a SHA-256 manifest.
set -euo pipefail
SRC="${1:-docs/track-e-enclave-audit-avif/assets/rout-mark-1024.png}"
OUTDIR="${2:-avif-out}"
mkdir -p "$OUTDIR"
AVIF="$OUTDIR/rout-mark-1024.avif"

ffmpeg -hide_banner -loglevel error -y -i "$SRC" \
  -c:v libaom-av1 -still-picture 1 -crf 30 -b:v 0 "$AVIF"

# Brand check: bytes 4..12 must be ftypavif
brand="$(python3 -c "import sys; d=open(sys.argv[1],'rb').read(16); print(d[4:12].decode())" "$AVIF")"
[ "$brand" = "ftypavif" ] || { echo "FAIL: brand=$brand"; exit 1; }

probe="$(ffprobe -v error -select_streams v:0 -show_entries stream=codec_name,width,height -of csv=p=0 "$AVIF")"
echo "ffprobe: $probe"
[ "$probe" = "av1,1024,1024" ] || { echo "FAIL: unexpected probe $probe"; exit 1; }

# Decode roundtrip must succeed and keep dimensions
ffmpeg -hide_banner -loglevel error -y -i "$AVIF" "$OUTDIR/roundtrip.png"
rt="$(ffprobe -v error -select_streams v:0 -show_entries stream=width,height -of csv=p=0 "$OUTDIR/roundtrip.png")"
[ "$rt" = "1024,1024" ] || { echo "FAIL: roundtrip $rt"; exit 1; }

# Negative: truncated AVIF must be rejected by the decoder
head -c 64 "$AVIF" > "$OUTDIR/truncated.avif"
if ffmpeg -hide_banner -loglevel error -y -i "$OUTDIR/truncated.avif" "$OUTDIR/truncated.png" 2>/dev/null; then
  echo "FAIL: truncated AVIF decoded successfully"; exit 1
fi
echo "negative truncated-decode: rejected as required"

(cd "$OUTDIR" && sha256sum rout-mark-1024.avif roundtrip.png > SHA256SUMS)
cat "$OUTDIR/SHA256SUMS"
ls -la "$SRC" "$AVIF"
echo "AVIF OK: $AVIF"
