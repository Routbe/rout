#!/bin/sh
# Deterministic kit tar: build-kit.sh <kit-dir> <out.tar>
set -eu
KIT=$1; OUT=$2
cd "$KIT"
find . -type f | LC_ALL=C sort > /tmp/kit-files.txt
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 \
    -cf "$OUT" -T /tmp/kit-files.txt
sha256sum "$OUT"
