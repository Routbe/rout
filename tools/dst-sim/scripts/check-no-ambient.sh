#!/bin/sh
# Ambient-access gate for DST-covered code: simulated code must take
# Clock/Rng/Net/Storage as injected traits. Direct use of the wall
# clock, OS randomness, sockets or sleeping makes a run
# non-reproducible from its seed, so it is a build failure here.
#
# Usage: check-no-ambient.sh <dir> [<dir>...]
# Exit 0 = clean, 1 = forbidden pattern found, 2 = usage error.
set -eu

if [ "$#" -eq 0 ]; then
  echo "usage: check-no-ambient.sh <dir> [<dir>...]" >&2
  exit 2
fi

# Patterns are deliberately specific to ambient APIs. Comments in
# this crate mention these names in prose; the gate therefore only
# matches code-shaped usage (path or call), not bare words.
pattern='SystemTime::|Instant::now|std::net::|TcpStream|TcpListener|UdpSocket|thread::sleep|getrandom|rand::|OsRng|std::env::var'

status=0
for dir in "$@"; do
  if [ ! -d "$dir" ]; then
    echo "check-no-ambient: not a directory: $dir" >&2
    exit 2
  fi
  # grep exits 1 on no match; that is the clean case.
  if grep -RInE "$pattern" "$dir" --include='*.rs'; then
    echo "check-no-ambient: ambient access found in $dir (see lines above)" >&2
    status=1
  fi
done

if [ "$status" -eq 0 ]; then
  echo "check-no-ambient: clean ($*)"
fi
exit "$status"
