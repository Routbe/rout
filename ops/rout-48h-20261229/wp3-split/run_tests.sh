#!/bin/sh
# WP3 shadow harness. ROUT / Delplanche. Read-only vs clone; writes only here.
set -eu
cd "$(dirname "$0")"
python3 classifier.py > summary.stdout.json
python3 harness/edges.py > edges.stdout.txt
python3 harness/test_wp3.py 2>&1 | tee test-results.txt
