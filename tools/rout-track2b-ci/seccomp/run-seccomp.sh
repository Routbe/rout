#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 assert_policy.py seccomp.json
cc -O2 -Wall -Wextra -Werror -o /tmp/rout-track2b-seccomp-test seccomp_test.c -lseccomp
/tmp/rout-track2b-seccomp-test
