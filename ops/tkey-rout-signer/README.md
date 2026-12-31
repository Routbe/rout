# tkey-rout-signer (PoC, Draft only)

Domain-separated Ed25519 signing oracle for the Tillitis TKey,
covering three ROUT root roles — ROUTMF03, TUF root, ROUT-POLICY —
with one unrelated key per domain, transcript-bound signatures,
touch-per-signature, and a fail-closed state machine.

Attribution: ROUT / Delplanche. Status: proof of concept and
specification for co-engineering review. **Not production, not
audited, not merged, no live system depends on it, no real key has
ever been derived with it.**

## Contents

- `SPEC.md` — protocol, key derivation, transcript, state machine,
  threat model (including the no-display limitation), hybrid
  ML-DSA-65 note (verifier-side AND requirement; on-device ML-DSA
  explicitly not claimed), lifecycle and gates.
- `device-app/rout_signer_core.h` — platform-independent RISC-V
  device-app core (domain table, transcript, state machine).
- `device-app/main.c` — device-app glue skeleton with explicit
  tkey-libs integration points; refuses to fake a device build.
- `host/simulator.py` — host simulator implementing the exact spec
  semantics with a fixed public test CDI (keys are worthless).
- `host/ed25519_ref.py` — pure-Python RFC 8032 reference for tests
  only; not constant-time, never for real keys.
- `tests/test_simulator.py` — 15 simulator tests: domain separation,
  cross-domain/tamper rejection, touch/single-use, ordering,
  oversize, abort, chunking, read-only commands.

## Run the tests

```sh
python3 -m unittest discover -s tests -v
gcc -std=c11 -Wall -Wextra -Werror -DROUT_HOST_SYNTAX_CHECK \
    -fsyntax-only device-app/main.c
```

## Gates before any real use

1. Tillitis co-engineering review of the design and integration
   points (framing protocol, CDI handling, touch/LED semantics).
2. Reviewed constant-time Ed25519/BLAKE2s/SHA-256 binding via
   tkey-libs; reproducible RISC-V build with pinned measurement.
3. On-hardware tests (Bellatrix/Castor), incl. USS behaviour.
4. Verifier integration in ROUTMF03/TUF/POLICY for the transcript
   construction, with hybrid Ed25519 AND ML-DSA-65 enforcement.
5. Root-ceremony procedure: public-key pinning, m-of-n custodians,
   transparency logging, app-upgrade = key-rotation rule.
