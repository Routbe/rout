# rout-sev-snp-verifier

ROUT / Delplanche. Pure-Rust (`#![forbid(unsafe_code)]`) AMD SEV-SNP
attestation verifier: pinned ARK -> ASK -> VCEK chain, report signature,
guest-policy/TCB floors, VCEK-TCB equality, measurement and dm-verity
`report_data` binding. Fail-closed, offline, no hardware claim — see
`docs/track-d-sev-snp/README.md` for the trust model and BLOCKED items.

```sh
cargo test --release
rout-sev-snp-verifier --ark ark.der --ask ask.der --vcek vcek.der \
  --report report.bin --ark-spki-sha256 HEX64 --measurement HEX96 \
  --dm-verity-root HEX64 --nonce HEX64 --min-tcb BL,TEE,SNP,UCODE \
  --now UNIX [--chip-id HEX128] [--max-vmpl N] [--allow-smt]
# exit 0 PASS, 1 FAIL <gate>, 2 usage/IO
```
