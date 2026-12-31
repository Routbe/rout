# Sigsum verification — ROUT Track 2A

Attribution: ROUT / Delplanche. `hardware_claim=false`.

## What is proven

Offline verification against real data from a public European Sigsum log
(policy `sigsum-test1-2025`, log `https://test.sigsum.org/barreleye`,
witnesses `poc.sigsum.org/nisse`, `rgdd.se/poc-witness`,
`witness1.smartit.nu/witness1`, quorum 2-of-3), captured 2026-12-31 with
read-only GETs. Fixture:
`tools/track2a-trace-sigsum-pqtls/fixtures/sigsum-barreleye.txt`.

Checks (all offline, fail-closed):

1. Log Ed25519 signature over the checkpoint
   `sigsum.org/v1/tree/<sha256(log key)>` / size 296311 / root hash.
2. Witness cosignatures (C2SP `cosignature/v1`): 3/3 policy witnesses
   verified, quorum 2-of-3 met; 15 cosignatures present in the head.
3. Leaf 0 hash `SHA256(0x00 || checksum || signature || key_hash)`.
4. RFC 6962 inclusion proof leaf 0 -> cosigned root (size 296311).
5. Inclusion proof leaf 0 -> older root (size 100000) and consistency
   proof 100000 -> 296311 (append-only between the two heads).

Reproduce:

```sh
cd tools/track2a-trace-sigsum-pqtls
cargo run --release -- verify-sigsum fixtures/sigsum-barreleye.txt
cargo test --locked   # includes tamper negatives: root/nodes/leaf/quorum/size
```

## What is BLOCKED

Submitting a ROUT leaf to the log. `add-leaf` requires a submitter
signing key and a domain hint authorised in DNS. Holding that key in an
agent or CI would violate Zero-Muse-Key (no domain may hold the key
material for ROUT), and no ROUT DNS authorisation exists. No submission
was attempted and no ROUT leaf is claimed logged. Unblocking requires an
owner-held submitter key plus a DNS authorisation decision, each with
separate akkoord. This page therefore proves verifier correctness
against real log data, not ROUT leaf inclusion.
