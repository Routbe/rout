# ROUT ceremony kit — Fase 0 air-gap PQ cold root

Attribution: ROUT / Delplanche. Status: **Draft, Fase 0 rehearsal kit.
Production stays frozen on gen59. Nothing here is live, and no real key
material belongs in this repository — tests use fake vectors only.**

Zero-dependency (Python 3 stdlib), fully offline tooling for the one
ceremony that unblocks the PQ custody chain: generating the hybrid PQ
age cold root (ML-KEM-768 + X25519) and the offline signing key on an
air-gapped live-Linux machine, splitting the root 2-of-3, and exporting
public material only. The root is never generated on an online machine.

## Commands

```sh
python3 ceremony.py preflight                 # probe this machine, fail-closed
python3 ceremony.py preflight --simulate sim.json   # rehearsal / tests
python3 ceremony.py steps                     # pinned ceremony order + sha256
python3 ceremony.py hardware-checklist        # Nitrokey 3 / TKey checklist
python3 ceremony.py revocation-template <sha256-fingerprint>
python3 ceremony.py split-fake-test           # deterministic FAKE vector only
python3 ceremony.py scan-export <dir>         # public-only export gate
python3 ceremony.py manifest <dir>            # sha256 manifest for the export
python3 -m unittest discover -s tests -v      # full test suite
```

## Preflight guard (fail-closed)

`preflight` refuses (exit 1) when any of these hold, and also on any
malformed or unknown input — doubt is a FAIL, never a PASS:

- an internal disk (`/dev/sd*`, `nvme*`, `mmcblk*`, `vd*`, `xvd*`) is
  mounted read-write, or mounted at all without `ro` on a non-live
  filesystem;
- any swap is active (`/proc/swaps` non-empty);
- any non-loopback network interface is `up`;
- Wi-Fi or Bluetooth is rfkill-unblocked (state 1), or rfkill reports
  an unknown state;
- a default route exists.

The simulated schema is strict: exactly the keys `mounts`, `swaps`,
`interfaces`, `rfkill`, `default_route`, with exact entry shapes.
Rehearse the whole ceremony with simulated states before touching real
hardware.

## Ceremony order (pinned)

`steps` prints the ten steps and their sha256
(`b01fcbef…aad4`). Any edit to a step changes the hash and must be
reviewed as a ceremony change. Load-bearing orderings, enforced by
tests: preflight before any generation; revocation certificates
pre-signed **before** any export leaves the machine; the 2-of-3 split
is RAM-roundtripped (every pair) before the RAM copy is wiped; the
public export is scanner-gated; shutdown without mounting the internal
disk, then verify the export on a second machine.

## Keys and split

- PQ age cold root: hybrid ML-KEM-768 + X25519 recipient, generated in
  RAM only on the air-gapped machine; only the public recipient string
  and its sha256 fingerprint leave in the export.
- Offline signing key: generated on hardware (Nitrokey 3 / TKey, see
  checklist); only the public key and fingerprint leave.
- Revocation: pre-signed certificates for root and signing key are
  created during the ceremony (`revocation-template` pins the text that
  gets signed), stored with the shares, published to revoke.
- 2-of-3 split: Shamir over GF(256) (poly `0x11b`, generator 3),
  threshold 2 of 3. Each share carries the secret's sha256 commitment
  and its own share sha256; tampered, duplicated, single, or
  mixed-secret shares are refused. Loss of one share or one device
  must not lose the root. Seal each share separately (tamper-evident);
  record share checksums, never share contents.
- Honest limit: this split implementation is small and fully tested
  (all pairs, tamper, duplicates, mixing), but it is new code. Before
  the real ceremony, cross-verify one fake split against an independent
  vetted implementation on the same air-gapped machine; if they
  disagree, stop.

## Public export scanner (fail-closed)

Only these files may leave: `public-key.txt`, `signing-public-key.txt`,
`fingerprints.txt`, `revocation-cert.txt`, `ceremony-log.txt`,
`manifest.sha256`. Anything else — unexpected name, symlink, binary,
oversize, empty directory — fails. Content is rejected on private-key
patterns (age secret keys, PEM/OpenSSH private keys, xprv, share
payloads), possible 12/15/18/21/24-word seed phrases, overlong hex or
base64 blobs. Public recipients (`age1…`), ssh public keys and sha256
fingerprints pass. Private patterns are assembled at runtime so no
literal secret pattern lives in this repo.

## Hardware checklist

`hardware-checklist` prints the Nitrokey 3 / TKey gate: firmware and
attestation verified, PINs set during the ceremony and never stored
with shares, touch confirmation for signing, TKey measurement (UDI +
app digest) recorded, serials in the public ceremony log, spare device
present.

## Non-goals

No network code, no dependencies, no live mutation, no token handling,
no real secrets in repo or tests. Running the real ceremony, and every
step after it (gen60 → 61a → 61b → gen62), needs its own explicit
akkoord per step.
