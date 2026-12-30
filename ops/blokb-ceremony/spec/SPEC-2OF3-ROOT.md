# Native 2-of-3 Multi-Vendor Hybrid Root — spec (ROUT / Delplanche)

Blok B track 2, 2026-12-30. Isolated Draft material. Production
gen59 frozen; nothing here touches live, PQ-day PRs, or real keys.
Fake keys only in tests. Companion code: `crates/rout-ceremony-vss/`
(Feldman VSS, transcript, root policy — all tested, see REPORT.md).

## 1. What this replaces, and why

The existing ceremony kit (#360 track, Tier-S deepening) shares a
seed with GF(256) Shamir plus salted-hash/Merkle share commitments.
Its own honest limit: a hash commitment binds a share to what the
dealer published; it does **not** prove all shares lie on one
polynomial. A cheating or buggy dealer is only caught at
reconstruction time — the worst possible moment.

Feldman VSS closes exactly that gap. Polynomial over the
Ristretto255 scalar field, commitments `C_j = a_j·G` published in a
signed transcript, every custodian verifies their own share alone:

```
y·G  ==  Σ_j x^j · C_j        (per 16-byte limb of the seed)
```

- **Zero-reconstruction verification**: one share + commitments, no
  other share, no secret, any time (ceremony day, quarterly drill,
  after transport).
- **Dealer binding**: all shares verifying against one commitment
  set lie on the same polynomial (discrete-log binding in
  Ristretto255). Inconsistent dealing is caught by the first
  custodian who checks, before anyone leaves the room.
- **Forged-share rejection**: any `y' ≠ y` fails unless the forger
  solves a discrete log. Tested: bit-flip, x-swap, foreign-dealing
  share — 3,600 rejections over 1,200 random dealings.
- Seed encoding is exact: 16-byte limbs, each `< 2^128 < l`, one
  polynomial per limb (32-byte seed = 2 limbs). No mod-order
  reduction of secret material, ever.

Honest trade, stated once: Feldman `C_0 = s·G` is a public image of
each limb. For uniform 128-bit limbs guessing is infeasible, but a
guessed limb can be confirmed, and `k−1` secrecy becomes
computational (DL) instead of Shamir's information-theoretic.
Correct for a high-entropy root seed; **never** use Feldman for
low-entropy secrets. Pedersen VSS (blinding polynomial, hiding
commitments) is the named upgrade if that ever changes; it is not
implemented here and not claimed.

## 2. The 2-of-3 multi-vendor root

Three custodians, three vendors/form factors, no shared failure
mode. Threshold **2-of-3** for every root action.

| Slot | Form factor | Holds | Failure it survives |
|---|---|---|---|
| 1 | Tillitis TKey | Ed25519 root key in a measured-boot device app; VSS share 1 sealed to the device app identity | Host compromise (key never leaves device); vendor lock-in (open hardware/firmware) |
| 2 | Nitrokey 3 | Ed25519 root key (OpenPGP/FIDO2); VSS share 2 on the token's storage / accompanying card | TKey supply/firmware failure; different silicon, different vendor, different country |
| 3 | Steel seed plate | VSS share 3 stamped/engraved, tamper-evident sealed, geographically separate | Total electronics failure, EMP/fire/flood at one site, vendor disappearance |

The steel share (slot 3) is stamped as **two BIP350 Bech32m
chunks of 76 characters** (`ROUTA1...` / `ROUTB1...`, own HRP,
index and checksum per chunk), never as one 138-character
string: past the BIP173/BIP350 90-character limit the checksum
no longer guarantees detection of up to 4 character errors.
Plate: **150x90x3 mm** (140x80x3 rejected on edge margin at
3.3-3.5 mm stamp pitch). Format, exact geometry and order
advice: `spec/STEEL-PLATE.md`; code:
`crates/rout-ceremony-vss/src/share_encoding.rs`.

Each custodian is a **hybrid signer: Ed25519 AND ML-DSA-65**, both
signatures required, either alone invalid (tested as such in
`transcript.rs`). Breaking one algorithm — classical or quantum —
does not forge a custodian; forging a root action needs both
algorithms broken **and** 2 of 3 custodians.

### Honest hardware limit (do not paper over)

Stock TKey and Nitrokey 3 do **not** provide ML-DSA-65 today.
Ed25519 is native on both; ML-DSA-65 is not. The design therefore
splits custody per algorithm until hardware catches up:

- Ed25519 half: on-token, non-exportable, PIN/touch gated.
- ML-DSA-65 half: seed held as a second VSS-shared secret (same
  2-of-3 Feldman dealing, separate polynomial/commitments) and used
  only on the air-gapped ceremony machine; or, roadmap gate, a
  measured TKey app implementing ML-DSA-65 on-device (UNVERIFIED
  until built, benchmarked for RAM/time on-device, and audited —
  ML-DSA-65 signing is heavy for a small MCU and this must be
  measured, not assumed).

Claiming "ML-DSA in hardware" before that measurement would be
theatre. The AND construction keeps the security property either
way; only the custody story differs, and it is written down here.

### Two different secrets, never conflated

1. **Custodian signing keys** (per slot, hybrid): authenticate root
   actions. Loss of one slot → remaining 2 rotate it out (§4).
2. **Root seed** (VSS-shared 2-of-3): the recovery secret from which
   root material is re-derived in a disaster. Shares are verified
   against Feldman commitments without reconstruction; reconstruction
   happens only in a declared recovery or a fake-seed drill.

## 3. TUF role delegation

Root metadata (versioned, expiry ≤ 366 days) delegates:

| Role | Key | Threshold | Validity | Online? |
|---|---|---|---|---|
| root | 3 custodians, hybrid AND each | 2-of-3 | ≤ 366 d | never |
| targets (daily release) | 1 release key | 1 | **90–180 d** | yes, HSM/token |
| snapshot | 1 key | 1 | with targets | yes |
| timestamp | 1 key | 1 | **≤ 30 d** | yes |

Rules enforced in code (`root_policy.rs`, tested): exact root shape
2-of-3; daily window 90–180 days both bounds; timestamp ≤ 30 days;
no key id reused across roles; revoked ids never present in a
delegation; expired/not-yet-valid rejected. Timestamp compromise
can freeze/rollback freshness only — it cannot forge a release,
because targets/snapshot remain root-delegated.

Daily release key: generated on the release host's token/HSM,
delegated by a root action, rotated every 90–180 days or on any
suspicion, whichever first. It signs releases and nothing else; it
cannot delegate, rotate root, or extend its own validity.

## 4. Rotation and revocation

- **Scheduled**: root metadata re-issued at least annually (expiry
  forces it); daily key 90–180 d; timestamp ≤ 30 d.
- **Rotation rule (TUF)**: new root version = old + 1, signed by
  2-of-3 of the **old** root **and** 2-of-3 of the **new** root.
  Enforced in `validate_rotation`; a rotation signed by only one
  side is rejected (tested).
- **Revocation is monotone**: a revoked key id stays revoked in
  every later version; a rotation that drops a revocation is
  rejected (tested). Revoking the daily/timestamp key = root
  rotation delegating to a fresh key id; clients reject the old id
  from that version on.
- **Lost slot**: remaining 2 custodians rotate in a replacement
  slot (new hybrid keys, new share x, re-dealing if the seed share
  may be exposed). **Compromised slot**: same, plus revoke its key
  ids in the same rotation; if compromise of the seed share is
  possible, re-deal the seed with fresh polynomial and commitments
  and a new ceremony transcript — old shares then verify against
  nothing current.
- **Two slots lost/compromised**: disaster recovery from the steel
  share plus one surviving share, or full re-genesis with a new
  root and out-of-band client trust update. There is no silent
  path; that is the point of 2-of-3.

## 5. Ceremony flow (summary; runbook has the checklist)

1. Air-gapped machine, verified ISO/USB (existing Tier-S
   `verify_iso.py`), no network hardware enabled.
2. Generate root seed + coefficients from the machine CSPRNG;
   deal 2-of-3 Feldman shares; compute commitments.
3. Build transcript (ceremony id, shape, commitments, custodian
   hybrid public keys, vendor tags, share x). Each custodian
   verifies **their share against the commitments** on an
   independent device/implementation before signing.
4. Each custodian hybrid-signs the transcript digest (AND). All
   three signatures collected; 2-of-3 is the acceptance threshold,
   3-of-3 is the ceremony-day expectation.
5. Shares sealed to their form factors; steel plate stamped and
   sealed in view of witnesses; transcript + commitments published
   to the transparency log / repo; seed and coefficients zeroized,
   machine wiped.
6. Complaint procedure: any share failing verification aborts the
   ceremony, dealer material is destroyed, restart from step 2 with
   a new ceremony id. Never "fix" a share in place.

## 6. Fire drills

- **Quarterly, zero-reconstruction**: each custodian re-verifies
  their share against the published commitments and proves token
  possession by hybrid-signing a drill challenge. No seed is
  reconstructed; a failed check triggers §4 while 2-of-3 still
  holds.
- **Annually, fake-seed full drill**: complete ceremony + recovery
  with a throwaway seed on the real hardware path, timed, with the
  runbook followed literally. Findings patch the runbook.
- **On any vendor advisory** (TKey/Nitrokey firmware, ML-DSA
  cryptanalysis): assess within the rotation rules; the multi-vendor
  split exists so one advisory never forces a panic migration.
- Drill evidence (transcript digests, signer counts, timings) is
  logged; drill signatures use a drill domain so they can never be
  replayed as root actions.
