# Ceremony runbook — checklist (ROUT / Delplanche)

Companion to `SPEC-2OF3-ROOT.md`. Fake-seed drill first, always.
No real key material exists until the owner schedules the ceremony
and supplies hardware; this kit verifies and validates, it does not
decide trust.

## Before
- [ ] Verified ISO/USB (pinned fingerprint from owner's offline
      records, never from the medium — Tier-S `verify_iso.py`).
- [ ] Air-gapped machine: radios physically absent/disabled, fresh
      disk, witnesses present, phones out of the room.
- [ ] TKey + Nitrokey 3 firmware versions recorded; steel blanks
      (150x90x3 mm, `spec/STEEL-PLATE.md`) + tamper-evident seals
      counted: scrap/test, drill, ceremony, spare. Fake chunk pair
      stamped on scrap, read back, decoder-clean.
- [ ] Fake-seed full drill completed on this exact setup within the
      last 12 months; runbook findings applied.

## Dealing
- [ ] Ceremony id generated (16 B) and read aloud; transcript
      domain `ROUT-CEREMONY-TRANSCRIPT-V1`.
- [ ] Root seed + Feldman coefficients from machine CSPRNG only;
      64 uniform bytes per coefficient per limb; never reused.
- [ ] Deal 2-of-3; commitments computed; shares x=1,2,3 assigned
      tkey / nitrokey3 / steel in the transcript.
- [ ] Each custodian verifies their share against the commitments
      (`verify_share`) on an independent path **before** signing.
      Any failure = abort, destroy, new ceremony id. No repairs.
- [ ] Transcript digest read aloud / QR-compared across devices;
      each custodian hybrid-signs (Ed25519 AND ML-DSA-65);
      `count_valid_signers == 3` on ceremony day (threshold is 2).
- [ ] Steel share stamped as two Bech32m chunks (`ROUTA1...` /
      `ROUTB1...`, 76 chars each, layout in `spec/STEEL-PLATE.md`),
      read back by a second person, `decode_and_verify` against
      commitments from the read-back, header/footer matched to
      transcript, sealed. Mis-stamp = destroy plate witnessed,
      restamp on spare; never repair, never bin intact.
- [ ] Seed/coefficients zeroized; machine wiped; transcript +
      commitments + signatures published to log/repo.

## After
- [ ] Quarterly zero-reconstruction drill scheduled (share verify +
      hybrid challenge signature, drill domain).
- [ ] Root expiry (≤366 d), daily-key window (90–180 d), timestamp
      expiry (≤30 d) entered in the calendar with owners.
- [ ] Rotation/revocation contacts and replacement-slot procedure
      (§4 of spec) printed and stored with the steel plate seal log.

## Abort conditions (any one stops the ceremony)
Share verification failure · transcript digest mismatch · signer
count < 3 on the day · unexpected network/radio · firmware version
not as recorded · witness absent. Restart is cheap; a bad root is
forever.
