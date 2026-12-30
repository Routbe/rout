# Steel plate share — Bech32m chunks + plate geometry (ROUT / Delplanche)

Blok B track 2 follow-up, 2026-12-30. Isolated Draft material;
production gen59 frozen, nothing ordered, nothing stamped, fake
keys only. Code: `crates/rout-ceremony-vss/src/share_encoding.rs`
(constants there are the machine-checked copy of the numbers here).

## 1. The encoding fix: 138 chars once -> 76 + 76

A single 138-character share string is outside the BIP173/BIP350
90-character limit inside which the Bech32(m) BCH checksum
guarantees detection of up to 4 character errors. Past 90
characters that guarantee is gone: a stamping or transcription
error can pass the checksum undetected. That is the defect.

The share is therefore encoded as **two independent BIP350
Bech32m strings**, one per Feldman limb of the 32-byte root seed:

```text
A: ROUTA1<64 data chars><6 checksum chars>    76 chars total
B: ROUTB1<64 data chars><6 checksum chars>    76 chars total
```

- Own HRP per chunk (`routa` / `routb`): the chunk index is in
  the HRP, in a payload byte, and covered by the checksum.
- Own BIP350 checksum per chunk (constant `0x2bc830a3`; a
  BIP173 Bech32-checksummed string is rejected, tested).
- 76 <= 80 (design ceiling) and 76 <= 90, so the up-to-4-error
  detection guarantee applies to each half separately.
- Encoder output is all-uppercase (steel stamps; BIP173 allows
  all-upper, checksum over the lowercase HRP). Decoder accepts
  all-upper or all-lower per chunk, rejects mixed case.
- Payload per chunk, exactly 40 bytes -> exactly 64 data chars,
  no padding bits: version, share x, chunk byte, shape byte
  (k, limb count = 2), 4-byte dealing tag (mix-up guard only),
  one 32-byte limb scalar. Full layout in the module doc.
- Halves from different dealings or different shares refuse to
  combine (x / k / tag mismatch). Acceptance of a read-back
  plate is `decode_and_verify`: decode + tag recompute + Feldman
  equation against the published commitments. Plain decode is
  transcription feedback, never acceptance.
- Fixed format for the 32-byte seed only. 16/64-byte seeds are
  rejected by the encoder; they would need a new version and
  new plate geometry, never a stretched string.

Evidence (`tests/share_encoding.rs`, local offline): independent
Python BIP350 reference vector; 300 roundtrips (upper, lower,
B-then-A, reconstruction with a second share); typo detection
per half — 1-char exhaustive (5,320 cases, both halves, every
position x every other alphanumeric), adjacent transpositions
exhaustive, insertion/deletion at every position, and 8,000
sampled cases each for 2, 3 and 4-char typos in the
data+checksum region, all rejected.

## 2. Plate geometry: 150x90x3 chosen, 140x80x3 rejected

Stamp assumptions, stated so they can be checked against the
real stamp set before anything is ordered or stamped:

- 3 mm stamp set: glyph height 3.0 mm, glyph width at most
  2.2 mm (verify on scrap; if wider, recompute with the formula
  in `share_encoding.rs` before stamping).
- Pitch (centre-to-centre) 3.3-3.5 mm, jig set to nominal
  3.4 mm; the layout must fit at the 3.5 mm worst case.
- Design criterion: glyph-edge to plate-edge margin >= 8.0 mm
  on every side (stamp impact near an edge curls/deforms 3 mm
  plate, corners are radiused, the plate is handled and sealed;
  this is a chosen engineering criterion, not a cited standard).

Layout: each 76-char chunk is two lines of 38 chars (line 1 =
HRP + separator + data 1-32, line 2 = data 33-64 + checksum).
No spaces or blank slots inside a line for grouping: 38 chars
plus a blank every 4 chars is 47 slots, 46 x 3.5 = 161 mm of
centre span, wider than either plate; a blank every 8 chars
leaves a 2.15 mm edge margin on the 150 mm plate. Grouping for
read-back is done with a paper template/ruler overlay, not
stamped. 19 chars x 8 lines was also rejected: it forces
10 text lines into the height, compresses line pitch, and
multiplies line-skip transcription risk for no benefit.

Horizontal fit for a 38-char line (centre span = 37 x pitch):

| pitch | centre span | edge margin, 150 mm | edge margin, 140 mm |
|---|---|---|---|
| 3.3 mm | 122.1 mm | 12.85 mm | 7.85 mm |
| 3.4 mm | 125.8 mm | 11.00 mm | 6.00 mm |
| 3.5 mm | 129.5 mm | 9.15 mm | 4.15 mm |

**Decision: 150x90x3 mm.** It keeps >= 9.15 mm edge margin over
the whole pitch range. The 140x80x3 mm plate fails the 8 mm
criterion at every pitch in the range (7.85 mm even at the
3.3 mm best case, 4.15 mm at worst case) and is rejected; do
not "make it fit" by squeezing pitch below 3.3 mm, glyphs then
crowd and read-back ambiguity rises. These numbers are asserted
in `share_encoding.rs` unit tests, not just written here.

Exact layout on 150x90 (origin top-left, mm, nominal pitch
3.4 mm; first-char centre x = 12.10 mm, last-char centre
x = 137.90 mm for the 38-char lines):

| line | content | chars | y centre |
|---|---|---|---|
| header | `ROUT VSS 2 OF 3 SHARE 3` (x digit = share x) | 23 slots, 17 stamped | 14 |
| A1 | chunk A chars 1-38 | 38 | 28 |
| A2 | chunk A chars 39-76 | 38 | 36 |
| B1 | chunk B chars 1-38 | 38 | 52 |
| B2 | chunk B chars 39-76 | 38 | 60 |
| footer | `TAG XXXXXXXX` (8 hex chars of the dealing tag) | 12 slots, 11 stamped | 74 |

Header and footer are centred on the same pitch grid (spaces
are empty slots). Line pitch inside a chunk is 8 mm, the A/B
chunk gap is 16 mm, header/footer gaps 14 mm. Glyph-edge
margins: top 12.5 mm, bottom 14.5 mm, sides 11.00 mm at
nominal pitch (9.15 mm worst case). Total stamped glyphs:
17 + 152 + 11 = 180.

Header/footer are not checksum-protected. They exist so a human
can match plate to transcript (share x, dealing tag) without
decoding. If header/footer ever conflict with the decoded
payload, the plate is quarantined and destroyed, never
"corrected" by hand: the payload + Feldman verification is
authoritative, a conflicting plate is a defective plate.

## 3. Order advice (advice only, nothing ordered)

Order **blanks only**. The supplier must never see share text:
no pre-engraved plate, no online engraving service, no photo of
a stamped plate sent anywhere (a photo is a copy of the share).

- Spec per blank: 150 x 90 x 3.0 mm, stainless 316L (1.4404),
  brushed/matte finish, deburred edges, corners radiused
  R2-R3 mm, flat, no coating/paint/lacquer, no drilled hole,
  no printed logo or text.
- Quantity: 4 identical blanks from one batch — 1 scrap/test,
  1 fake-seed drill, 1 ceremony, 1 spare blank present at the
  ceremony for a mis-stamp. Count all blanks in the seal log.
  Never stamp a duplicate of the real share: a second stamped
  plate is a second copy of the share and silently changes the
  2-of-3 custody story.
- On receipt, measure with a caliper: accept width >= 148 mm
  (edge margin at 3.5 mm pitch is then still >= 8.15 mm),
  height >= 88 mm, thickness 3.0 mm nominal; reject warped or
  sharp-edged blanks. Recompute margins if a dimension differs.
- Stamp set: 3 mm uppercase alphanumeric. Before the ceremony,
  stamp a full fake chunk pair on the scrap blank from the same
  batch (316L work-hardens; solid steel anvil/block, one firm
  strike per glyph, no double-strikes), measure glyph width
  (<= 2.2 mm) and pitch (3.3-3.5 mm, jig at 3.4 mm), read it
  back and run it through the decoder. Only a scrap plate that
  decodes clean qualifies the setup.
- Mis-stamp at the ceremony: stop, destroy the plate in view of
  witnesses (grind out the whole text area or cut the plate),
  log it, restamp on the spare blank. A mis-stamped plate still
  contains a near-complete share; it is never binned intact and
  never repaired glyph by glyph.
- After stamping: second-person read-back, `decode_and_verify`
  on the air-gapped machine, then tamper-evident seal with the
  seal number in the transcript log, stored geographically
  separate from the other slots. No photo, no scan, no copy.

Honest limit: stainless survives temperatures far beyond a
house fire, but legibility after fire/flood is not guaranteed
and is not claimed. The plate is one of three slots; 2-of-3
exists precisely so losing this plate is survivable.
