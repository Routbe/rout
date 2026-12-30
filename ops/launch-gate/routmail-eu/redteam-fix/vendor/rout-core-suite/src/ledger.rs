//! ZK E2EE delivery ledger framing: canonical binary entries,
//! PADME length buckets, and a 7-day retention ring. The hybrid
//! encryption itself lives in [`crate::envelope`] (feature
//! `primitives`); this module is the pure, Kani/fuzz-verifiable
//! framing that decides what an observer of the ledger can see:
//!
//! - a version byte, an epoch day, a PADME bucket size and a
//!   ciphertext length — nothing else. There is no sender field, no
//!   recipient identity field, no subject, no timestamp finer than
//!   a day. Indistinguishability starts with the schema: what is
//!   not in the format cannot leak from the format.
//! - plaintext length is hidden up to its PADME bucket: every
//!   plaintext in the same bucket produces a wire entry of exactly
//!   the same length (tested), and PADME bounds the length leakage
//!   to O(log log n) bits while keeping padding overhead small
//!   (Purifoy et al., "PADME: A Padding Method for ...", 2019).
//! - entries live in a 7-day ring: an entry is accepted only for
//!   the current day or the previous 6, and advancing the day
//!   purges expired slots. A delivery ledger that forgets on
//!   schedule is a privacy property, not housekeeping.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

pub const VERSION: u8 = 1;
/// Header: version(1) || epoch_day(4 BE) || bucket(2 BE) ||
/// ciphertext_len(4 BE).
pub const HEADER_LEN: usize = 11;
pub const MAX_PLAINTEXT: usize = 60_000;
pub const RING_DAYS: u32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    BadVersion,
    BadLength,
    /// Plaintext too large for a u16 bucket.
    TooLarge,
    /// Entry epoch outside the 7-day acceptance window.
    OutsideRing,
    /// Same entry id already present (replay / duplicate delivery).
    Duplicate,
}

/// PADME padded length for `len` (the length after the 4-byte
/// inner length prefix is added by the caller). Monotonic,
/// `padme(len) >= len`, overhead at most ~12% at small sizes and
/// shrinking with size; Kani proves the bounds for len <= 4096 and
/// the property tests cover the full range.
pub fn padme(len: usize) -> usize {
    if len < 2 {
        return len;
    }
    let e = usize::BITS - 1 - len.leading_zeros(); // floor(log2(len))
                                                   // s = floor(log2(e)) + 1
    let s = if e == 0 { 1 } else { 32 - e.leading_zeros() };
    if e <= s {
        return len;
    }
    let mask = (1usize << (e - s)) - 1;
    (len + mask) & !mask
}

/// Pad `plaintext` into its PADME bucket:
/// `len(4 BE) || plaintext || zero padding` to `padme(4 + len)`.
/// Returns (bucket, padded bytes). The bucket is the padded length.
pub fn pad(plaintext: &[u8]) -> Result<(u16, Vec<u8>), Error> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let bucket = padme(4 + plaintext.len());
    if bucket > u16::MAX as usize {
        return Err(Error::TooLarge);
    }
    let mut out = alloc::vec![0u8; bucket];
    out[..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok((bucket as u16, out))
}

/// Inverse of [`pad`]. Rejects non-canonical padding: the declared
/// length must land in exactly this bucket and every padding byte
/// must be zero, so a malleated padding cannot smuggle a second
/// interpretation of the same ciphertext.
pub fn unpad(padded: &[u8], bucket: u16) -> Result<Vec<u8>, Error> {
    if padded.len() != bucket as usize || padded.len() < 4 {
        return Err(Error::BadLength);
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if len > MAX_PLAINTEXT || 4 + len > padded.len() || padme(4 + len) != padded.len() {
        return Err(Error::BadLength);
    }
    if padded[4 + len..].iter().any(|&b| b != 0) {
        return Err(Error::BadLength);
    }
    Ok(padded[4..4 + len].to_vec())
}

/// Canonical entry header. This exact byte string is the AEAD
/// associated data prefix in the envelope, so header tampering is
/// an authentication failure, not a reinterpretation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub epoch_day: u32,
    pub bucket: u16,
    pub ciphertext_len: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = VERSION;
        out[1..5].copy_from_slice(&self.epoch_day.to_be_bytes());
        out[5..7].copy_from_slice(&self.bucket.to_be_bytes());
        out[7..11].copy_from_slice(&self.ciphertext_len.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Header, Error> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::BadLength);
        }
        if bytes[0] != VERSION {
            return Err(Error::BadVersion);
        }
        let epoch_day = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let bucket = u16::from_be_bytes([bytes[5], bytes[6]]);
        let ciphertext_len = u32::from_be_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
        // Bucket must be a value padme() can actually produce for
        // some plaintext, and ciphertext must be able to hold the
        // padded plaintext plus an AEAD tag (16) — framing-level
        // sanity before any cryptography runs.
        if bucket < 4 || padme(bucket as usize) != bucket as usize {
            return Err(Error::BadLength);
        }
        if (ciphertext_len as usize) < bucket as usize + 16 {
            return Err(Error::BadLength);
        }
        Ok(Header {
            epoch_day,
            bucket,
            ciphertext_len,
        })
    }
}

/// Entry id: truncated SHA-256 of the full wire entry. Used for
/// dedup/replay rejection inside the ring; it is a hash of
/// ciphertext, so it identifies an entry without identifying a
/// sender or recipient.
pub fn entry_id(wire: &[u8]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"ROUT-CORE-SUITE/ledger-entry/v1");
    h.update(wire);
    let out = h.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&out[..16]);
    id
}

/// The 7-day ring. Slots are indexed by `epoch_day % 7`; advancing
/// the current day clears slots that fall out of the window.
#[derive(Debug, Default)]
pub struct DeliveryRing {
    current_day: u32,
    slots: [Vec<([u8; 16], Vec<u8>)>; RING_DAYS as usize],
}

impl DeliveryRing {
    pub fn new(current_day: u32) -> Self {
        DeliveryRing {
            current_day,
            slots: Default::default(),
        }
    }

    pub fn current_day(&self) -> u32 {
        self.current_day
    }

    fn in_window(&self, epoch_day: u32) -> bool {
        epoch_day <= self.current_day && self.current_day - epoch_day < RING_DAYS
    }

    /// Insert a wire entry. The header epoch must be inside the
    /// window and the entry id must be new.
    pub fn insert(&mut self, wire: Vec<u8>) -> Result<[u8; 16], Error> {
        let header = Header::decode(&wire)?;
        if wire.len() < HEADER_LEN + header.ciphertext_len as usize {
            return Err(Error::BadLength);
        }
        if !self.in_window(header.epoch_day) {
            return Err(Error::OutsideRing);
        }
        let id = entry_id(&wire);
        let slot = &mut self.slots[(header.epoch_day % RING_DAYS) as usize];
        if slot.iter().any(|(existing, _)| existing == &id) {
            return Err(Error::Duplicate);
        }
        slot.push((id, wire));
        Ok(id)
    }

    /// Advance time. Days only move forward; slots older than the
    /// window are purged (entries are dropped, not archived).
    pub fn advance(&mut self, new_day: u32) {
        if new_day <= self.current_day {
            return;
        }
        self.current_day = new_day;
        let current = self.current_day;
        for slot in self.slots.iter_mut() {
            // A slot holds exactly one epoch day at a time because
            // insert() only accepts in-window days and days sharing
            // a slot are 7 apart, so at most one is in-window.
            let keep = slot.first().is_some_and(|(_, wire)| {
                Header::decode(wire)
                    .map(|h| h.epoch_day <= current && current - h.epoch_day < RING_DAYS)
                    .unwrap_or(false)
            });
            if !keep {
                slot.clear();
            }
        }
    }

    pub fn len(&self) -> usize {
        self.slots.iter().map(|s| s.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// All wire entries currently held (order: slot, then insert).
    pub fn entries(&self) -> Vec<&[u8]> {
        self.slots
            .iter()
            .flat_map(|s| s.iter().map(|(_, w)| w.as_slice()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padme_known_values_and_monotonic() {
        // PADME reference behaviour: powers of two stay, values just
        // above a bucket boundary round up to the next bucket.
        assert_eq!(padme(0), 0);
        assert_eq!(padme(1), 1);
        assert_eq!(padme(2), 2);
        assert_eq!(padme(16), 16);
        assert_eq!(padme(17), 18);
        assert_eq!(padme(32), 32);
        assert_eq!(padme(33), 36);
        assert_eq!(padme(1024), 1024);
        let mut prev = 0;
        for len in 0..=MAX_PLAINTEXT + 4 {
            let p = padme(len);
            assert!(p >= len && p >= prev, "padme({len})={p}");
            assert_eq!(padme(p), p, "bucket {p} not a fixed point");
            prev = p;
        }
    }

    #[test]
    fn same_bucket_same_wire_length() {
        // Indistinguishability at the framing layer: plaintexts of
        // different lengths/contents inside one bucket pad to
        // identical length, and the header carries no other field.
        let mut lengths = alloc::vec![];
        for len in [101usize, 104, 108] {
            let (bucket, padded) = pad(&alloc::vec![0xAA; len]).unwrap();
            lengths.push((bucket, padded.len()));
            assert_eq!(unpad(&padded, bucket).unwrap().len(), len);
        }
        assert!(lengths.iter().all(|&x| x == lengths[0]));
    }

    #[test]
    fn unpad_rejects_malleated_padding() {
        let (bucket, mut padded) = pad(b"hello").unwrap();
        padded[bucket as usize - 1] = 1;
        assert_eq!(unpad(&padded, bucket), Err(Error::BadLength));
        let (bucket, padded) = pad(b"hello").unwrap();
        assert_eq!(unpad(&padded, bucket + 1), Err(Error::BadLength));
    }

    fn fake_wire(epoch_day: u32, fill: u8) -> Vec<u8> {
        // Framing-valid entry: bucket 16, ciphertext 16+16.
        let header = Header {
            epoch_day,
            bucket: 16,
            ciphertext_len: 32,
        };
        let mut wire = header.encode().to_vec();
        wire.extend_from_slice(&[fill; 32]);
        wire
    }

    #[test]
    fn ring_window_duplicate_and_purge() {
        let mut ring = DeliveryRing::new(100);
        ring.insert(fake_wire(100, 1)).unwrap();
        ring.insert(fake_wire(94, 2)).unwrap(); // oldest in window
        assert_eq!(ring.insert(fake_wire(93, 3)), Err(Error::OutsideRing));
        assert_eq!(ring.insert(fake_wire(101, 4)), Err(Error::OutsideRing));
        assert_eq!(ring.insert(fake_wire(100, 1)), Err(Error::Duplicate));
        assert_eq!(ring.len(), 2);
        ring.advance(101);
        assert_eq!(ring.len(), 1); // day-94 entry purged
        ring.advance(200);
        assert!(ring.is_empty());
        // Time never moves backwards.
        ring.advance(150);
        assert_eq!(ring.current_day(), 200);
    }

    #[test]
    fn header_canonical_roundtrip_and_rejects() {
        let h = Header {
            epoch_day: 20_261_229,
            bucket: 1024,
            ciphertext_len: 1040,
        };
        assert_eq!(Header::decode(&h.encode()).unwrap(), h);
        let mut bad = h.encode();
        bad[0] = 2;
        assert_eq!(Header::decode(&bad), Err(Error::BadVersion));
        // Non-PADME bucket (17 is not a bucket; padme(17)=18).
        let bad2 = Header { bucket: 17, ..h };
        assert_eq!(Header::decode(&bad2.encode()), Err(Error::BadLength));
    }
}
