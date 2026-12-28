//! Binary canonical length-prefixed IPC (frame v2). No JSON, no
//! generic payload: exactly one frame per Unix-socket connection.
//! The broker dispatches on the complete frame, refuses trailing
//! bytes already queued behind it, answers, and closes: a second
//! operation can never be dispatched on one connection. (No
//! write-side-EOF requirement: some client runtimes cannot
//! half-close a Unix socket without losing the response.)
//!
//! ```text
//! request  = u32be(frame_len) || "RKB2" || u8(2) || u8(opcode)
//!            || u64be(epoch) || payload
//! response = u32be(frame_len) || u8(status) || payload
//! payload  = fixed-schema lp fields per opcode (sign/status ops
//!            keep their fixed-size payloads inside the frame)
//! ```
//!
//! `frame_len` counts everything after the length prefix, is
//! capped at [`MAX_FRAME`], and is enforced from the 4-byte prefix
//! before the body is read or allocated. Field parsing is exact:
//! fixed field count per opcode, per-field caps, no trailing
//! bytes, UTF-8 validated where the schema says text.
//!
//! Slowloris boundary: this module owns the pure frame assembler
//! and deadline arithmetic; `main.rs` owns the nonblocking
//! per-connection state machines. No read or write in the serve
//! loop ever blocks: a peer that drips bytes, stalls mid-frame,
//! or refuses to read its response occupies only its own bounded
//! connection slot until its absolute deadline, never the broker.
#![forbid(unsafe_code)]

/// 128 KiB: covers the largest kr2 value (64 KiB fixed bucket +
/// tags, base64) with headroom, nothing larger is a typed op.
pub const MAX_FRAME: usize = 131_072;
const MAGIC: &[u8; 4] = b"RKB2";
const VERSION: u8 = 2;

pub const OP_SIGN: u8 = 0x01;
pub const OP_KR2_SEAL_FREE: u8 = 0x11;
pub const OP_KR2_OPEN_FREE: u8 = 0x12;
pub const OP_KR2_SEAL_CONTEXT: u8 = 0x13;
pub const OP_KR2_OPEN_CONTEXT: u8 = 0x14;
/// Typed blind index (allowlisted slot/table/column/norm).
pub const OP_BLIND_INDEX: u8 = 0x15;
/// Typed legacy pepper dual-candidates (allowlisted label).
pub const OP_PEPPER_CANDIDATES: u8 = 0x16;
pub const OP_STATUS: u8 = 0x7f;

pub const STATUS_OK: u8 = 0;
pub const STATUS_FRAMING: u8 = 1;
pub const STATUS_EPOCH: u8 = 2;
pub const STATUS_UNKNOWN_OP: u8 = 3;
pub const STATUS_BREAKER: u8 = 4;
pub const STATUS_PEER_DENIED: u8 = 5;
pub const STATUS_INVALID: u8 = 6;
pub const STATUS_EPOCH_ADVANCE: u8 = 7;
pub const STATUS_CRYPTO_MISMATCH: u8 = 8;
pub const STATUS_ALLOWLIST: u8 = 9;
pub const STATUS_INTERNAL: u8 = 10;
/// Connection-slot limit reached; the connection is closed
/// without dispatch (answering would itself consume a slot).
pub const STATUS_BUSY: u8 = 11;

/// Bounded connection table (main.rs enforces): worst-case
/// buffered bytes are MAX_CONNS * (4 + MAX_FRAME) inbound plus
/// one response each, a fixed ~16 MiB ceiling, never peer-grown.
pub const MAX_CONNS: usize = 64;
pub const MAX_CONNS_PER_ZONE: usize = 16;
pub const MAX_CONNS_PER_PEER: usize = 32;
/// Absolute frame deadline from accept: drip-feeding one byte
/// per idle window still dies here.
pub const READ_DEADLINE_MS: u64 = 2_000;
/// No-progress deadline: a stalled peer frees its slot fast.
pub const IDLE_DEADLINE_MS: u64 = 500;
/// Absolute response-write deadline from dispatch/refusal.
pub const WRITE_DEADLINE_MS: u64 = 2_000;
/// Post-response drain cap (RST-clobber protection, bounded).
pub const DRAIN_DEADLINE_MS: u64 = 100;
/// Per-iteration fairness caps: one flooding peer/zone cannot
/// starve the loop; remaining bytes wait for the next pass.
pub const ACCEPT_PER_PASS: usize = 8;
pub const READ_PER_PASS: usize = 16_384;

pub struct Request {
    pub opcode: u8,
    pub epoch: u64,
    pub payload: Vec<u8>,
}

/// Pure deadline predicate (monotonic milliseconds, caller
/// supplied so Kani/tests prove the production arithmetic).
/// Expired when either the absolute or the idle bound is hit;
/// checked subtraction: a clock step backwards never expires
/// early and never wraps into a far-future deadline.
pub fn deadline_expired(
    now_ms: u64,
    start_ms: u64,
    last_progress_ms: u64,
    absolute_ms: u64,
) -> bool {
    let absolute = now_ms
        .checked_sub(start_ms)
        .map(|age| age >= absolute_ms)
        .unwrap_or(false);
    let idle = now_ms
        .checked_sub(last_progress_ms)
        .map(|age| age >= IDLE_DEADLINE_MS)
        .unwrap_or(false);
    absolute || idle
}

/// Incremental frame assembler. Feed arbitrary chunks; the
/// length prefix is validated the moment 4 bytes exist, before
/// any body-sized allocation. Exactly one frame: bytes beyond
/// `4 + frame_len` in the same feed are a framing refusal and
/// nothing is dispatched. (Trailing bytes arriving in a later
/// flight, after dispatch, are drained unread by the caller and
/// can never become a second operation: the connection closes.)
#[derive(Default)]
pub struct FrameAssembler {
    buf: Vec<u8>,
    frame_len: Option<usize>,
}

impl FrameAssembler {
    pub fn new() -> Self {
        Self::default()
    }
    /// Bytes still wanted before the frame is complete (at
    /// least 1 while incomplete); the caller reads at most this
    /// plus one trailing-probe byte per pass.
    pub fn wanted(&self) -> usize {
        match self.frame_len {
            Some(len) => (4 + len).saturating_sub(self.buf.len()),
            None => 4usize.saturating_sub(self.buf.len()),
        }
    }
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Option<Request>, u8> {
        // Never buffer past one maximal frame plus the prefix:
        // a peer flooding past its declared length is refused
        // from the count, not after unbounded growth.
        if self.buf.len() + chunk.len() > 4 + MAX_FRAME {
            return Err(STATUS_FRAMING);
        }
        self.buf.extend_from_slice(chunk);
        if self.frame_len.is_none() && self.buf.len() >= 4 {
            let len = u32::from_be_bytes(self.buf[..4].try_into().unwrap()) as usize;
            if !frame_len_ok(len) {
                return Err(STATUS_FRAMING);
            }
            self.frame_len = Some(len);
        }
        if let Some(len) = self.frame_len {
            if self.buf.len() > 4 + len {
                return Err(STATUS_FRAMING);
            }
            if self.buf.len() == 4 + len {
                return decode_frame(&self.buf[4..]).map(Some);
            }
        }
        Ok(None)
    }
}

/// Frame-length gate: 14-byte header minimum, cap maximum.
pub fn frame_len_ok(frame_len: usize) -> bool {
    (14..=MAX_FRAME).contains(&frame_len)
}

/// Pure frame decoder (magic/version/opcode/epoch/payload),
/// extracted so Kani/fuzz prove the production decoder.
pub fn decode_frame(frame: &[u8]) -> Result<Request, u8> {
    if frame.len() < 14 || frame.len() > MAX_FRAME {
        return Err(STATUS_FRAMING);
    }
    if &frame[..4] != MAGIC || frame[4] != VERSION {
        return Err(STATUS_FRAMING);
    }
    Ok(Request {
        opcode: frame[5],
        epoch: u64::from_be_bytes(frame[6..14].try_into().unwrap()),
        payload: frame[14..].to_vec(),
    })
}

/// Encode one response frame. The caller writes it nonblocking
/// under WRITE_DEADLINE_MS, then drains under DRAIN_DEADLINE_MS.
pub fn encode_response(status: u8, payload: &[u8]) -> Vec<u8> {
    debug_assert!(payload.len() < MAX_FRAME);
    let mut out = Vec::with_capacity(5 + payload.len());
    out.extend_from_slice(&((payload.len() + 1) as u32).to_be_bytes());
    out.push(status);
    out.extend_from_slice(payload);
    out
}

/// Encode lp fields (u32be length || bytes) in fixed schema order.
pub fn encode_fields(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(fields.iter().map(|f| 4 + f.len()).sum());
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Parse exactly `caps.len()` lp fields, each at most its cap,
/// consuming the payload exactly. Anything else is invalid schema.
pub fn parse_fields<'a>(payload: &'a [u8], caps: &[usize]) -> Result<Vec<&'a [u8]>, u8> {
    let mut fields = Vec::with_capacity(caps.len());
    let mut offset = 0usize;
    for cap in caps {
        if offset + 4 > payload.len() {
            return Err(STATUS_INVALID);
        }
        let len = u32::from_be_bytes(payload[offset..offset + 4].try_into().unwrap()) as usize;
        if len > *cap || offset + 4 + len > payload.len() {
            return Err(STATUS_INVALID);
        }
        fields.push(&payload[offset + 4..offset + 4 + len]);
        offset += 4 + len;
    }
    if offset != payload.len() {
        return Err(STATUS_INVALID);
    }
    Ok(fields)
}

/// Schema text field: valid UTF-8, non-empty, no NUL, bounded by
/// the field cap already enforced in [`parse_fields`].
pub fn text_field(field: &[u8]) -> Result<&str, u8> {
    let s = std::str::from_utf8(field).map_err(|_| STATUS_INVALID)?;
    if s.is_empty() || s.contains('\0') {
        return Err(STATUS_INVALID);
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_round_trip_and_exactness() {
        let payload = encode_fields(&[b"slot", b"", b"ann@example.org"]);
        let fields = parse_fields(&payload, &[128, 0, 65_536]).unwrap();
        assert_eq!(
            fields,
            vec![&b"slot"[..], &b""[..], &b"ann@example.org"[..]]
        );
        // Extra field (e.g. a smuggled nonce/material field),
        // missing field, over-cap field, truncated field: invalid.
        let extra = encode_fields(&[b"slot", b"", b"x", b"nonce"]);
        assert_eq!(parse_fields(&extra, &[128, 0, 65_536]), Err(STATUS_INVALID));
        assert_eq!(parse_fields(&payload, &[128, 0]), Err(STATUS_INVALID));
        assert_eq!(parse_fields(&payload, &[3, 0, 65_536]), Err(STATUS_INVALID));
        assert_eq!(
            parse_fields(&payload[..payload.len() - 1], &[128, 0, 65_536]),
            Err(STATUS_INVALID)
        );
        // Length prefix lying beyond the payload.
        let mut lying = payload.clone();
        lying[3] = 0xff;
        assert_eq!(parse_fields(&lying, &[128, 0, 65_536]), Err(STATUS_INVALID));
    }

    fn wire(op: u8, payload: &[u8]) -> Vec<u8> {
        let mut body = b"RKB2".to_vec();
        body.push(2);
        body.push(op);
        body.extend_from_slice(&1u64.to_be_bytes());
        body.extend_from_slice(payload);
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn assembler_split_exact_trailing_and_caps() {
        let frame = wire(OP_STATUS, b"");
        // Byte-at-a-time drip assembles exactly once, at the end.
        let mut a = FrameAssembler::new();
        for (i, b) in frame.iter().enumerate() {
            let got = a.feed(&[*b]).unwrap();
            assert_eq!(got.is_some(), i + 1 == frame.len(), "byte {i}");
        }
        // Trailing byte in the same flight: framing, no dispatch.
        let mut a = FrameAssembler::new();
        let mut extra = frame.clone();
        extra.push(0);
        assert_eq!(a.feed(&extra).err(), Some(STATUS_FRAMING));
        // Oversize/undersize prefix refused from the prefix alone.
        for len in [0u32, 13, MAX_FRAME as u32 + 1, u32::MAX] {
            let mut a = FrameAssembler::new();
            assert_eq!(
                a.feed(&len.to_be_bytes()).err(),
                Some(STATUS_FRAMING),
                "len {len}"
            );
        }
        // Flood past a declared small frame: refused by count.
        let mut a = FrameAssembler::new();
        assert!(a.feed(&frame[..8]).unwrap().is_none());
        assert_eq!(a.feed(&vec![0u8; MAX_FRAME]).err(), Some(STATUS_FRAMING));
        // Bad magic/version refuse at completion, never dispatch.
        let mut bad = wire(OP_STATUS, b"");
        bad[4] = b'X';
        assert_eq!(FrameAssembler::new().feed(&bad).err(), Some(STATUS_FRAMING));
    }

    #[test]
    fn deadlines_absolute_idle_and_clock_step() {
        // Fresh connection: neither bound hit.
        assert!(!deadline_expired(1_000, 1_000, 1_000, READ_DEADLINE_MS));
        // Idle stall dies at 500 ms even inside the absolute bound.
        assert!(deadline_expired(1_500, 1_000, 1_000, READ_DEADLINE_MS));
        // Drip-feed (progress every 400 ms) still dies absolute.
        assert!(deadline_expired(3_000, 1_000, 2_900, READ_DEADLINE_MS));
        assert!(!deadline_expired(2_999, 1_000, 2_900, READ_DEADLINE_MS));
        // Backwards clock step: no early expiry, no wrap.
        assert!(!deadline_expired(500, 1_000, 1_000, READ_DEADLINE_MS));
    }

    #[test]
    fn text_field_strictness() {
        assert_eq!(text_field(b"ok"), Ok("ok"));
        assert_eq!(text_field(b""), Err(STATUS_INVALID));
        assert_eq!(text_field(b"a\0b"), Err(STATUS_INVALID));
        assert_eq!(text_field(&[0xff, 0xfe]), Err(STATUS_INVALID));
    }
}

#[cfg(kani)]
mod kani_harnesses;
