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
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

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
/// Blind-index (pepper dual-lookup): slot, purpose, hash label,
/// preimage -> current + previous candidate hashes. Material
/// never leaves the broker; see main.rs pair allowlist.
pub const OP_KR2_BLIND_INDEX: u8 = 0x15;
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

pub struct Request {
    pub opcode: u8,
    pub epoch: u64,
    pub payload: Vec<u8>,
}

/// Read exactly one request frame.
/// `Err(status)` is a framing refusal the caller still answers;
/// `Err(None)` means the peer vanished and no answer is possible.
pub fn read_request(stream: &mut UnixStream) -> Result<Request, Option<u8>> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).map_err(|_| None)?;
    let frame_len = u32::from_be_bytes(prefix) as usize;
    if !frame_len_ok(frame_len) {
        // Refuse from the prefix alone: never read or allocate a
        // body the cap already rejected.
        return Err(Some(STATUS_FRAMING));
    }
    let mut frame = vec![0u8; frame_len];
    stream.read_exact(&mut frame).map_err(|_| None)?;
    // Exactly one frame: trailing bytes already queued behind it
    // (same flight) refuse framing and nothing is dispatched.
    // EOF or nothing queued dispatches; the connection is closed
    // after the response either way, so bytes sent later are
    // drained unread and can never become a second operation.
    // 1ms peek via read timeout, not O_NONBLOCK: fcntl is not in
    // the seccomp allowlist, so set_nonblocking would silently
    // fail and the peek would block for the full read timeout.
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1)));
    let mut extra = [0u8; 1];
    match stream.read(&mut extra) {
        Ok(0) => {}
        Err(_) => {}
        Ok(_) => return Err(Some(STATUS_FRAMING)),
    }
    decode_frame(&frame).map_err(Some)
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

pub fn write_response(stream: &mut UnixStream, status: u8, payload: &[u8]) {
    debug_assert!(payload.len() < MAX_FRAME);
    let mut out = Vec::with_capacity(5 + payload.len());
    out.extend_from_slice(&((payload.len() + 1) as u32).to_be_bytes());
    out.push(status);
    out.extend_from_slice(payload);
    let _ = stream.write_all(&out);
    let _ = stream.shutdown(std::net::Shutdown::Write);
    // Drain before close: closing a socket with unread request
    // bytes (peer-denied / framing refusals answer before reading
    // the frame) sends RST and can clobber the response. Legit
    // clients that half-close reach EOF immediately; the bound
    // only caps a peer holding the connection open.
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut sink = [0u8; 4096];
    let mut drained = 0usize;
    loop {
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                drained += n;
                if drained > MAX_FRAME {
                    break;
                }
            }
        }
    }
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
