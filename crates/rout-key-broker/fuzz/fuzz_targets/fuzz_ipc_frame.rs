//! Invariant fuzz: IPC frame v2 decoder + lp field parser
//! (the exact production `decode_frame`/`parse_fields`).
//! Arbitrary bytes must never panic; acceptance implies
//! magic/version/cap, field-exact extraction, exact schema
//! consumption and canonical re-encoding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_key_broker::ipc::{
    decode_frame, encode_fields, frame_len_ok, parse_fields, text_field, MAX_FRAME,
    STATUS_FRAMING, STATUS_INVALID,
};

fuzz_target!(|data: &[u8]| {
    // Length-prefix gate on the first 4 bytes.
    if data.len() >= 4 {
        let frame_len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
        assert_eq!(frame_len_ok(frame_len), (14..=MAX_FRAME).contains(&frame_len));
    }
    match decode_frame(data) {
        Ok(request) => {
            assert!(data.len() >= 14 && data.len() <= MAX_FRAME);
            assert_eq!(&data[..4], b"RKB2");
            assert_eq!(data[4], 2);
            assert_eq!(request.opcode, data[5]);
            assert_eq!(
                request.epoch,
                u64::from_be_bytes(data[6..14].try_into().unwrap())
            );
            assert_eq!(request.payload.as_slice(), &data[14..]);
            // Payload as lp fields under a fixed schema.
            if let Ok(fields) = parse_fields(&request.payload, &[128, 65_536, 256]) {
                assert_eq!(fields.len(), 3);
                assert_eq!(encode_fields(&fields), request.payload);
                for field in &fields {
                    if let Ok(text) = text_field(field) {
                        assert!(!text.is_empty() && !text.contains('\0'));
                    }
                }
            }
        }
        Err(code) => assert_eq!(code, STATUS_FRAMING),
    }
    // Raw payload field parsing, several schemas.
    for caps in [&[0usize][..], &[8, 8][..], &[128, 0, 65_536][..]] {
        match parse_fields(data, caps) {
            Ok(fields) => {
                assert_eq!(fields.len(), caps.len());
                for (field, cap) in fields.iter().zip(caps) {
                    assert!(field.len() <= *cap);
                }
                assert_eq!(encode_fields(&fields).as_slice(), data);
            }
            Err(code) => assert_eq!(code, STATUS_INVALID),
        }
    }
});
