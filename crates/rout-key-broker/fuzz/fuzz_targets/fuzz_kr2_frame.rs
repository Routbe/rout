//! Invariant fuzz: kr2 canonical frame/unframe + AAD + open.
//! Arbitrary bytes must never panic; anything `unframe`
//! accepts is exactly the canonical frame of its plaintext
//! (no non-canonical bucket, no non-zero pad); frame/unframe
//! roundtrips; `open_context` on arbitrary wire strings
//! refuses or returns a string that re-frames canonically.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_key_broker::kr2::{
    context_aad, frame_plaintext, free_form_aad, fuzz_unframe, open_context, Kid, Kr2Context,
    Padding,
};

fuzz_target!(|data: &[u8]| {
    for padding in [Padding::Padme, Padding::Fixed] {
        if let Ok(plaintext) = fuzz_unframe(data, padding) {
            assert_eq!(
                frame_plaintext(&plaintext, padding).as_deref(),
                Ok(data),
                "accepted frame must be canonical"
            );
        }
    }
    if let Ok(text) = core::str::from_utf8(data) {
        // Roundtrip through both padding modes (bounded by the
        // fixed-bucket cap; oversized input must refuse).
        for padding in [Padding::Padme, Padding::Fixed] {
            match frame_plaintext(text, padding) {
                Ok(framed) => {
                    assert_eq!(fuzz_unframe(&framed, padding).as_deref(), Ok(text));
                }
                Err(_) => assert_eq!(padding, Padding::Fixed),
            }
        }
        // AAD encodings are deterministic and kid-bound.
        assert_eq!(
            free_form_aad(Kid::V2, "label", text),
            free_form_aad(Kid::V2, "label", text)
        );
        assert_ne!(
            free_form_aad(Kid::V1, "label", text),
            free_form_aad(Kid::V2, "label", text)
        );
        // Arbitrary wire strings into open: refuse or canonical.
        let ctx = Kr2Context {
            schema_ver: 1,
            table: "t",
            column: "c",
            row_id: "r",
            subject_id: "s",
            purpose: "purpose",
        };
        if context_aad(Kid::V2, Padding::Padme, &ctx).is_ok() {
            let material = [7u8; 32];
            if let Ok(plaintext) = open_context(
                &material,
                Kid::V2,
                "purpose",
                Padding::Padme,
                &ctx,
                text,
                text,
            ) {
                assert!(frame_plaintext(&plaintext, Padding::Padme).is_ok());
            }
        }
    }
});
