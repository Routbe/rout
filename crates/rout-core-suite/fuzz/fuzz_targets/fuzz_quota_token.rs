#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_core_suite::quota::{nullifier, parse_token_message, token_message};

// Invariant: never panic; a parsed token message re-encodes to
// itself and its nullifier is stable.
fuzz_target!(|data: &[u8]| {
    if let Ok((epoch, scope, token_id)) = parse_token_message(data) {
        assert_eq!(token_message(epoch, scope, &token_id).as_slice(), data);
        assert_eq!(
            nullifier(epoch, scope, &token_id),
            nullifier(epoch, scope, &token_id)
        );
    }
});
