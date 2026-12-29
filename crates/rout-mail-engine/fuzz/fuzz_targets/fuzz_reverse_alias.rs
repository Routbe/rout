#![no_main]
use libfuzzer_sys::fuzz_target;
use rout_mail_engine::alias::{open_reverse, AliasKeys};
use rout_mail_engine::firewall::{AuthResult, SenderFacts};

fuzz_target!(|data: &[u8]| {
    let keys = AliasKeys {
        aead_key: [3u8; 32],
        hmac_key: [4u8; 32],
    };
    let facts = SenderFacts {
        mail_from: "alice@sender.example".into(),
        header_from_domain: "sender.example".into(),
        spf: AuthResult::Pass,
        dkim: AuthResult::Pass,
        dmarc: AuthResult::Pass,
        dmarc_aligned_domain: Some("sender.example".into()),
    };
    if let Ok(addr) = std::str::from_utf8(data) {
        // Arbitrary addresses must never open; only mint_reverse
        // output under these keys may, and the fuzzer does not have
        // a valid token seed beyond the corpus.
        let _ = open_reverse(
            &keys,
            addr,
            "owner@routmail.eu",
            "owner@routmail.eu",
            &facts,
            7,
        );
    }
});
