//! Differential/invariant fuzz: DPoP freshness window vs reference,
//! FAPI authorize gate never accepts a downgrade carrier.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::dpop::iat_fresh;
use rout_crypto_core::fapi::{
    authorize_decision, token_decision, AuthorizeCarrier, FapiClientShape, SecurityProfile,
};

fuzz_target!(|data: &[u8]| {
    if data.len() < 18 {
        return;
    }
    let iat = i64::from_le_bytes(data[0..8].try_into().unwrap());
    let now = i64::from_le_bytes(data[8..16].try_into().unwrap());
    // Reference with i128 arithmetic (no overflow path at all).
    let reference = (now as i128 - iat as i128) <= 60 && (iat as i128 - now as i128) <= 5;
    assert_eq!(iat_fresh(iat, now), reference);

    let client = FapiClientShape {
        profile: if data[16] & 1 == 0 {
            SecurityProfile::Fapi2
        } else {
            SecurityProfile::Standard
        },
        private_key_jwt: data[16] & 2 != 0,
        has_registered_keys: data[16] & 4 != 0,
        require_pkce: data[16] & 8 != 0,
        has_secret: data[16] & 16 != 0,
    };
    let carrier = match data[17] % 4 {
        0 => AuthorizeCarrier::Plain,
        1 => AuthorizeCarrier::Par,
        2 => AuthorizeCarrier::Jar,
        _ => AuthorizeCarrier::ParJar,
    };
    let decision = authorize_decision(&client, carrier, data[17] & 4 != 0, data[17] as usize);
    if client.profile == SecurityProfile::Fapi2 && decision.is_ok() {
        assert_eq!(carrier, AuthorizeCarrier::ParJar);
        assert!(client.private_key_jwt && client.has_registered_keys && client.require_pkce);
        assert!(!client.has_secret);
    }
    if client.profile == SecurityProfile::Fapi2 && token_decision(&client, false).is_ok() {
        panic!("FAPI token without DPoP must never be allowed");
    }
});
