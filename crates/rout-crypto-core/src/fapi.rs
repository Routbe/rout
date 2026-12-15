//! FAPI 2.0 per-client enforcement profile.
//!
//! Mirror of `src/lib/oauth/fapi-profile.ts` (db/0328): a `fapi2`
//! client must use signed JAR inside client-authenticated PAR, PKCE
//! S256, `private_key_jwt` only, and DPoP-bound tokens — every
//! downgrade carrier is a refusal, never a fallback. Decisions are
//! pure and total over their inputs; the Kani harness proves the
//! authorize gate can never accept a non-`par-jar` carrier for a
//! FAPI client, for all bounded inputs.

/// Operator-assigned client security profile (never self-service).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityProfile {
    /// Today's behaviour, unchanged.
    Standard,
    /// FAPI 2.0 enforcement, no fallback.
    Fapi2,
}

/// How authorization parameters reached /authorize (server-derived
/// provenance, never a browser-supplied claim).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizeCarrier {
    /// Plain browser parameters.
    Plain,
    /// Unsigned PAR push.
    Par,
    /// Browser-carried JAR object.
    Jar,
    /// Signed JAR inside client-authenticated PAR — the only FAPI carrier.
    ParJar,
}

/// Client shape the profile checks (mirror of TS `FapiClientShape`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FapiClientShape {
    /// Assigned profile.
    pub profile: SecurityProfile,
    /// `token_endpoint_auth_method == "private_key_jwt"`.
    pub private_key_jwt: bool,
    /// Registered JWKS present and non-empty.
    pub has_registered_keys: bool,
    /// PKCE required for this client.
    pub require_pkce: bool,
    /// A client secret exists (forbidden for FAPI clients).
    pub has_secret: bool,
}

/// Gate outcome. Refusals carry the OAuth error code, as in TS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FapiDecision {
    /// Allowed.
    Ok,
    /// Refused with this OAuth error code.
    Refuse(&'static str),
}

impl FapiDecision {
    /// Whether the gate allows the request.
    pub fn is_ok(&self) -> bool {
        matches!(self, FapiDecision::Ok)
    }
}

fn is_fapi2(client: &FapiClientShape) -> bool {
    client.profile == SecurityProfile::Fapi2
}

/// Registration consistency (mirror of `fapiRegistrationDecision`;
/// db/0328 enforces the same shape with a CHECK constraint).
pub fn registration_decision(client: &FapiClientShape) -> FapiDecision {
    if !is_fapi2(client) {
        return FapiDecision::Ok;
    }
    if !client.private_key_jwt
        || !client.has_registered_keys
        || !client.require_pkce
        || client.has_secret
    {
        return FapiDecision::Refuse("invalid_request");
    }
    FapiDecision::Ok
}

/// The /authorize downgrade gate (mirror of `fapiAuthorizeDecision`).
/// `pkce_s256` = method is S256; `challenge_len` = code_challenge
/// length, which must be 43..=128.
pub fn authorize_decision(
    client: &FapiClientShape,
    carrier: AuthorizeCarrier,
    pkce_s256: bool,
    challenge_len: usize,
) -> FapiDecision {
    if !is_fapi2(client) {
        return FapiDecision::Ok;
    }
    let registration = registration_decision(client);
    if !registration.is_ok() {
        return registration;
    }
    if carrier != AuthorizeCarrier::ParJar {
        return FapiDecision::Refuse("invalid_request");
    }
    if !pkce_s256 || !(43..=128).contains(&challenge_len) {
        return FapiDecision::Refuse("invalid_request");
    }
    FapiDecision::Ok
}

/// PAR push gate (mirror of `fapiParDecision`).
pub fn par_decision(client: &FapiClientShape, signed_request_object: bool) -> FapiDecision {
    if !is_fapi2(client) {
        return FapiDecision::Ok;
    }
    let registration = registration_decision(client);
    if !registration.is_ok() {
        return registration;
    }
    if !signed_request_object {
        return FapiDecision::Refuse("invalid_request");
    }
    FapiDecision::Ok
}

/// Token-endpoint gate (mirror of `fapiTokenDecision`): FAPI tokens
/// are DPoP-bound or they do not exist. Checked before any code or
/// refresh token is consumed.
pub fn token_decision(client: &FapiClientShape, dpop_jkt_present: bool) -> FapiDecision {
    if !is_fapi2(client) {
        return FapiDecision::Ok;
    }
    let registration = registration_decision(client);
    if !registration.is_ok() {
        return registration;
    }
    if !dpop_jkt_present {
        return FapiDecision::Refuse("invalid_dpop_proof");
    }
    FapiDecision::Ok
}

/// Grants in scope of the profile check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// `authorization_code`
    AuthorizationCode,
    /// `refresh_token`
    RefreshToken,
    /// `device_code` — not a FAPI grant.
    DeviceCode,
    /// `client_credentials` — not a FAPI grant.
    ClientCredentials,
}

/// Grant gate (mirror of `fapiGrantDecision`).
pub fn grant_decision(client: &FapiClientShape, grant: Grant) -> FapiDecision {
    if !is_fapi2(client) {
        return FapiDecision::Ok;
    }
    match grant {
        Grant::DeviceCode | Grant::ClientCredentials => FapiDecision::Refuse("unauthorized_client"),
        Grant::AuthorizationCode | Grant::RefreshToken => FapiDecision::Ok,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fapi_client() -> FapiClientShape {
        FapiClientShape {
            profile: SecurityProfile::Fapi2,
            private_key_jwt: true,
            has_registered_keys: true,
            require_pkce: true,
            has_secret: false,
        }
    }

    #[test]
    fn downgrade_carriers_refused() {
        let c = fapi_client();
        for carrier in [
            AuthorizeCarrier::Plain,
            AuthorizeCarrier::Par,
            AuthorizeCarrier::Jar,
        ] {
            assert!(!authorize_decision(&c, carrier, true, 43).is_ok());
        }
        assert!(authorize_decision(&c, AuthorizeCarrier::ParJar, true, 43).is_ok());
        assert!(!authorize_decision(&c, AuthorizeCarrier::ParJar, false, 43).is_ok());
        assert!(!authorize_decision(&c, AuthorizeCarrier::ParJar, true, 42).is_ok());
        assert!(!authorize_decision(&c, AuthorizeCarrier::ParJar, true, 129).is_ok());
    }

    #[test]
    fn standard_client_untouched_and_fapi_needs_dpop() {
        let mut c = fapi_client();
        c.profile = SecurityProfile::Standard;
        assert!(authorize_decision(&c, AuthorizeCarrier::Plain, false, 0).is_ok());
        assert!(token_decision(&c, false).is_ok());
        let c = fapi_client();
        assert_eq!(
            token_decision(&c, false),
            FapiDecision::Refuse("invalid_dpop_proof")
        );
        assert!(!grant_decision(&c, Grant::DeviceCode).is_ok());
        assert!(grant_decision(&c, Grant::AuthorizationCode).is_ok());
        let mut broken = fapi_client();
        broken.has_secret = true;
        assert!(!par_decision(&broken, true).is_ok());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_client() -> FapiClientShape {
        FapiClientShape {
            profile: if kani::any() {
                SecurityProfile::Fapi2
            } else {
                SecurityProfile::Standard
            },
            private_key_jwt: kani::any(),
            has_registered_keys: kani::any(),
            require_pkce: kani::any(),
            has_secret: kani::any(),
        }
    }

    #[kani::proof]
    fn fapi_authorize_never_accepts_downgrade() {
        let client = any_client();
        let carrier = match kani::any::<u8>() % 4 {
            0 => AuthorizeCarrier::Plain,
            1 => AuthorizeCarrier::Par,
            2 => AuthorizeCarrier::Jar,
            _ => AuthorizeCarrier::ParJar,
        };
        let pkce_s256: bool = kani::any();
        let challenge_len: usize = kani::any();
        kani::assume(challenge_len <= 512);
        if authorize_decision(&client, carrier, pkce_s256, challenge_len).is_ok()
            && client.profile == SecurityProfile::Fapi2
        {
            assert!(carrier == AuthorizeCarrier::ParJar);
            assert!(pkce_s256);
            assert!((43..=128).contains(&challenge_len));
            assert!(client.private_key_jwt && client.has_registered_keys);
            assert!(client.require_pkce && !client.has_secret);
        }
    }

    #[kani::proof]
    fn fapi_token_always_dpop_bound() {
        let client = any_client();
        let dpop_present: bool = kani::any();
        if token_decision(&client, dpop_present).is_ok() && client.profile == SecurityProfile::Fapi2
        {
            assert!(dpop_present);
        }
    }
}
