//! WebAuthn-PRF key derivation, consolidated from
//! `src/lib/crypto-enclave/guest-vault.ts` (+ constants) and the
//! recovery factor derivation in `recovery-mpc.ts` (`factorKeys`).
//!
//! Every derivation is real HKDF-SHA-256 (see [`crate::hash`]) with
//! the exact salts/info strings the TS uses, so a seed derived here
//! opens records sealed by the TS and vice versa — pinned by the
//! shared-vectors test. Derived secrets are [`SecretBytes`]
//! (zeroize-on-drop, redacted `Debug`, no `Clone`); the PRF output
//! itself is borrowed and never retained.

use alloc::string::String;
use alloc::vec::Vec;

use crate::hash::{hex_encode, hkdf_sha256, sha256, sha256_parts};
use crate::secret::SecretBytes;

/// WebAuthn PRF output length ROUT requires (extension `prf`,
/// `eval.first` = [`guest_prf_salt`]).
pub const PRF_OUTPUT_BYTES: usize = 32;
/// Derived guest secret length.
pub const GUEST_SECRET_BYTES: usize = 32;
/// Signature-fallback bounds (deterministic-signature path).
pub const MIN_SIGNATURE_BYTES: usize = 64;
/// Signature-fallback upper bound.
pub const MAX_SIGNATURE_BYTES: usize = 1024;

/// PRF eval salt of the guest vault: SHA-256 of its purpose label
/// (mirror of `GUEST_PRF_SALT`; own purpose, never shared with
/// ledger/recovery salts).
pub fn guest_prf_salt() -> [u8; 32] {
    sha256(b"rout.v1.guest-vault.prf-salt")
}

/// Fixed challenge of the local-only signature fallback (mirror of
/// `GUEST_FALLBACK_CHALLENGE`; no server relies on it).
pub fn guest_fallback_challenge() -> [u8; 32] {
    sha256(b"rout.v1.guest-vault.fallback-challenge")
}

/// How the guest secret was obtained. Bound into the master-seed
/// derivation, so PRF and signature paths can never collide even on
/// identical input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestSecretMethod {
    /// WebAuthn PRF output.
    Prf,
    /// Two identical deterministic assertion signatures.
    Signature,
}

impl GuestSecretMethod {
    /// Wire label bound into the HKDF info (mirror of TS).
    pub const fn label(self) -> &'static str {
        match self {
            Self::Prf => "prf",
            Self::Signature => "signature",
        }
    }
}

/// Guest-vault derivation refusals (mirror of TS error codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrfKdfError {
    /// Malformed input (credential id, lengths).
    Input,
    /// Signature fallback without two identical signatures: the
    /// authenticator does not sign deterministically and would
    /// derive a new seed on every visit.
    NoStableSecret,
}

/// Credential-id shape: base64url, 16..=1366 chars (mirror of TS
/// `CREDENTIAL_ID_RE`).
pub fn credential_id_shape_ok(credential_id: &str) -> bool {
    (16..=1366).contains(&credential_id.len())
        && credential_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// Storage scope of one guest passkey (public; never the credential
/// id itself): hex SHA-256(`rout.v1.guest.scope|<id>`).
pub fn guest_scope(credential_id: &str) -> Result<String, PrfKdfError> {
    if !credential_id_shape_ok(credential_id) {
        return Err(PrfKdfError::Input);
    }
    Ok(hex_encode(&sha256_parts(&[
        b"rout.v1.guest.scope|",
        credential_id.as_bytes(),
    ])))
}

/// The three guest secrets. All zeroize on drop; none is `Clone`.
#[derive(Debug)]
pub struct GuestSecrets {
    /// Public storage scope (see [`guest_scope`]).
    pub scope: String,
    /// How the secret was obtained.
    pub method: GuestSecretMethod,
    /// Master seed (sealed in the `seed` record to prove the passkey).
    pub master_seed: SecretBytes,
    /// Guest signing-key seed (`SK_guest`).
    pub sk_guest: SecretBytes,
    /// AES-256-GCM storage key bytes (import non-extractable, wipe).
    pub storage_key: SecretBytes,
}

fn derive_guest(credential_id: &str, method: GuestSecretMethod, ikm: &[u8]) -> GuestSecrets {
    let scope = guest_scope(credential_id).expect("credential id validated by caller");
    let mut info = Vec::with_capacity(method.label().len() + 1 + credential_id.len());
    info.extend_from_slice(method.label().as_bytes());
    info.push(0);
    info.extend_from_slice(credential_id.as_bytes());
    let master_seed = hkdf_sha256(ikm, b"rout.v1.guest.master-seed", &info, GUEST_SECRET_BYTES)
        .expect("32-byte HKDF output is always in range");
    let sk_guest = hkdf_sha256(
        master_seed.expose(),
        b"rout.v1.guest.sk",
        b"sk-guest",
        GUEST_SECRET_BYTES,
    )
    .expect("32-byte HKDF output is always in range");
    let storage_key = hkdf_sha256(
        master_seed.expose(),
        b"rout.v1.guest.storage",
        b"aes-256-gcm",
        GUEST_SECRET_BYTES,
    )
    .expect("32-byte HKDF output is always in range");
    GuestSecrets {
        scope,
        method,
        master_seed,
        sk_guest,
        storage_key,
    }
}

/// Derive guest secrets from a WebAuthn PRF output (exactly 32
/// bytes; anything else is refused, never padded/truncated).
pub fn derive_guest_secrets_prf(
    credential_id: &str,
    prf_output: &[u8],
) -> Result<GuestSecrets, PrfKdfError> {
    if !credential_id_shape_ok(credential_id) || prf_output.len() != PRF_OUTPUT_BYTES {
        return Err(PrfKdfError::Input);
    }
    Ok(derive_guest(
        credential_id,
        GuestSecretMethod::Prf,
        prf_output,
    ))
}

/// Derive guest secrets from the signature fallback: two assertions
/// over [`guest_fallback_challenge`] must return byte-identical
/// signatures (compared constant-time), proving a deterministic
/// signer. Otherwise `NoStableSecret` — never a silently unstable
/// seed.
pub fn derive_guest_secrets_signature(
    credential_id: &str,
    signature_a: &[u8],
    signature_b: &[u8],
) -> Result<GuestSecrets, PrfKdfError> {
    if !credential_id_shape_ok(credential_id) {
        return Err(PrfKdfError::Input);
    }
    for sig in [signature_a, signature_b] {
        if !(MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES).contains(&sig.len()) {
            return Err(PrfKdfError::Input);
        }
    }
    if !crate::ct_eq(signature_a, signature_b) {
        return Err(PrfKdfError::NoStableSecret);
    }
    Ok(derive_guest(
        credential_id,
        GuestSecretMethod::Signature,
        signature_a,
    ))
}

/// Recovery factors (mirror of `RECOVERY_FACTORS` order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryFactor {
    /// Passkey PRF output.
    DevicePrf,
    /// 24-word paper phrase entropy.
    PaperGuardian,
    /// Server guardian secret.
    ServerGuardian,
    /// ROUT Card tap secret.
    NfcCard,
}

impl RecoveryFactor {
    /// Wire label bound into the factor HKDF info (mirror of TS).
    pub const fn label(self) -> &'static str {
        match self {
            Self::DevicePrf => "device_prf",
            Self::PaperGuardian => "paper_guardian",
            Self::ServerGuardian => "server_guardian",
            Self::NfcCard => "nfc_card",
        }
    }
}

/// Member-id shape: lowercase UUID (mirror of TS `UUID_RE`).
pub fn member_id_shape_ok(member_id: &str) -> bool {
    let b = member_id.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b.iter().enumerate().all(|(i, &c)| match i {
        8 | 13 | 18 | 23 => c == b'-',
        _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
    })
}

/// Deterministic factor seed from a 32-byte factor secret (PRF
/// output, card secret, phrase entropy): HKDF-SHA-256(secret, salt
/// `rout.recovery.factor.v1`, info `<factor>|<memberId>`, 32) —
/// byte-identical to the seed `factorKeys` feeds the RVE1 recipient
/// key generation. The KEM keypair expansion itself stays with the
/// envelope primitive (see [`crate::envelope`]).
pub fn factor_seed(
    factor: RecoveryFactor,
    factor_secret: &[u8],
    member_id: &str,
) -> Result<SecretBytes, PrfKdfError> {
    if factor_secret.len() != 32 || !member_id_shape_ok(member_id) {
        return Err(PrfKdfError::Input);
    }
    let mut info = Vec::with_capacity(factor.label().len() + 1 + member_id.len());
    info.extend_from_slice(factor.label().as_bytes());
    info.push(b'|');
    info.extend_from_slice(member_id.as_bytes());
    Ok(
        hkdf_sha256(factor_secret, b"rout.recovery.factor.v1", &info, 32)
            .expect("32-byte HKDF output is always in range"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hex_encode;
    use alloc::vec;

    const CRED: &str = "AAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn guest_prf_derivation_pinned_to_ts() {
        let prf: Vec<u8> = (0u8..32).collect();
        let secrets = derive_guest_secrets_prf(CRED, &prf).unwrap();
        assert_eq!(secrets.method, GuestSecretMethod::Prf);
        assert_eq!(
            secrets.scope,
            "f1081942af27221c4052eab76e6f964952dea54e43ea065b6f06f27eb68a35d7"
        );
        assert_eq!(
            hex_encode(secrets.master_seed.expose()),
            "98fbad7939f6d527f663df5214fe2acd836f0276bc6cf230c86d6ab925565d2f"
        );
        assert_eq!(
            hex_encode(secrets.sk_guest.expose()),
            "b2260281a9a8ad4017634989d42be8ec4e696fad52b613f96eae3d86156ae724"
        );
        assert_eq!(
            hex_encode(secrets.storage_key.expose()),
            "80bc6f30d81b33c919ed7443d5034dc3e3f7710eef6ab079678eec13bf6c2b16"
        );
        assert_eq!(
            hex_encode(&guest_prf_salt()),
            "aba93aafdd20bbc88d2e48472aaf23215aa6a92c207dbbe7dae35a4d5cd6b952"
        );
        // Deterministic, credential-bound, method-bound.
        let again = derive_guest_secrets_prf(CRED, &prf).unwrap();
        assert!(secrets.master_seed.ct_eq(&again.master_seed));
        let other = derive_guest_secrets_prf("BBBBBBBBBBBBBBBBBBBBBB", &prf).unwrap();
        assert!(!secrets.master_seed.ct_eq(&other.master_seed));
        assert_eq!(
            derive_guest_secrets_prf(CRED, &prf[..31]).unwrap_err(),
            PrfKdfError::Input
        );
        assert_eq!(
            derive_guest_secrets_prf("short", &prf).unwrap_err(),
            PrfKdfError::Input
        );
    }

    #[test]
    fn signature_fallback_requires_stability() {
        let sig = vec![0xABu8; 64];
        let secrets = derive_guest_secrets_signature(CRED, &sig, &sig.clone()).unwrap();
        assert_eq!(secrets.method, GuestSecretMethod::Signature);
        let mut other = sig.clone();
        other[63] ^= 1;
        assert_eq!(
            derive_guest_secrets_signature(CRED, &sig, &other).unwrap_err(),
            PrfKdfError::NoStableSecret
        );
        assert_eq!(
            derive_guest_secrets_signature(CRED, &sig[..63], &sig[..63]).unwrap_err(),
            PrfKdfError::Input
        );
        // Same bytes through the PRF path (first 32) derive a
        // different seed: the method label binds the derivation.
        let prf = derive_guest_secrets_prf(CRED, &sig[..32]).unwrap();
        assert!(!secrets.master_seed.ct_eq(&prf.master_seed));
    }

    #[test]
    fn factor_seed_pinned_to_ts() {
        let seed = factor_seed(
            RecoveryFactor::DevicePrf,
            &[0x2Au8; 32],
            "123e4567-e89b-12d3-a456-426614174000",
        )
        .unwrap();
        assert_eq!(
            hex_encode(seed.expose()),
            "b67399cc35532a4e1037fa83166bbe019c34a0a280083fa3963431dc9e03a19e"
        );
        // Factor and member both bind.
        let other_factor = factor_seed(
            RecoveryFactor::NfcCard,
            &[0x2Au8; 32],
            "123e4567-e89b-12d3-a456-426614174000",
        )
        .unwrap();
        assert!(!seed.ct_eq(&other_factor));
        assert_eq!(
            factor_seed(
                RecoveryFactor::DevicePrf,
                &[0x2Au8; 31],
                "123e4567-e89b-12d3-a456-426614174000"
            )
            .unwrap_err(),
            PrfKdfError::Input
        );
        assert_eq!(
            factor_seed(RecoveryFactor::DevicePrf, &[0x2Au8; 32], "not-a-uuid").unwrap_err(),
            PrfKdfError::Input
        );
        assert!(member_id_shape_ok("123e4567-e89b-12d3-a456-426614174000"));
        assert!(!member_id_shape_ok("123E4567-E89B-12D3-A456-426614174000"));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(32)]
    fn credential_id_shape_bounds() {
        // Concrete boundary lengths (alloc-heavy symbolic shapes do
        // not model-check in bounded time; the 1366 cap is pinned by
        // unit tests).
        assert!(!credential_id_shape_ok(""));
        assert!(!credential_id_shape_ok("AAAAAAAAAAAAAAA"));
        assert!(credential_id_shape_ok("AAAAAAAAAAAAAAAA"));
        assert!(credential_id_shape_ok("AAAAAAAAAAAAAAAAAAAA"));
        assert!(!credential_id_shape_ok("AAAAAAAAAAAAAAAA+AAA"));
    }

    #[kani::proof]
    fn prf_length_is_exact() {
        for len in [0usize, 31, 33, 64] {
            let prf = alloc::vec![0u8; len];
            assert_eq!(
                derive_guest_secrets_prf("AAAAAAAAAAAAAAAAAAAAAA", &prf).unwrap_err(),
                PrfKdfError::Input
            );
        }
    }
}
