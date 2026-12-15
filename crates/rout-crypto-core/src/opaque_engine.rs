//! OPAQUE engine (feature `primitives`): RFC 9807 OPAQUE-3DH via
//! `opaque-ke` 4.0.1 (ristretto255 + SHA-512) with Argon2id
//! (RFC 9106) as key stretching function — the exact suite the
//! pinned `wasm/rout-opaque` module has always run, now owned by
//! the consolidated core. `wasm/rout-opaque` is a thin ABI shim
//! over this module; `wasm/rout-crypto` does not duplicate it.
//!
//! KSF floor (owner rule, Stap 3): Argon2id m >= 64 MiB, t >= 4,
//! 1 <= p <= 4. Weaker parameters are refused before any work, and
//! the `Default` KSF (what opaque-ke would use if a caller forgot
//! to pass one) always fails — stretching can never silently vanish.
//!
//! The core owns no RNG: every entry point takes the caller's
//! CSPRNG (`opaque_ke::rand` traits; the WASM host fills from
//! `crypto.getRandomValues`). Serialized sizes are the RFC 9807
//! ristretto255/SHA-512 lengths the TS wire code pins.

use alloc::vec::Vec;
use core::cell::RefCell;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use opaque_ke::errors::InternalError;
use opaque_ke::generic_array::{ArrayLength, GenericArray};
use opaque_ke::ksf::Ksf;
pub use opaque_ke::rand::{CryptoRng, Error as RandError, RngCore};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup, TripleDh,
};

/// Argon2id memory floor: 64 MiB (KiB).
pub const KSF_MIN_M_KIB: u32 = 65_536;
/// Argon2id pass floor.
pub const KSF_MIN_T: u32 = 4;
/// Argon2id lane ceiling.
pub const KSF_MAX_P: u32 = 4;

/// Serialized message sizes (ristretto255, SHA-512).
pub const LEN_REGISTRATION_REQUEST: usize = 32;
/// Registration response size.
pub const LEN_REGISTRATION_RESPONSE: usize = 64;
/// Registration upload / password-file size.
pub const LEN_REGISTRATION_UPLOAD: usize = 192;
/// KE1 size.
pub const LEN_KE1: usize = 96;
/// KE2 size.
pub const LEN_KE2: usize = 320;
/// KE3 size.
pub const LEN_KE3: usize = 64;
/// Session key size.
pub const LEN_SESSION_KEY: usize = 64;
/// Export key size.
pub const LEN_EXPORT_KEY: usize = 64;
/// Server public key size.
pub const LEN_PUBLIC_KEY: usize = 32;
/// State slot ceiling the host reserves.
pub const STATE_MAX: usize = 512;
/// OPAQUE context ceiling.
pub const CONTEXT_MAX: usize = 256;

/// Engine failures, mapped 1:1 to the WASM ABI error codes the TS
/// host already understands (-1 args, -2 decode, -3 protocol, -4 ksf).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpaqueEngineError {
    /// Bad argument shape.
    Args,
    /// Serialized state/message did not decode.
    Decode,
    /// Protocol failure (including wrong password).
    Protocol,
    /// KSF parameters below the floor or Argon2 failure.
    Ksf,
}

impl OpaqueEngineError {
    /// WASM ABI code.
    pub fn code(self) -> i32 {
        match self {
            Self::Args => -1,
            Self::Decode => -2,
            Self::Protocol => -3,
            Self::Ksf => -4,
        }
    }
}

/// Argon2id KSF with the owner floor. Owns its block memory
/// (allocated per stretch, zeroized by the host memory wipe in
/// WASM / dropped here natively). `Default` has zero parameters
/// and therefore always fails.
pub struct RoutArgon2id {
    m_kib: u32,
    t: u32,
    p: u32,
    blocks: RefCell<Vec<Block>>,
}

impl Default for RoutArgon2id {
    fn default() -> Self {
        Self {
            m_kib: 0,
            t: 0,
            p: 0,
            blocks: RefCell::new(Vec::new()),
        }
    }
}

impl RoutArgon2id {
    /// KSF with explicit parameters; the floor is enforced in
    /// [`Ksf::hash`] and by [`ksf_params_ok`] at the ABI boundary.
    pub fn new(m_kib: u32, t: u32, p: u32) -> Self {
        Self {
            m_kib,
            t,
            p,
            blocks: RefCell::new(Vec::new()),
        }
    }
}

/// Whether KSF parameters meet the owner floor.
pub fn ksf_params_ok(m_kib: u32, t: u32, p: u32) -> bool {
    m_kib >= KSF_MIN_M_KIB && t >= KSF_MIN_T && (1..=KSF_MAX_P).contains(&p)
}

/// Raw Argon2id (RFC 9106 v1.3) into `out`, any parameters — used
/// for known-answer tests and vault key derivation. The KSF path
/// enforces the floor separately.
pub fn argon2id_into(
    password: &[u8],
    salt: &[u8],
    out: &mut [u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<(), OpaqueEngineError> {
    let params = Params::new(m_kib, t, p, Some(out.len())).map_err(|_| OpaqueEngineError::Ksf)?;
    let mut blocks = alloc::vec![Block::default(); m_kib as usize];
    let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, out, &mut blocks)
        .map_err(|_| OpaqueEngineError::Ksf);
    // Blocks hold password-derived material; wipe before drop.
    for block in blocks.iter_mut() {
        *block = Block::default();
    }
    result
}

impl Ksf for RoutArgon2id {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        if !ksf_params_ok(self.m_kib, self.t, self.p) {
            return Err(InternalError::KsfError);
        }
        let mut output = GenericArray::<u8, L>::default();
        let params = Params::new(self.m_kib, self.t, self.p, Some(output.len()))
            .map_err(|_| InternalError::KsfError)?;
        let mut blocks = self.blocks.borrow_mut();
        blocks.clear();
        blocks.resize(self.m_kib as usize, Block::default());
        // Same fixed salt as opaque-ke's own Argon2 KSF: the input is
        // the per-credential OPRF output, already unique per account.
        let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(&input, &[0u8; 16], &mut output, blocks.as_mut_slice())
            .map_err(|_| InternalError::KsfError);
        for block in blocks.iter_mut() {
            *block = Block::default();
        }
        blocks.clear();
        blocks.shrink_to_fit();
        result?;
        Ok(output)
    }
}

/// ROUT OPAQUE cipher suite: ristretto255 OPRF + TripleDH +
/// Argon2id KSF. Changing any parameter invalidates every stored
/// password file — this is a frozen wire format.
pub struct Suite;
impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2::Sha512>;
    type Ksf = RoutArgon2id;
}

fn protocol_error(e: opaque_ke::errors::ProtocolError) -> OpaqueEngineError {
    match e {
        opaque_ke::errors::ProtocolError::LibraryError(InternalError::KsfError) => {
            OpaqueEngineError::Ksf
        }
        _ => OpaqueEngineError::Protocol,
    }
}

fn sized(bytes: Vec<u8>) -> Result<Vec<u8>, OpaqueEngineError> {
    if bytes.len() > STATE_MAX {
        return Err(OpaqueEngineError::Args);
    }
    Ok(bytes)
}

fn state_input(state: &[u8]) -> Result<&[u8], OpaqueEngineError> {
    if state.is_empty() || state.len() > STATE_MAX {
        return Err(OpaqueEngineError::Args);
    }
    Ok(state)
}

/// (upload, export_key, server_pk) of a finished registration.
pub type RegisterFinish = (Vec<u8>, Vec<u8>, Vec<u8>);
/// (ke3, session_key, export_key, server_pk) of a finished login.
pub type LoginFinish = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// Client registration start: (request, state).
pub fn client_register_start<R: RngCore + CryptoRng>(
    rng: &mut R,
    password: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), OpaqueEngineError> {
    let started = ClientRegistration::<Suite>::start(rng, password).map_err(protocol_error)?;
    Ok((
        started.message.serialize().to_vec(),
        sized(started.state.serialize().to_vec())?,
    ))
}

/// Client registration finish: (upload, export_key, server_pk).
#[allow(clippy::too_many_arguments)]
pub fn client_register_finish<R: RngCore + CryptoRng>(
    rng: &mut R,
    password: &[u8],
    state: &[u8],
    response: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<RegisterFinish, OpaqueEngineError> {
    if !ksf_params_ok(m_kib, t, p) {
        return Err(OpaqueEngineError::Ksf);
    }
    if response.len() != LEN_REGISTRATION_RESPONSE {
        return Err(OpaqueEngineError::Args);
    }
    let state = ClientRegistration::<Suite>::deserialize(state_input(state)?)
        .map_err(|_| OpaqueEngineError::Decode)?;
    let response = RegistrationResponse::<Suite>::deserialize(response)
        .map_err(|_| OpaqueEngineError::Decode)?;
    let stretch = RoutArgon2id::new(m_kib, t, p);
    let params = ClientRegistrationFinishParameters::new(
        Identifiers {
            client: None,
            server: None,
        },
        Some(&stretch),
    );
    let done = state
        .finish(rng, password, response, params)
        .map_err(protocol_error)?;
    Ok((
        done.message.serialize().to_vec(),
        done.export_key.to_vec(),
        done.server_s_pk.serialize().to_vec(),
    ))
}

/// Client login start: (ke1, state).
pub fn client_login_start<R: RngCore + CryptoRng>(
    rng: &mut R,
    password: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), OpaqueEngineError> {
    let started = ClientLogin::<Suite>::start(rng, password).map_err(protocol_error)?;
    Ok((
        started.message.serialize().to_vec(),
        sized(started.state.serialize().to_vec())?,
    ))
}

/// Client login finish: (ke3, session_key, export_key, server_pk).
#[allow(clippy::too_many_arguments)]
pub fn client_login_finish<R: RngCore + CryptoRng>(
    rng: &mut R,
    password: &[u8],
    state: &[u8],
    ke2: &[u8],
    context: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<LoginFinish, OpaqueEngineError> {
    if context.len() > CONTEXT_MAX {
        return Err(OpaqueEngineError::Args);
    }
    if !ksf_params_ok(m_kib, t, p) {
        return Err(OpaqueEngineError::Ksf);
    }
    if ke2.len() != LEN_KE2 {
        return Err(OpaqueEngineError::Args);
    }
    let state = ClientLogin::<Suite>::deserialize(state_input(state)?)
        .map_err(|_| OpaqueEngineError::Decode)?;
    let ke2 =
        CredentialResponse::<Suite>::deserialize(ke2).map_err(|_| OpaqueEngineError::Decode)?;
    let stretch = RoutArgon2id::new(m_kib, t, p);
    let params = ClientLoginFinishParameters::new(
        Some(context),
        Identifiers {
            client: None,
            server: None,
        },
        Some(&stretch),
    );
    let done = state
        .finish(rng, password, ke2, params)
        .map_err(protocol_error)?;
    Ok((
        done.message.serialize().to_vec(),
        done.session_key.to_vec(),
        done.export_key.to_vec(),
        done.server_s_pk.serialize().to_vec(),
    ))
}

fn load_setup(setup: &[u8]) -> Result<ServerSetup<Suite>, OpaqueEngineError> {
    ServerSetup::<Suite>::deserialize(state_input(setup)?).map_err(|_| OpaqueEngineError::Decode)
}

/// New server setup (serialized).
pub fn server_setup_new<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Vec<u8>, OpaqueEngineError> {
    sized(ServerSetup::<Suite>::new(rng).serialize().to_vec())
}

/// Server public key for a setup.
pub fn server_public_key(setup: &[u8]) -> Result<Vec<u8>, OpaqueEngineError> {
    Ok(load_setup(setup)?.keypair().public().serialize().to_vec())
}

/// Server registration start: response.
pub fn server_register_start(
    setup: &[u8],
    request: &[u8],
    credential_id: &[u8],
) -> Result<Vec<u8>, OpaqueEngineError> {
    if request.len() != LEN_REGISTRATION_REQUEST || credential_id.is_empty() {
        return Err(OpaqueEngineError::Args);
    }
    let setup = load_setup(setup)?;
    let request = RegistrationRequest::<Suite>::deserialize(request)
        .map_err(|_| OpaqueEngineError::Decode)?;
    let started = ServerRegistration::<Suite>::start(&setup, request, credential_id)
        .map_err(protocol_error)?;
    Ok(started.message.serialize().to_vec())
}

/// Server registration finish: validates the upload, returns the
/// password file.
pub fn server_register_finish(upload: &[u8]) -> Result<Vec<u8>, OpaqueEngineError> {
    if upload.len() != LEN_REGISTRATION_UPLOAD {
        return Err(OpaqueEngineError::Args);
    }
    let upload =
        RegistrationUpload::<Suite>::deserialize(upload).map_err(|_| OpaqueEngineError::Decode)?;
    Ok(ServerRegistration::<Suite>::finish(upload)
        .serialize()
        .to_vec())
}

/// Server login start: (ke2, state). `record: None` runs the
/// RFC 9807 fake-record path (unknown account): the response is
/// indistinguishable and the later finish always fails.
#[allow(clippy::too_many_arguments)]
pub fn server_login_start<R: RngCore + CryptoRng>(
    rng: &mut R,
    setup: &[u8],
    record: Option<&[u8]>,
    ke1: &[u8],
    credential_id: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), OpaqueEngineError> {
    if context.len() > CONTEXT_MAX || ke1.len() != LEN_KE1 || credential_id.is_empty() {
        return Err(OpaqueEngineError::Args);
    }
    let setup = load_setup(setup)?;
    let password_file = match record {
        None => None,
        Some(record) => {
            if record.len() != LEN_REGISTRATION_UPLOAD {
                return Err(OpaqueEngineError::Args);
            }
            Some(
                ServerRegistration::<Suite>::deserialize(record)
                    .map_err(|_| OpaqueEngineError::Decode)?,
            )
        }
    };
    let ke1 =
        CredentialRequest::<Suite>::deserialize(ke1).map_err(|_| OpaqueEngineError::Decode)?;
    let params = ServerLoginParameters {
        context: Some(context),
        identifiers: Identifiers {
            client: None,
            server: None,
        },
    };
    let started = ServerLogin::start(rng, &setup, password_file, ke1, credential_id, params)
        .map_err(protocol_error)?;
    Ok((
        started.message.serialize().to_vec(),
        sized(started.state.serialize().to_vec())?,
    ))
}

/// Server login finish: session key.
pub fn server_login_finish(
    state: &[u8],
    ke3: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, OpaqueEngineError> {
    if context.len() > CONTEXT_MAX || ke3.len() != LEN_KE3 {
        return Err(OpaqueEngineError::Args);
    }
    let state = ServerLogin::<Suite>::deserialize(state_input(state)?)
        .map_err(|_| OpaqueEngineError::Decode)?;
    let ke3 =
        CredentialFinalization::<Suite>::deserialize(ke3).map_err(|_| OpaqueEngineError::Decode)?;
    let params = ServerLoginParameters {
        context: Some(context),
        identifiers: Identifiers {
            client: None,
            server: None,
        },
    };
    let done = state.finish(ke3, params).map_err(protocol_error)?;
    Ok(done.session_key.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic test RNG (xorshift64*) — test data only.
    struct TestRng(u64);
    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), opaque_ke::rand::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for TestRng {}

    #[test]
    fn argon2id_known_answer() {
        // Same inputs the TS engine test cross-checks against
        // @noble/hashes argon2id (opaque-engine.test.ts).
        let mut out = [0u8; 32];
        argon2id_into(b"password", b"somesaltsomesalt", &mut out, 256, 3, 2).unwrap();
        assert_eq!(
            crate::hash::hex_encode(&out),
            "4405b9089a2a4a7add167d11d63f8ec41c2408e1d8e45e02b85bf4ac98102e51"
        );
    }

    #[test]
    fn ksf_floor_refuses_weak_params() {
        assert!(!ksf_params_ok(32_768, 4, 1));
        assert!(!ksf_params_ok(65_536, 3, 1));
        assert!(!ksf_params_ok(65_536, 4, 0));
        assert!(!ksf_params_ok(65_536, 4, 5));
        assert!(ksf_params_ok(65_536, 4, 1));
        // Default KSF always fails.
        let ksf = RoutArgon2id::default();
        assert!(ksf
            .hash(GenericArray::<u8, opaque_ke::generic_array::typenum::U32>::default())
            .is_err());
    }

    #[test]
    fn full_register_login_roundtrip() {
        // Minimum-floor KSF keeps the test at ~seconds, not minutes.
        let (m, t, p) = (KSF_MIN_M_KIB, KSF_MIN_T, 1);
        let mut rng = TestRng(0x853c_49e6_748f_ea9b);
        let setup = server_setup_new(&mut rng).unwrap();
        let (request, state) = client_register_start(&mut rng, b"correct horse battery").unwrap();
        assert_eq!(request.len(), LEN_REGISTRATION_REQUEST);
        let response = server_register_start(&setup, &request, b"cred-1").unwrap();
        let (upload, export_key, server_pk) = client_register_finish(
            &mut rng,
            b"correct horse battery",
            &state,
            &response,
            m,
            t,
            p,
        )
        .unwrap();
        assert_eq!(export_key.len(), LEN_EXPORT_KEY);
        assert_eq!(server_pk, server_public_key(&setup).unwrap());
        let record = server_register_finish(&upload).unwrap();

        let (ke1, login_state) = client_login_start(&mut rng, b"correct horse battery").unwrap();
        let (ke2, server_state) = server_login_start(
            &mut rng,
            &setup,
            Some(&record),
            &ke1,
            b"cred-1",
            b"rout.opaque.v1",
        )
        .unwrap();
        let (ke3, client_session, export2, _) = client_login_finish(
            &mut rng,
            b"correct horse battery",
            &login_state,
            &ke2,
            b"rout.opaque.v1",
            m,
            t,
            p,
        )
        .unwrap();
        assert_eq!(export_key, export2);
        let server_session = server_login_finish(&server_state, &ke3, b"rout.opaque.v1").unwrap();
        assert_eq!(client_session, server_session);

        // Wrong password fails at client finish; fake record too.
        let (ke1, login_state) = client_login_start(&mut rng, b"wrong password here").unwrap();
        let (ke2, _ss) = server_login_start(
            &mut rng,
            &setup,
            Some(&record),
            &ke1,
            b"cred-1",
            b"rout.opaque.v1",
        )
        .unwrap();
        assert_eq!(
            client_login_finish(
                &mut rng,
                b"wrong password here",
                &login_state,
                &ke2,
                b"rout.opaque.v1",
                m,
                t,
                p
            )
            .unwrap_err(),
            OpaqueEngineError::Protocol
        );
        let (ke1, login_state) = client_login_start(&mut rng, b"correct horse battery").unwrap();
        let (ke2, _ss) = server_login_start(
            &mut rng,
            &setup,
            None,
            &ke1,
            b"cred-unknown",
            b"rout.opaque.v1",
        )
        .unwrap();
        assert!(client_login_finish(
            &mut rng,
            b"correct horse battery",
            &login_state,
            &ke2,
            b"rout.opaque.v1",
            m,
            t,
            p
        )
        .is_err());
    }
}
