//! OPAQUE (RFC 9807) protocol state, consolidated from
//! `src/lib/crypto-enclave/opaque-wire.ts` (wire constants),
//! `opaque-engine.ts` (pinned Wasm engine steps) and
//! `src/lib/auth/opaque-server.server.ts` (setup-key derivation,
//! lookup/credential-id, sealed KE2 state framing).
//!
//! The ristretto255/3DH/Argon2id engine itself stays the pinned Wasm
//! module behind the [`OpaqueEngine`] trait — reimplementing OPAQUE
//! primitives here would be a downgrade, not a consolidation. What
//! moves into the core is everything around it that TS currently
//! re-checks by convention: exact wire lengths per message, the KSF
//! floor, single-use client/server state as move-only type-states
//! (a state blob cannot be finished twice because the value is
//! consumed), setup subkey derivation (real HKDF/HMAC, byte-identical
//! to the TS), fake-record shape parity, and the sealed-state AAD
//! binding. Session/export keys are [`SecretBytes`].

use alloc::string::String;
use alloc::vec::Vec;
use core::marker::PhantomData;

use crate::hash::{hkdf_sha256, hmac_sha256};
use crate::secret::SecretBytes;

/// Bound into every login transcript (RFC 9807 `context`).
pub const OPAQUE_CONTEXT: &str = "rout.opaque.v1";
/// Owner KSF floor: Argon2id at least 64 MiB, 4 passes, 1 lane.
/// Enforced inside the Wasm too; enforced here before it is called.
pub const OPAQUE_KSF_MIN_M_KIB: u32 = 65_536;
/// Owner KSF floor, passes.
pub const OPAQUE_KSF_MIN_T: u32 = 4;
/// Password input bounds (bytes per slot / minimum chars).
pub const PASSWORD_MAX_BYTES: usize = 1024;
/// Minimum password length in chars.
pub const PASSWORD_MIN_CHARS: usize = 12;

/// Exact wire lengths (mirror of TS `OPAQUE_LEN`). A message of any
/// other length is malformed, never truncated or padded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpaqueMessage {
    /// Client registration request.
    RegistrationRequest,
    /// Server registration response.
    RegistrationResponse,
    /// Client registration upload (= stored record).
    RegistrationUpload,
    /// KE1 (client login start).
    Ke1,
    /// KE2 (server login response).
    Ke2,
    /// KE3 (client login finish).
    Ke3,
    /// Session key output.
    SessionKey,
    /// Export key output.
    ExportKey,
    /// Server public key.
    PublicKey,
}

impl OpaqueMessage {
    /// Exact byte length of this message on the wire.
    pub const fn byte_len(self) -> usize {
        match self {
            Self::RegistrationRequest => 32,
            Self::RegistrationResponse => 64,
            Self::RegistrationUpload => 192,
            Self::Ke1 => 96,
            Self::Ke2 => 320,
            Self::Ke3 => 64,
            Self::SessionKey => 64,
            Self::ExportKey => 64,
            Self::PublicKey => 32,
        }
    }

    /// Whether `bytes` is exactly this message's shape.
    pub fn accepts(self, bytes: &[u8]) -> bool {
        bytes.len() == self.byte_len()
    }
}

/// Maximum opaque engine state blob (mirror of `stateMax`).
pub const OPAQUE_STATE_MAX: usize = 512;

/// Argon2id parameters, validated against the owner floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KsfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl KsfParams {
    /// The pinned ROUT parameters (64 MiB, 4 passes, 1 lane).
    pub const ROUT: Self = Self {
        m_kib: 65_536,
        t: 4,
        p: 1,
    };

    /// True when the parameters meet the floor. Lanes are pinned to
    /// 1: the engine's fixed-memory profile assumes it, and silently
    /// accepting another lane count would change the KSF output.
    pub fn meets_floor(self) -> bool {
        self.m_kib >= OPAQUE_KSF_MIN_M_KIB && self.t >= OPAQUE_KSF_MIN_T && self.p == 1
    }
}

/// OPAQUE refusal reasons. Deliberately coarse on the login path:
/// unknown account, wrong password and malformed KE3 must stay
/// indistinguishable to the caller (fake-record path).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpaqueError {
    /// Wire shape / length / parameter violation.
    InvalidInput,
    /// Authentication failed (single bucket for every login failure).
    AuthFailed,
    /// KSF parameters below the owner floor.
    KsfBelowFloor,
}

/// Password shape gate before any engine call: 12+ chars, at most
/// 1024 UTF-8 bytes (mirror of the wire constants). Content rules
/// beyond length are the account policy's, not the protocol's.
pub fn password_shape_ok(password: &str) -> bool {
    password.chars().count() >= PASSWORD_MIN_CHARS && password.len() <= PASSWORD_MAX_BYTES
}

/// Engine seam: the pinned Wasm OPAQUE engine in production, a fake
/// in tests. Implementations must run the real RFC 9807 suite
/// (ristretto255 + SHA-512 + 3DH, Argon2id KSF) — never a stub
/// outside tests. State blobs are opaque, single-use, <= 512 bytes.
pub trait OpaqueEngine {
    /// Client registration start: (request, state).
    fn client_register_start(&self, password: &[u8])
        -> Result<(Vec<u8>, SecretBytes), OpaqueError>;
    /// Client registration finish: (upload, export key, server pk).
    fn client_register_finish(
        &self,
        password: &[u8],
        state: &[u8],
        response: &[u8],
        ksf: KsfParams,
    ) -> Result<(Vec<u8>, SecretBytes, Vec<u8>), OpaqueError>;
    /// Server registration start: response for a credential id.
    fn server_register_start(
        &self,
        setup: &[u8],
        request: &[u8],
        credential_id: &[u8],
    ) -> Result<Vec<u8>, OpaqueError>;
    /// Client login start: (KE1, state).
    fn client_login_start(&self, password: &[u8]) -> Result<(Vec<u8>, SecretBytes), OpaqueError>;
    /// Client login finish: (KE3, session key, export key, server pk).
    fn client_login_finish(
        &self,
        password: &[u8],
        state: &[u8],
        ke2: &[u8],
        context: &str,
        ksf: KsfParams,
    ) -> Result<(Vec<u8>, SecretBytes, SecretBytes, Vec<u8>), OpaqueError>;
    /// Server login start: (KE2, state). `record` is the stored
    /// 192-byte record or the fake record for an unknown account —
    /// same shape either way.
    fn server_login_start(
        &self,
        setup: &[u8],
        record: &[u8],
        credential_id: &[u8],
        ke1: &[u8],
        context: &str,
    ) -> Result<(Vec<u8>, SecretBytes), OpaqueError>;
    /// Server login finish: session key, or `AuthFailed`.
    fn server_login_finish(
        &self,
        state: &[u8],
        ke3: &[u8],
        context: &str,
    ) -> Result<SecretBytes, OpaqueError>;
}

/// Marker: client registration in flight.
#[derive(Debug)]
pub struct Registering;
/// Marker: client login in flight.
#[derive(Debug)]
pub struct LoggingIn;
/// Marker: server login in flight (KE2 issued, KE3 awaited).
#[derive(Debug)]
pub struct AwaitingKe3;

/// Single-use OPAQUE state in phase `S`. Not `Clone`: finishing
/// consumes it, so a captured state blob cannot be replayed through
/// this API a second time, and the blob zeroizes on drop.
#[derive(Debug)]
pub struct OpaqueState<S> {
    blob: SecretBytes,
    phase: PhantomData<S>,
}

fn checked_state<S>(blob: SecretBytes) -> Result<OpaqueState<S>, OpaqueError> {
    if blob.is_empty() || blob.len() > OPAQUE_STATE_MAX {
        return Err(OpaqueError::InvalidInput);
    }
    Ok(OpaqueState {
        blob,
        phase: PhantomData,
    })
}

fn expect_len(message: OpaqueMessage, bytes: &[u8]) -> Result<(), OpaqueError> {
    if message.accepts(bytes) {
        Ok(())
    } else {
        Err(OpaqueError::InvalidInput)
    }
}

/// Client registration, start: validates the password shape, runs
/// the engine, checks the request shape before it leaves.
pub fn client_register_start(
    engine: &dyn OpaqueEngine,
    password: &str,
) -> Result<(Vec<u8>, OpaqueState<Registering>), OpaqueError> {
    if !password_shape_ok(password) {
        return Err(OpaqueError::InvalidInput);
    }
    let (request, state) = engine.client_register_start(password.as_bytes())?;
    expect_len(OpaqueMessage::RegistrationRequest, &request)?;
    Ok((request, checked_state(state)?))
}

/// Client registration, finish: consumes the state exactly once,
/// enforces the KSF floor before the engine stretches anything.
pub fn client_register_finish(
    engine: &dyn OpaqueEngine,
    password: &str,
    state: OpaqueState<Registering>,
    response: &[u8],
    ksf: KsfParams,
) -> Result<(Vec<u8>, SecretBytes, Vec<u8>), OpaqueError> {
    if !ksf.meets_floor() {
        return Err(OpaqueError::KsfBelowFloor);
    }
    expect_len(OpaqueMessage::RegistrationResponse, response)?;
    let (upload, export_key, server_pk) =
        engine.client_register_finish(password.as_bytes(), state.blob.expose(), response, ksf)?;
    expect_len(OpaqueMessage::RegistrationUpload, &upload)?;
    expect_len(OpaqueMessage::PublicKey, &server_pk)?;
    if export_key.len() != OpaqueMessage::ExportKey.byte_len() {
        return Err(OpaqueError::InvalidInput);
    }
    Ok((upload, export_key, server_pk))
}

/// Client login, start.
pub fn client_login_start(
    engine: &dyn OpaqueEngine,
    password: &str,
) -> Result<(Vec<u8>, OpaqueState<LoggingIn>), OpaqueError> {
    if !password_shape_ok(password) {
        return Err(OpaqueError::InvalidInput);
    }
    let (ke1, state) = engine.client_login_start(password.as_bytes())?;
    expect_len(OpaqueMessage::Ke1, &ke1)?;
    Ok((ke1, checked_state(state)?))
}

/// Client login, finish: consumes the state, binds the ROUT context
/// (callers cannot substitute another transcript context), enforces
/// the KSF floor. Every engine failure collapses to `AuthFailed`.
pub fn client_login_finish(
    engine: &dyn OpaqueEngine,
    password: &str,
    state: OpaqueState<LoggingIn>,
    ke2: &[u8],
    ksf: KsfParams,
) -> Result<(Vec<u8>, SecretBytes, SecretBytes), OpaqueError> {
    if !ksf.meets_floor() {
        return Err(OpaqueError::KsfBelowFloor);
    }
    expect_len(OpaqueMessage::Ke2, ke2).map_err(|_| OpaqueError::AuthFailed)?;
    let (ke3, session_key, export_key, server_pk) = engine
        .client_login_finish(
            password.as_bytes(),
            state.blob.expose(),
            ke2,
            OPAQUE_CONTEXT,
            ksf,
        )
        .map_err(|_| OpaqueError::AuthFailed)?;
    expect_len(OpaqueMessage::Ke3, &ke3).map_err(|_| OpaqueError::AuthFailed)?;
    expect_len(OpaqueMessage::PublicKey, &server_pk).map_err(|_| OpaqueError::AuthFailed)?;
    if session_key.len() != OpaqueMessage::SessionKey.byte_len()
        || export_key.len() != OpaqueMessage::ExportKey.byte_len()
    {
        return Err(OpaqueError::AuthFailed);
    }
    Ok((ke3, session_key, export_key))
}

/// Server login, start. `record` must be the 192-byte stored record
/// or a fake record of the same shape (unknown account); this layer
/// cannot tell them apart, which is the point.
pub fn server_login_start(
    engine: &dyn OpaqueEngine,
    setup: &[u8],
    record: &[u8],
    credential_id: &[u8],
    ke1: &[u8],
) -> Result<(Vec<u8>, OpaqueState<AwaitingKe3>), OpaqueError> {
    expect_len(OpaqueMessage::RegistrationUpload, record)?;
    expect_len(OpaqueMessage::Ke1, ke1)?;
    if credential_id.len() != 32 {
        return Err(OpaqueError::InvalidInput);
    }
    let (ke2, state) =
        engine.server_login_start(setup, record, credential_id, ke1, OPAQUE_CONTEXT)?;
    expect_len(OpaqueMessage::Ke2, &ke2)?;
    Ok((ke2, checked_state(state)?))
}

/// Server login, finish: consumes the KE2 state exactly once; every
/// failure is `AuthFailed`, never a distinguishable reason.
pub fn server_login_finish(
    engine: &dyn OpaqueEngine,
    state: OpaqueState<AwaitingKe3>,
    ke3: &[u8],
) -> Result<SecretBytes, OpaqueError> {
    expect_len(OpaqueMessage::Ke3, ke3).map_err(|_| OpaqueError::AuthFailed)?;
    let session_key = engine
        .server_login_finish(state.blob.expose(), ke3, OPAQUE_CONTEXT)
        .map_err(|_| OpaqueError::AuthFailed)?;
    if session_key.len() != OpaqueMessage::SessionKey.byte_len() {
        return Err(OpaqueError::AuthFailed);
    }
    Ok(session_key)
}

/// Subkeys derived from the OPAQUE setup (mirror of TS `keysOf`):
/// HKDF-SHA-256(setup, salt `rout.opaque.v1`, info label) per purpose,
/// so lookup/credential/PoW/state keys rotate with the setup and a
/// leak of one does not yield the others. All zeroize on drop.
#[derive(Debug)]
pub struct SetupKeys {
    k_lookup: SecretBytes,
    k_cred: SecretBytes,
    k_pow: SecretBytes,
    k_state: SecretBytes,
}

impl SetupKeys {
    /// Derive the four subkeys from the raw setup bytes. The setup
    /// itself stays the caller's (RVE1 `opk` envelope, wiped after
    /// use); nothing here retains it.
    pub fn derive(setup: &[u8]) -> Self {
        let derive = |info: &str| {
            hkdf_sha256(setup, OPAQUE_CONTEXT.as_bytes(), info.as_bytes(), 32)
                .expect("32-byte HKDF output is always in range")
        };
        Self {
            k_lookup: derive("rout.opaque.lookup.v1"),
            k_cred: derive("rout.opaque.credential-id.v1"),
            k_pow: derive("rout.opaque.pow-scope.v1"),
            k_state: derive("rout.opaque.ke2-state.v1"),
        }
    }

    /// Record lookup for a normalised e-mail:
    /// HMAC-SHA-256(K_lookup, `email:<addr>`) — the address itself is
    /// never the database key.
    pub fn lookup(&self, normalized_email: &str) -> [u8; 32] {
        let mut msg = Vec::with_capacity(6 + normalized_email.len());
        msg.extend_from_slice(b"email:");
        msg.extend_from_slice(normalized_email.as_bytes());
        hmac_sha256(self.k_lookup.expose(), &msg)
    }

    /// Credential id for a lookup. For an unknown address this same
    /// derivation feeds the fake-record path: stable per address,
    /// same shape and timing class as a real record.
    pub fn credential_id(&self, lookup: &[u8; 32]) -> [u8; 32] {
        hmac_sha256(self.k_cred.expose(), lookup)
    }

    /// PoW scope for a purpose/subject pair (login uses the lookup
    /// itself as scope, mirroring the TS).
    pub fn pow_scope(&self, purpose: &str, subject: &str) -> [u8; 32] {
        if purpose == "opaque_login" {
            return self.lookup(subject);
        }
        let mut msg = Vec::with_capacity(purpose.len() + 1 + subject.len());
        msg.extend_from_slice(purpose.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(subject.as_bytes());
        hmac_sha256(self.k_pow.expose(), &msg)
    }

    /// Key sealing the KE2 state between the two login requests
    /// (XChaCha20-Poly1305 by the caller; key material stays here).
    pub fn state_key(&self) -> &[u8] {
        self.k_state.expose()
    }
}

/// AAD binding a sealed KE2 state to its handshake id (36-char UUID)
/// and record lookup (mirror of the TS `aad`): a state blob moved to
/// another handshake or account does not open.
pub fn sealed_state_aad(handshake_id: &str, lookup: &[u8; 32]) -> Option<Vec<u8>> {
    if handshake_id.len() != 36 {
        return None;
    }
    let mut aad = Vec::with_capacity(36 + 32);
    aad.extend_from_slice(handshake_id.as_bytes());
    aad.extend_from_slice(lookup);
    Some(aad)
}

/// Sealed KE2 state framing: 24-byte nonce || AEAD body. Validates
/// shape only; the AEAD itself is the caller's primitive.
pub fn sealed_state_shape_ok(sealed: &[u8]) -> bool {
    // nonce (24) + at least the 16-byte Poly1305 tag + 1 state byte,
    // at most nonce + max state + tag.
    sealed.len() > 24 + 16 && sealed.len() <= 24 + OPAQUE_STATE_MAX + 16
}

/// Normalise an e-mail for lookup (mirror of TS `normalizeEmail`):
/// trimmed, lowercased, 3..=254 chars, one `@`, a dot after it, no
/// whitespace. ASCII subset: the TS regex also accepts
/// internationalised addresses; refusing them here routes them to
/// the fake-record path (fail-closed, shape-preserving) until
/// shadow-mode wiring proves whether any real account needs them.
/// Returns `None` for anything else — the caller still
/// runs the fake-record path on a digest of the raw input so the
/// response shape does not reveal which branch was taken.
pub fn normalize_email(email: &str) -> Option<String> {
    let e = email.trim().to_ascii_lowercase();
    if e.len() < 3 || e.len() > 254 || !e.is_ascii() {
        return None;
    }
    if e.bytes().any(|c| c.is_ascii_whitespace()) {
        return None;
    }
    let (local, domain) = e.split_once('@')?;
    if local.is_empty() || domain.contains('@') {
        return None;
    }
    let (host, tld) = domain.rsplit_once('.')?;
    if host.is_empty() || tld.is_empty() {
        return None;
    }
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    struct FakeEngine;
    impl OpaqueEngine for FakeEngine {
        fn client_register_start(&self, _pw: &[u8]) -> Result<(Vec<u8>, SecretBytes), OpaqueError> {
            Ok((vec![1u8; 32], SecretBytes::new(vec![9u8; 64])))
        }
        fn client_register_finish(
            &self,
            _pw: &[u8],
            _st: &[u8],
            _rs: &[u8],
            _ksf: KsfParams,
        ) -> Result<(Vec<u8>, SecretBytes, Vec<u8>), OpaqueError> {
            Ok((
                vec![2u8; 192],
                SecretBytes::new(vec![3u8; 64]),
                vec![4u8; 32],
            ))
        }
        fn server_register_start(
            &self,
            _setup: &[u8],
            _req: &[u8],
            _cred: &[u8],
        ) -> Result<Vec<u8>, OpaqueError> {
            Ok(vec![5u8; 64])
        }
        fn client_login_start(&self, _pw: &[u8]) -> Result<(Vec<u8>, SecretBytes), OpaqueError> {
            Ok((vec![6u8; 96], SecretBytes::new(vec![9u8; 64])))
        }
        fn client_login_finish(
            &self,
            _pw: &[u8],
            _st: &[u8],
            _ke2: &[u8],
            ctx: &str,
            _ksf: KsfParams,
        ) -> Result<(Vec<u8>, SecretBytes, SecretBytes, Vec<u8>), OpaqueError> {
            assert_eq!(ctx, OPAQUE_CONTEXT);
            Ok((
                vec![7u8; 64],
                SecretBytes::new(vec![8u8; 64]),
                SecretBytes::new(vec![3u8; 64]),
                vec![4u8; 32],
            ))
        }
        fn server_login_start(
            &self,
            _setup: &[u8],
            _rec: &[u8],
            _cred: &[u8],
            _ke1: &[u8],
            _ctx: &str,
        ) -> Result<(Vec<u8>, SecretBytes), OpaqueError> {
            Ok((vec![10u8; 320], SecretBytes::new(vec![9u8; 64])))
        }
        fn server_login_finish(
            &self,
            _st: &[u8],
            _ke3: &[u8],
            _ctx: &str,
        ) -> Result<SecretBytes, OpaqueError> {
            Ok(SecretBytes::new(vec![8u8; 64]))
        }
    }

    #[test]
    fn state_machine_single_use_and_shapes() {
        let engine = FakeEngine;
        let (ke1, state) = client_login_start(&engine, "correct horse battery").unwrap();
        assert_eq!(ke1.len(), 96);
        let (ke2, server_state) =
            server_login_start(&engine, b"setup", &[0u8; 192], &[1u8; 32], &ke1).unwrap();
        let (ke3, session, _export) = client_login_finish(
            &engine,
            "correct horse battery",
            state,
            &ke2,
            KsfParams::ROUT,
        )
        .unwrap();
        let server_session = server_login_finish(&engine, server_state, &ke3).unwrap();
        assert_eq!(session.expose(), server_session.expose());
        // `state` was consumed by finish: a second finish does not
        // compile. Shape violations refuse before the engine.
        assert_eq!(
            client_login_start(&engine, "short").unwrap_err(),
            OpaqueError::InvalidInput
        );
        let (_ke1, state) = client_login_start(&engine, "correct horse battery").unwrap();
        assert_eq!(
            client_login_finish(
                &engine,
                "correct horse battery",
                state,
                &[0u8; 319],
                KsfParams::ROUT
            )
            .unwrap_err(),
            OpaqueError::AuthFailed
        );
        let (_ke1, state) = client_login_start(&engine, "correct horse battery").unwrap();
        assert_eq!(
            client_login_finish(
                &engine,
                "correct horse battery",
                state,
                &[0u8; 320],
                KsfParams {
                    m_kib: 1024,
                    t: 4,
                    p: 1
                }
            )
            .unwrap_err(),
            OpaqueError::KsfBelowFloor
        );
    }

    #[test]
    fn setup_keys_deterministic_and_separated() {
        let a = SetupKeys::derive(b"rout-test-setup");
        let b = SetupKeys::derive(b"rout-test-setup");
        let lookup = a.lookup("jona@example.be");
        assert_eq!(lookup, b.lookup("jona@example.be"));
        assert_ne!(lookup, a.lookup("other@example.be"));
        // Credential id (fake-record path) is stable and distinct
        // from the lookup it derives from.
        assert_eq!(a.credential_id(&lookup), b.credential_id(&lookup));
        assert_ne!(a.credential_id(&lookup), lookup);
        assert_eq!(a.pow_scope("opaque_login", "jona@example.be"), lookup);
        assert_ne!(a.pow_scope("register", "jona@example.be"), lookup);
        assert_eq!(a.state_key().len(), 32);
        // Pinned against TS keysOf in the shared-vectors test.
        assert_eq!(
            crate::hash::hex_encode(&lookup),
            "34a726c09d1fe0b363f17740e696e57a6f92c4c9bc7ea8cd2a59b6fca1ad4c6f"
        );
    }

    #[test]
    fn email_normalisation_and_state_framing() {
        assert_eq!(
            normalize_email("  Jona@Example.BE ").unwrap(),
            "jona@example.be"
        );
        for bad in ["", "no-at", "a@b", "a@@b.be", "a b@c.be", "@b.be", "a@.be"] {
            assert!(normalize_email(bad).is_none(), "{bad}");
        }
        let aad = sealed_state_aad("123e4567-e89b-12d3-a456-426614174000", &[7u8; 32]).unwrap();
        assert_eq!(aad.len(), 68);
        assert!(sealed_state_aad("short", &[7u8; 32]).is_none());
        assert!(sealed_state_shape_ok(&[0u8; 24 + 64 + 16]));
        assert!(!sealed_state_shape_ok(&[0u8; 24 + 16]));
        assert!(!sealed_state_shape_ok(&[0u8; 24 + 513 + 16]));
        assert!(KsfParams::ROUT.meets_floor());
        assert!(!KsfParams {
            m_kib: 65_536,
            t: 3,
            p: 1
        }
        .meets_floor());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn ksf_floor_is_exact() {
        let m: u32 = kani::any();
        let t: u32 = kani::any();
        let p: u32 = kani::any();
        let params = KsfParams { m_kib: m, t, p };
        assert_eq!(params.meets_floor(), m >= 65_536 && t >= 4 && p == 1);
    }

    #[kani::proof]
    fn wire_lengths_are_exact() {
        for len in [95usize, 96, 97, 319, 320, 321] {
            let buf = alloc::vec![0u8; len];
            assert_eq!(OpaqueMessage::Ke2.accepts(&buf), len == 320);
            assert_eq!(OpaqueMessage::Ke1.accepts(&buf), len == 96);
        }
    }
}
