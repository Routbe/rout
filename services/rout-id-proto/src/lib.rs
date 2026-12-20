//! rout-id-proto: prototype skeleton for the rout-id login broker
//! (ADR-15), built against the Track E protobuf contracts in
//! `contracts/rout-id/v1/`.
//!
//! What this is: contract types with fail-closed validation, a
//! hand-rolled protobuf wire codec for the contract messages
//! (unknown fields, wrong wire types, truncation and oversize all
//! rejected), a mockable [`CryptoProvider`] seam, an in-memory
//! broker state machine (single-use ceremonies, idempotency,
//! TOTP lockout, audience-bound capabilities, step-up, revoke),
//! minimal-JS server-rendered templates, and a declarative
//! Landlock/seccomp sandbox profile.
//!
//! What this is not: a production service. There is no HTTP
//! server, no database, no real WebAuthn/FedCM verification and no
//! applied sandbox. The only CryptoProvider implementation here is
//! a clearly named test double. Each of those is a later,
//! separately approved step; see README.md for the gate list.
//! Nothing in this crate is wired into production, and the
//! rpId/issuer stay `rout.be` until ADR-15's strangler gates pass.

#![forbid(unsafe_code)]

pub mod sandbox;
pub mod sha256;
pub mod templates;

use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Contract constants (contracts/rout-id/v1/rout_id.proto,
// admin_envelope.proto). Field numbers are pinned by a test that
// parses the .proto text, so contract and code cannot drift silently.
// ---------------------------------------------------------------------------

pub const RP_ID: &str = "rout.be";
pub const CHALLENGE_LEN: usize = 32;
pub const MAX_CHALLENGE_TTL_SECS: i64 = 300;
pub const MAX_CAPABILITY_TTL_SECS: i64 = 300;
pub const MAX_ADMIN_ENVELOPE_TTL_SECS: i64 = 120;
pub const MAX_ASSERTION_LEN: usize = 16 * 1024;
pub const MAX_MESSAGE_LEN: usize = 64 * 1024;
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
pub const SESSION_TTL_SECS: i64 = 7 * 24 * 60 * 60;
pub const TOTP_MAX_FAILURES: u32 = 5;
pub const TOTP_LOCKOUT_SECS: i64 = 15 * 60;
pub const EMAIL_CODE_MAX_ATTEMPTS: u32 = 5;

/// Audiences a capability may be bound to. Anything else fails closed.
pub const KNOWN_AUDIENCES: [&str; 2] = ["rout-web", "rout-admin"];
/// Scopes a capability may carry. Unknown scope = reject, never ignore.
pub const KNOWN_SCOPES: [&str; 4] = ["profile:read", "profile:write", "admin:read", "admin:write"];

/// Mirror of `rout.id.v1.AuthError`. Errors are enums, never free
/// text to the UI (contract rule).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum AuthError {
    Unspecified = 0,
    RateLimited = 1,
    InvalidProof = 2,
    Expired = 3,
    Replay = 4,
    StepUpRequired = 5,
    Disabled = 6,
}

impl AuthError {
    /// Unknown enum values fail closed; they are never coerced to a
    /// default that might be mistaken for success.
    pub fn from_i32(value: i32) -> Result<AuthError, AuthError> {
        match value {
            0 => Ok(AuthError::Unspecified),
            1 => Ok(AuthError::RateLimited),
            2 => Ok(AuthError::InvalidProof),
            3 => Ok(AuthError::Expired),
            4 => Ok(AuthError::Replay),
            5 => Ok(AuthError::StepUpRequired),
            6 => Ok(AuthError::Disabled),
            _ => Err(AuthError::InvalidProof),
        }
    }
}

/// Mirror of `rout.admin.v1.AdminAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum AdminAction {
    Unspecified = 0,
    BlockUser = 1,
    RotateSecret = 2,
    ChangeRole = 3,
    ReleaseDeploy = 4,
}

impl AdminAction {
    pub fn from_i32(value: i32) -> Result<AdminAction, AuthError> {
        match value {
            0 => Ok(AdminAction::Unspecified),
            1 => Ok(AdminAction::BlockUser),
            2 => Ok(AdminAction::RotateSecret),
            3 => Ok(AdminAction::ChangeRole),
            4 => Ok(AdminAction::ReleaseDeploy),
            _ => Err(AuthError::InvalidProof),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeremonyChallenge {
    pub challenge: Vec<u8>,
    pub expires_at_unix: i64,
    pub ceremony_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionGrant {
    pub subject_id: String,
    pub session_token: Vec<u8>,
    pub expires_at_unix: i64,
    pub error: AuthError,
}

impl SessionGrant {
    pub fn denied(error: AuthError) -> SessionGrant {
        SessionGrant {
            subject_id: String::new(),
            session_token: Vec::new(),
            expires_at_unix: 0,
            error,
        }
    }
    pub fn is_granted(&self) -> bool {
        self.error == AuthError::Unspecified && !self.session_token.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub token: Vec<u8>,
    pub expires_at_unix: i64,
    pub error: AuthError,
}

impl Capability {
    pub fn denied(error: AuthError) -> Capability {
        Capability {
            token: Vec::new(),
            expires_at_unix: 0,
            error,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminEnvelope {
    pub actor_subject_id: String,
    pub action: AdminAction,
    pub target_id: String,
    pub target_state_version: u64,
    pub nonce: Vec<u8>,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub canonical_text: String,
    pub key_id: String,
}

impl AdminEnvelope {
    /// Fail-closed validation per admin_envelope.proto: a bounded
    /// signing window, a full-size nonce, canonical text present,
    /// and a real action (Unspecified never authorizes anything).
    pub fn validate(&self, now_unix: i64) -> Result<(), AuthError> {
        if self.action == AdminAction::Unspecified
            || self.actor_subject_id.is_empty()
            || self.target_id.is_empty()
            || self.key_id.is_empty()
            || self.canonical_text.is_empty()
            || self.canonical_text.len() > 512
            || self.nonce.len() != CHALLENGE_LEN
        {
            return Err(AuthError::InvalidProof);
        }
        if self.expires_at_unix <= self.issued_at_unix
            || self.expires_at_unix - self.issued_at_unix > MAX_ADMIN_ENVELOPE_TTL_SECS
        {
            return Err(AuthError::InvalidProof);
        }
        if now_unix > self.expires_at_unix {
            return Err(AuthError::Expired);
        }
        if now_unix < self.issued_at_unix {
            return Err(AuthError::InvalidProof);
        }
        Ok(())
    }
}

pub fn validate_idempotency_key(key: &str) -> Result<(), AuthError> {
    if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err(AuthError::InvalidProof);
    }
    Ok(())
}

pub fn validate_code(code: &str) -> Result<(), AuthError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthError::InvalidProof);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Protobuf wire codec (proto3 subset used by the contract: varint and
// length-delimited). Hand-rolled for the skeleton so the parsing
// rules are explicit and fuzzable later: unknown field numbers,
// wrong wire types, truncated/overlong varints, duplicate singular
// fields and oversized messages all fail closed. When the real
// service lands, this is replaced by generated code from the .proto
// (buf/protoc gate in README) and these tests become its negative
// corpus.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum WireValue {
    Varint(u64),
    Bytes(Vec<u8>),
}

fn encode_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn encode_tag(out: &mut Vec<u8>, field: u32, wire_type: u64) {
    encode_varint(out, ((field as u64) << 3) | wire_type);
}

fn encode_bytes_field(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    encode_tag(out, field, 2);
    encode_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn encode_varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    encode_tag(out, field, 0);
    encode_varint(out, value);
}

fn decode_varint(input: &[u8], pos: &mut usize) -> Result<u64, AuthError> {
    let mut result: u64 = 0;
    for i in 0..10 {
        let byte = *input.get(*pos).ok_or(AuthError::InvalidProof)?;
        *pos += 1;
        if i == 9 && byte > 1 {
            // Overlong / overflowing varint for a 64-bit value.
            return Err(AuthError::InvalidProof);
        }
        result |= ((byte & 0x7f) as u64) << (i * 7);
        if byte & 0x80 == 0 {
            return Ok(result);
        }
    }
    Err(AuthError::InvalidProof)
}

fn parse_fields(input: &[u8]) -> Result<Vec<(u32, WireValue)>, AuthError> {
    if input.len() > MAX_MESSAGE_LEN {
        return Err(AuthError::InvalidProof);
    }
    let mut fields = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let tag = decode_varint(input, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire_type = tag & 0x7;
        if field == 0 {
            return Err(AuthError::InvalidProof);
        }
        let value = match wire_type {
            0 => WireValue::Varint(decode_varint(input, &mut pos)?),
            2 => {
                let len = decode_varint(input, &mut pos)? as usize;
                let end = pos.checked_add(len).ok_or(AuthError::InvalidProof)?;
                let bytes = input.get(pos..end).ok_or(AuthError::InvalidProof)?;
                pos = end;
                WireValue::Bytes(bytes.to_vec())
            }
            // Fixed32/64 and groups are not in the contract: reject.
            _ => return Err(AuthError::InvalidProof),
        };
        fields.push((field, value));
    }
    Ok(fields)
}

/// Extract singular fields by number, rejecting unknown numbers,
/// duplicates and wrong wire types.
struct FieldMap {
    fields: Vec<(u32, WireValue)>,
}

impl FieldMap {
    fn new(input: &[u8], allowed: &[u32]) -> Result<FieldMap, AuthError> {
        let fields = parse_fields(input)?;
        for (number, _) in &fields {
            if !allowed.contains(number) {
                return Err(AuthError::InvalidProof);
            }
        }
        Ok(FieldMap { fields })
    }
    fn take_bytes(&mut self, number: u32) -> Result<Option<Vec<u8>>, AuthError> {
        let mut found: Option<Vec<u8>> = None;
        for (n, v) in &self.fields {
            if *n == number {
                match v {
                    WireValue::Bytes(b) => {
                        if found.is_some() {
                            return Err(AuthError::InvalidProof);
                        }
                        found = Some(b.clone());
                    }
                    WireValue::Varint(_) => return Err(AuthError::InvalidProof),
                }
            }
        }
        Ok(found)
    }
    fn take_string(&mut self, number: u32) -> Result<Option<String>, AuthError> {
        match self.take_bytes(number)? {
            Some(bytes) => Ok(Some(
                String::from_utf8(bytes).map_err(|_| AuthError::InvalidProof)?,
            )),
            None => Ok(None),
        }
    }
    fn take_varint(&mut self, number: u32) -> Result<Option<u64>, AuthError> {
        let mut found: Option<u64> = None;
        for (n, v) in &self.fields {
            if *n == number {
                match v {
                    WireValue::Varint(x) => {
                        if found.is_some() {
                            return Err(AuthError::InvalidProof);
                        }
                        found = Some(*x);
                    }
                    WireValue::Bytes(_) => return Err(AuthError::InvalidProof),
                }
            }
        }
        Ok(found)
    }
    fn take_repeated_string(&mut self, number: u32) -> Result<Vec<String>, AuthError> {
        let mut out = Vec::new();
        for (n, v) in &self.fields {
            if *n == number {
                match v {
                    WireValue::Bytes(b) => {
                        out.push(String::from_utf8(b.clone()).map_err(|_| AuthError::InvalidProof)?)
                    }
                    WireValue::Varint(_) => return Err(AuthError::InvalidProof),
                }
            }
        }
        Ok(out)
    }
}

impl CeremonyChallenge {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_bytes_field(&mut out, 1, &self.challenge);
        encode_varint_field(&mut out, 2, self.expires_at_unix as u64);
        encode_bytes_field(&mut out, 3, self.ceremony_id.as_bytes());
        out
    }
    pub fn decode(input: &[u8]) -> Result<CeremonyChallenge, AuthError> {
        let mut map = FieldMap::new(input, &[1, 2, 3])?;
        Ok(CeremonyChallenge {
            challenge: map.take_bytes(1)?.ok_or(AuthError::InvalidProof)?,
            expires_at_unix: map.take_varint(2)?.ok_or(AuthError::InvalidProof)? as i64,
            ceremony_id: map.take_string(3)?.ok_or(AuthError::InvalidProof)?,
        })
    }
}

impl SessionGrant {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_bytes_field(&mut out, 1, self.subject_id.as_bytes());
        encode_bytes_field(&mut out, 2, &self.session_token);
        encode_varint_field(&mut out, 3, self.expires_at_unix as u64);
        encode_varint_field(&mut out, 4, self.error as u64);
        out
    }
    pub fn decode(input: &[u8]) -> Result<SessionGrant, AuthError> {
        let mut map = FieldMap::new(input, &[1, 2, 3, 4])?;
        Ok(SessionGrant {
            subject_id: map.take_string(1)?.unwrap_or_default(),
            session_token: map.take_bytes(2)?.unwrap_or_default(),
            expires_at_unix: map.take_varint(3)?.unwrap_or(0) as i64,
            error: AuthError::from_i32(map.take_varint(4)?.unwrap_or(0) as i32)?,
        })
    }
}

impl Capability {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_bytes_field(&mut out, 1, &self.token);
        encode_varint_field(&mut out, 2, self.expires_at_unix as u64);
        encode_varint_field(&mut out, 3, self.error as u64);
        out
    }
    pub fn decode(input: &[u8]) -> Result<Capability, AuthError> {
        let mut map = FieldMap::new(input, &[1, 2, 3])?;
        Ok(Capability {
            token: map.take_bytes(1)?.unwrap_or_default(),
            expires_at_unix: map.take_varint(2)?.unwrap_or(0) as i64,
            error: AuthError::from_i32(map.take_varint(3)?.unwrap_or(0) as i32)?,
        })
    }
}

impl AdminEnvelope {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_bytes_field(&mut out, 1, self.actor_subject_id.as_bytes());
        encode_varint_field(&mut out, 2, self.action as u64);
        encode_bytes_field(&mut out, 3, self.target_id.as_bytes());
        encode_varint_field(&mut out, 4, self.target_state_version);
        encode_bytes_field(&mut out, 5, &self.nonce);
        encode_varint_field(&mut out, 6, self.issued_at_unix as u64);
        encode_varint_field(&mut out, 7, self.expires_at_unix as u64);
        encode_bytes_field(&mut out, 8, self.canonical_text.as_bytes());
        encode_bytes_field(&mut out, 9, self.key_id.as_bytes());
        out
    }
    pub fn decode(input: &[u8]) -> Result<AdminEnvelope, AuthError> {
        let mut map = FieldMap::new(input, &[1, 2, 3, 4, 5, 6, 7, 8, 9])?;
        Ok(AdminEnvelope {
            actor_subject_id: map.take_string(1)?.ok_or(AuthError::InvalidProof)?,
            action: AdminAction::from_i32(
                map.take_varint(2)?.ok_or(AuthError::InvalidProof)? as i32
            )?,
            target_id: map.take_string(3)?.ok_or(AuthError::InvalidProof)?,
            target_state_version: map.take_varint(4)?.ok_or(AuthError::InvalidProof)?,
            nonce: map.take_bytes(5)?.ok_or(AuthError::InvalidProof)?,
            issued_at_unix: map.take_varint(6)?.ok_or(AuthError::InvalidProof)? as i64,
            expires_at_unix: map.take_varint(7)?.ok_or(AuthError::InvalidProof)? as i64,
            canonical_text: map.take_string(8)?.ok_or(AuthError::InvalidProof)?,
            key_id: map.take_string(9)?.ok_or(AuthError::InvalidProof)?,
        })
    }
    /// Deterministic bytes the admin key signs over:
    /// SHA-256(envelope) per admin_envelope.proto.
    pub fn signing_digest(&self) -> [u8; 32] {
        sha256::sha256(&self.encode())
    }
}

/// IssueCapabilityRequest (rout_id.proto): session_token=1,
/// audience=2, scopes=3 (repeated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueCapabilityRequest {
    pub session_token: Vec<u8>,
    pub audience: String,
    pub scopes: Vec<String>,
}

impl IssueCapabilityRequest {
    pub fn decode(input: &[u8]) -> Result<IssueCapabilityRequest, AuthError> {
        let mut map = FieldMap::new(input, &[1, 2, 3])?;
        Ok(IssueCapabilityRequest {
            session_token: map.take_bytes(1)?.ok_or(AuthError::InvalidProof)?,
            audience: map.take_string(2)?.ok_or(AuthError::InvalidProof)?,
            scopes: map.take_repeated_string(3)?,
        })
    }
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.session_token.is_empty()
            || !KNOWN_AUDIENCES.contains(&self.audience.as_str())
            || self.scopes.is_empty()
            || self.scopes.len() > KNOWN_SCOPES.len()
            || !self
                .scopes
                .iter()
                .all(|s| KNOWN_SCOPES.contains(&s.as_str()))
        {
            return Err(AuthError::InvalidProof);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CryptoProvider: the mockable seam for everything cryptographic.
// The broker never verifies a signature, hashes a code or draws
// randomness itself; it asks the provider, and any provider error
// maps to a denied enum, never to a grant and never to a panic.
// Production implementation (real WebAuthn verification, HSM/OpenBao
// backed keys, OS randomness) is a separate approved step.
// ---------------------------------------------------------------------------

pub trait CryptoProvider {
    /// Fill `out` with unpredictable bytes (challenges, nonces,
    /// session tokens). Err = fail closed.
    fn random_bytes(&mut self, out: &mut [u8]) -> Result<(), AuthError>;
    /// Verify a WebAuthn assertion over `challenge` for the
    /// credential bound to `subject_id`.
    fn verify_assertion(
        &mut self,
        subject_id: &str,
        challenge: &[u8],
        assertion: &[u8],
    ) -> Result<bool, AuthError>;
    /// Verify a hardware-key signature over an admin envelope digest.
    fn verify_admin_signature(
        &mut self,
        key_id: &str,
        digest: &[u8; 32],
        signature: &[u8],
    ) -> Result<bool, AuthError>;
    /// One-way digest of an email/TOTP code for at-rest comparison.
    fn hash_code(&mut self, subject_id: &str, code: &str) -> Result<[u8; 32], AuthError>;
    /// Verify a TOTP code for `subject_id` at `now_unix`.
    fn verify_totp(
        &mut self,
        subject_id: &str,
        code: &str,
        now_unix: i64,
    ) -> Result<bool, AuthError>;
}

/// TEST DOUBLE ONLY. Deterministic, keyless, and trivially forgeable
/// by anyone who has read this file: an assertion is valid iff it is
/// SHA-256(subject || challenge), a signature iff it is
/// SHA-256(key_id || digest), TOTP iff the code is the one the test
/// registered. It exists so broker logic (replay, expiry, lockout,
/// idempotency) can be proven without real credentials. It must
/// never be reachable from a production binary; the name says so and
/// the README gates it.
#[derive(Debug, Default)]
pub struct TestOnlyCryptoProvider {
    counter: u64,
    totp_codes: BTreeMap<String, String>,
    pub fail_random: bool,
    pub fail_verify: bool,
}

impl TestOnlyCryptoProvider {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register_totp(&mut self, subject_id: &str, code: &str) {
        self.totp_codes
            .insert(subject_id.to_string(), code.to_string());
    }
    pub fn make_assertion(subject_id: &str, challenge: &[u8]) -> Vec<u8> {
        let mut buf = subject_id.as_bytes().to_vec();
        buf.extend_from_slice(challenge);
        sha256::sha256(&buf).to_vec()
    }
    pub fn make_admin_signature(key_id: &str, digest: &[u8; 32]) -> Vec<u8> {
        let mut buf = key_id.as_bytes().to_vec();
        buf.extend_from_slice(digest);
        sha256::sha256(&buf).to_vec()
    }
}

impl CryptoProvider for TestOnlyCryptoProvider {
    fn random_bytes(&mut self, out: &mut [u8]) -> Result<(), AuthError> {
        if self.fail_random {
            return Err(AuthError::Disabled);
        }
        for chunk in out.chunks_mut(32) {
            self.counter += 1;
            let digest = sha256::sha256(&self.counter.to_be_bytes());
            chunk.copy_from_slice(&digest[..chunk.len()]);
        }
        Ok(())
    }
    fn verify_assertion(
        &mut self,
        subject_id: &str,
        challenge: &[u8],
        assertion: &[u8],
    ) -> Result<bool, AuthError> {
        if self.fail_verify {
            return Err(AuthError::Disabled);
        }
        Ok(assertion == Self::make_assertion(subject_id, challenge).as_slice())
    }
    fn verify_admin_signature(
        &mut self,
        key_id: &str,
        digest: &[u8; 32],
        signature: &[u8],
    ) -> Result<bool, AuthError> {
        if self.fail_verify {
            return Err(AuthError::Disabled);
        }
        Ok(signature == Self::make_admin_signature(key_id, digest).as_slice())
    }
    fn hash_code(&mut self, subject_id: &str, code: &str) -> Result<[u8; 32], AuthError> {
        let mut buf = subject_id.as_bytes().to_vec();
        buf.push(0);
        buf.extend_from_slice(code.as_bytes());
        Ok(sha256::sha256(&buf))
    }
    fn verify_totp(
        &mut self,
        subject_id: &str,
        code: &str,
        _now_unix: i64,
    ) -> Result<bool, AuthError> {
        if self.fail_verify {
            return Err(AuthError::Disabled);
        }
        Ok(self.totp_codes.get(subject_id).map(String::as_str) == Some(code))
    }
}

// ---------------------------------------------------------------------------
// Broker state machine (in-memory skeleton). Time is an explicit
// `now_unix` parameter on every call: no ambient clock, so the DST
// harness in tools/dst-sim can drive this machine deterministically
// once the seams are wired. Lockout state lives here and only here
// (contract rule); there is no source-address input anywhere.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Ceremony {
    challenge: Vec<u8>,
    expires_at_unix: i64,
    subject_id: String,
    email_code_hash: Option<[u8; 32]>,
    attempts: u32,
    consumed: bool,
}

#[derive(Debug, Clone)]
struct Session {
    subject_id: String,
    expires_at_unix: i64,
    revoked: bool,
}

#[derive(Debug, Clone, Default)]
struct TotpState {
    consecutive_failures: u32,
    locked_until_unix: i64,
}

pub struct Broker<C: CryptoProvider> {
    crypto: C,
    ceremonies: BTreeMap<String, Ceremony>,
    sessions: BTreeMap<Vec<u8>, Session>,
    idempotency: BTreeMap<String, (Vec<u8>, SessionGrant)>,
    totp: BTreeMap<String, TotpState>,
    used_admin_nonces: BTreeMap<Vec<u8>, i64>,
    ceremony_counter: u64,
}

impl<C: CryptoProvider> Broker<C> {
    pub fn new(crypto: C) -> Self {
        Broker {
            crypto,
            ceremonies: BTreeMap::new(),
            sessions: BTreeMap::new(),
            idempotency: BTreeMap::new(),
            totp: BTreeMap::new(),
            used_admin_nonces: BTreeMap::new(),
            ceremony_counter: 0,
        }
    }

    pub fn crypto_mut(&mut self) -> &mut C {
        &mut self.crypto
    }

    fn begin_ceremony(
        &mut self,
        subject_id: &str,
        now_unix: i64,
        email_code_hash: Option<[u8; 32]>,
    ) -> Result<CeremonyChallenge, AuthError> {
        let mut challenge = vec![0u8; CHALLENGE_LEN];
        self.crypto.random_bytes(&mut challenge)?;
        self.ceremony_counter += 1;
        let ceremony_id = format!("ceremony-{}", self.ceremony_counter);
        let expires_at_unix = now_unix + MAX_CHALLENGE_TTL_SECS;
        self.ceremonies.insert(
            ceremony_id.clone(),
            Ceremony {
                challenge: challenge.clone(),
                expires_at_unix,
                subject_id: subject_id.to_string(),
                email_code_hash,
                attempts: 0,
                consumed: false,
            },
        );
        Ok(CeremonyChallenge {
            challenge,
            expires_at_unix,
            ceremony_id,
        })
    }

    /// BeginPasskeyLogin: rp_id must be exactly `rout.be`.
    pub fn begin_passkey_login(
        &mut self,
        rp_id: &str,
        subject_id: &str,
        now_unix: i64,
    ) -> Result<CeremonyChallenge, AuthError> {
        if rp_id != RP_ID || subject_id.is_empty() {
            return Err(AuthError::InvalidProof);
        }
        self.begin_ceremony(subject_id, now_unix, None)
    }

    /// BeginEmailCode: the caller supplies the code out-of-band
    /// (mail delivery is not this skeleton's job); only its hash is
    /// kept, bound to the ceremony.
    pub fn begin_email_code(
        &mut self,
        subject_id: &str,
        code: &str,
        now_unix: i64,
    ) -> Result<CeremonyChallenge, AuthError> {
        if subject_id.is_empty() {
            return Err(AuthError::InvalidProof);
        }
        validate_code(code)?;
        let hash = self.crypto.hash_code(subject_id, code)?;
        self.begin_ceremony(subject_id, now_unix, Some(hash))
    }

    fn take_ceremony(&mut self, ceremony_id: &str, now_unix: i64) -> Result<Ceremony, AuthError> {
        let ceremony = self
            .ceremonies
            .get_mut(ceremony_id)
            .ok_or(AuthError::InvalidProof)?;
        if ceremony.consumed {
            return Err(AuthError::Replay);
        }
        if now_unix > ceremony.expires_at_unix {
            ceremony.consumed = true;
            return Err(AuthError::Expired);
        }
        Ok(ceremony.clone())
    }

    fn grant_session(&mut self, subject_id: &str, now_unix: i64) -> SessionGrant {
        let mut token = vec![0u8; 32];
        if self.crypto.random_bytes(&mut token).is_err() {
            return SessionGrant::denied(AuthError::Disabled);
        }
        let expires_at_unix = now_unix + SESSION_TTL_SECS;
        self.sessions.insert(
            token.clone(),
            Session {
                subject_id: subject_id.to_string(),
                expires_at_unix,
                revoked: false,
            },
        );
        SessionGrant {
            subject_id: subject_id.to_string(),
            session_token: token,
            expires_at_unix,
            error: AuthError::Unspecified,
        }
    }

    fn idempotent_replay(
        &self,
        key: &str,
        fingerprint: &[u8],
    ) -> Option<Result<SessionGrant, AuthError>> {
        self.idempotency.get(key).map(|(stored, grant)| {
            if stored == fingerprint {
                Ok(grant.clone())
            } else {
                // Same key, different payload: never guess.
                Err(AuthError::InvalidProof)
            }
        })
    }

    /// FinishPasskeyLogin: single-use ceremony, size-capped
    /// assertion, idempotency key required.
    pub fn finish_passkey_login(
        &mut self,
        ceremony_id: &str,
        assertion: &[u8],
        idempotency_key: &str,
        now_unix: i64,
    ) -> SessionGrant {
        if validate_idempotency_key(idempotency_key).is_err()
            || assertion.is_empty()
            || assertion.len() > MAX_ASSERTION_LEN
        {
            return SessionGrant::denied(AuthError::InvalidProof);
        }
        let mut fingerprint = ceremony_id.as_bytes().to_vec();
        fingerprint.extend_from_slice(&sha256::sha256(assertion));
        if let Some(replay) = self.idempotent_replay(idempotency_key, &fingerprint) {
            return replay.unwrap_or_else(SessionGrant::denied);
        }
        let ceremony = match self.take_ceremony(ceremony_id, now_unix) {
            Ok(c) => c,
            Err(e) => return SessionGrant::denied(e),
        };
        let verified = self
            .crypto
            .verify_assertion(&ceremony.subject_id, &ceremony.challenge, assertion)
            .unwrap_or(false);
        // Consume on any finish attempt, success or failure: a
        // ceremony is a single guess, not an oracle.
        if let Some(stored) = self.ceremonies.get_mut(ceremony_id) {
            stored.consumed = true;
        }
        if !verified {
            return SessionGrant::denied(AuthError::InvalidProof);
        }
        let grant = self.grant_session(&ceremony.subject_id, now_unix);
        if grant.is_granted() {
            self.idempotency
                .insert(idempotency_key.to_string(), (fingerprint, grant.clone()));
        }
        grant
    }

    /// FinishEmailCode: attempt-capped, single-use on success.
    pub fn finish_email_code(
        &mut self,
        ceremony_id: &str,
        code: &str,
        idempotency_key: &str,
        now_unix: i64,
    ) -> SessionGrant {
        if validate_idempotency_key(idempotency_key).is_err() || validate_code(code).is_err() {
            return SessionGrant::denied(AuthError::InvalidProof);
        }
        let ceremony = match self.take_ceremony(ceremony_id, now_unix) {
            Ok(c) => c,
            Err(e) => return SessionGrant::denied(e),
        };
        let expected = match ceremony.email_code_hash {
            Some(h) => h,
            None => return SessionGrant::denied(AuthError::InvalidProof),
        };
        let attempts = {
            let stored = match self.ceremonies.get_mut(ceremony_id) {
                Some(s) => s,
                None => return SessionGrant::denied(AuthError::InvalidProof),
            };
            stored.attempts += 1;
            if stored.attempts > EMAIL_CODE_MAX_ATTEMPTS {
                stored.consumed = true;
            }
            stored.attempts
        };
        if attempts > EMAIL_CODE_MAX_ATTEMPTS {
            return SessionGrant::denied(AuthError::RateLimited);
        }
        let actual = match self.crypto.hash_code(&ceremony.subject_id, code) {
            Ok(h) => h,
            Err(e) => return SessionGrant::denied(e),
        };
        if actual != expected {
            return SessionGrant::denied(AuthError::InvalidProof);
        }
        if let Some(stored) = self.ceremonies.get_mut(ceremony_id) {
            stored.consumed = true;
        }
        self.grant_session(&ceremony.subject_id, now_unix)
    }

    /// VerifyTotp with hard lockout in the broker. A correct code
    /// during lockout is denied; lockout is per subject only.
    pub fn verify_totp(
        &mut self,
        subject_id: &str,
        code: &str,
        idempotency_key: &str,
        now_unix: i64,
    ) -> SessionGrant {
        if validate_idempotency_key(idempotency_key).is_err()
            || validate_code(code).is_err()
            || subject_id.is_empty()
        {
            return SessionGrant::denied(AuthError::InvalidProof);
        }
        {
            let state = self.totp.entry(subject_id.to_string()).or_default();
            if now_unix < state.locked_until_unix {
                return SessionGrant::denied(AuthError::RateLimited);
            }
            if state.locked_until_unix != 0 {
                state.locked_until_unix = 0;
                state.consecutive_failures = 0;
            }
        }
        let verified = self
            .crypto
            .verify_totp(subject_id, code, now_unix)
            .unwrap_or(false);
        if verified {
            if let Some(state) = self.totp.get_mut(subject_id) {
                state.consecutive_failures = 0;
            }
            return self.grant_session(subject_id, now_unix);
        }
        let state = self.totp.entry(subject_id.to_string()).or_default();
        state.consecutive_failures += 1;
        if state.consecutive_failures >= TOTP_MAX_FAILURES {
            state.locked_until_unix = now_unix + TOTP_LOCKOUT_SECS;
            return SessionGrant::denied(AuthError::RateLimited);
        }
        SessionGrant::denied(AuthError::InvalidProof)
    }

    fn live_session(&self, token: &[u8], now_unix: i64) -> Result<String, AuthError> {
        let session = self.sessions.get(token).ok_or(AuthError::InvalidProof)?;
        if session.revoked {
            return Err(AuthError::InvalidProof);
        }
        if now_unix > session.expires_at_unix {
            return Err(AuthError::Expired);
        }
        Ok(session.subject_id.clone())
    }

    /// IssueCapability: audience- and scope-validated, TTL capped.
    pub fn issue_capability(
        &mut self,
        request: &IssueCapabilityRequest,
        now_unix: i64,
    ) -> Capability {
        if request.validate().is_err() {
            return Capability::denied(AuthError::InvalidProof);
        }
        if let Err(e) = self.live_session(&request.session_token, now_unix) {
            return Capability::denied(e);
        }
        let mut token = vec![0u8; 32];
        if self.crypto.random_bytes(&mut token).is_err() {
            return Capability::denied(AuthError::Disabled);
        }
        Capability {
            token,
            expires_at_unix: now_unix + MAX_CAPABILITY_TTL_SECS,
            error: AuthError::Unspecified,
        }
    }

    /// StepUp: fresh passkey proof over a broker-issued challenge
    /// bound to the canonical action label. Without a valid fresh
    /// assertion the answer is StepUpRequired, never a capability.
    pub fn step_up(
        &mut self,
        session_token: &[u8],
        action_label: &str,
        challenge: &[u8],
        assertion: &[u8],
        now_unix: i64,
    ) -> Capability {
        if action_label.is_empty()
            || action_label.len() > 256
            || challenge.len() != CHALLENGE_LEN
            || assertion.is_empty()
            || assertion.len() > MAX_ASSERTION_LEN
        {
            return Capability::denied(AuthError::StepUpRequired);
        }
        let subject_id = match self.live_session(session_token, now_unix) {
            Ok(s) => s,
            Err(e) => return Capability::denied(e),
        };
        // Bind the proof to the action: the verified challenge is
        // SHA-256(challenge || action_label), so an assertion for
        // one action cannot be replayed for another.
        let mut bound = challenge.to_vec();
        bound.extend_from_slice(action_label.as_bytes());
        let bound_challenge = sha256::sha256(&bound);
        let verified = self
            .crypto
            .verify_assertion(&subject_id, &bound_challenge, assertion)
            .unwrap_or(false);
        if !verified {
            return Capability::denied(AuthError::StepUpRequired);
        }
        let mut token = vec![0u8; 32];
        if self.crypto.random_bytes(&mut token).is_err() {
            return Capability::denied(AuthError::Disabled);
        }
        Capability {
            token,
            expires_at_unix: now_unix + MAX_CAPABILITY_TTL_SECS,
            error: AuthError::Unspecified,
        }
    }

    /// RevokeSession: idempotent; unknown tokens report false.
    pub fn revoke_session(&mut self, session_token: &[u8]) -> bool {
        match self.sessions.get_mut(session_token) {
            Some(session) if !session.revoked => {
                session.revoked = true;
                true
            }
            _ => false,
        }
    }

    /// Verify a signed admin envelope: validation, single-use
    /// nonce, hardware-key signature over the envelope digest.
    /// Verification and nonce consumption are one step here; the
    /// real service must make them atomic with the audit append
    /// (admin_envelope.proto), which needs the database.
    pub fn verify_admin_envelope(
        &mut self,
        envelope: &AdminEnvelope,
        signature: &[u8],
        now_unix: i64,
    ) -> Result<(), AuthError> {
        envelope.validate(now_unix)?;
        if self.used_admin_nonces.contains_key(&envelope.nonce) {
            return Err(AuthError::Replay);
        }
        let digest = envelope.signing_digest();
        let verified = self
            .crypto
            .verify_admin_signature(&envelope.key_id, &digest, signature)
            .unwrap_or(false);
        if !verified {
            return Err(AuthError::InvalidProof);
        }
        self.used_admin_nonces
            .insert(envelope.nonce.clone(), envelope.expires_at_unix);
        Ok(())
    }
}
