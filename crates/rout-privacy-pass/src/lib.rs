//! ROUT Privacy Pass seam (RFC 9576 architecture, RFC 9577 HTTP
//! scheme, RFC 9578 issuance): real issuer + verifier + redemption +
//! single-use replay burn for both token types, proven in CI.
//!
//! - Type `0x0001` privately verifiable: VOPRF over P-384/SHA-384
//!   (RFC 9497). Issuer and verifier share the private key, so this
//!   type only ever makes sense with an issuer ROUT does not also
//!   operate as origin (see `docs/security/privacy-pass-adr.md`).
//! - Type `0x0002` publicly verifiable: blind RSA-2048/SHA-384/PSS
//!   (RFC 9474). The origin verifier holds only the public key, so
//!   issuer and origin can be separate operators.
//!
//! Protocol cryptography comes from the `privacypass` crate (RFC 9578
//! client + server, KAT vectors upstream); this crate owns the ROUT
//! policy around it: the hard-off gate, host-bound zero-IP challenges,
//! challenge-digest binding at redemption, and the atomic
//! reserve/commit/release nonce burn that makes replay a
//! double-spend error instead of a second waiver.
//!
//! **Hard off.** [`PRIVACY_PASS_ENABLED`] is `false` and the default
//! [`Gate`] refuses issuance and redemption. The ADR revisit
//! conditions are not met: no independent European attester/issuer,
//! no blind-signing key custody at root-key standard, and upstream
//! states the implementation has not been independently audited.
//! [`Gate::ci_proof_only`] exists so CI can prove the mechanics with
//! throwaway keys; it must never be constructed by serving code.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use blind_rsa_signatures::reexports::rand::rng;
use blind_rsa_signatures::{Deterministic, KeyPair, Sha384, PSS};
use p384::NistP384;
use privacypass::auth::authenticate::TokenChallenge;
use privacypass::common::errors::RedeemTokenError;
use privacypass::common::private::PrivateCipherSuite;
use privacypass::common::store::PrivateKeyStore;
use privacypass::private_tokens::server::Server as VoprfServerSide;
use privacypass::private_tokens::{PrivateToken, TokenRequest as VoprfTokenRequest};
use privacypass::public_tokens::server::{
    IssuerKeyStore, IssuerServer, OriginKeyStore, OriginServer,
};
use privacypass::public_tokens::{
    public_key_to_truncated_token_key_id, PublicKey as BlindRsaPublicKey, PublicToken,
    TokenRequest as BlindRsaTokenRequest,
};
use privacypass::{Nonce, NonceStore, TokenType, TruncatedTokenKeyId, VoprfServer};

/// Hard off. Flipping this needs the ADR revisit conditions
/// (independent attester/issuer or OpenBao/HSM blind-signing custody
/// plus an audited implementation), not a flag day. Mirrors
/// `PRIVACY_PASS_ENABLED` in `src/lib/pow-wasm/privacy-pass-sketch.ts`.
pub const PRIVACY_PASS_ENABLED: bool = false;

/// Issuance/redemption gate. The default refuses everything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gate {
    enabled: bool,
}

impl Gate {
    /// The production gate: disabled while
    /// [`PRIVACY_PASS_ENABLED`] is `false`.
    #[must_use]
    pub const fn production() -> Self {
        Self {
            enabled: PRIVACY_PASS_ENABLED,
        }
    }

    /// CI-proof gate for throwaway-key protocol tests only. Serving
    /// code must use [`Gate::production`].
    #[must_use]
    pub const fn ci_proof_only() -> Self {
        Self { enabled: true }
    }

    fn check(self) -> Result<(), Error> {
        if self.enabled {
            Ok(())
        } else {
            Err(Error::Disabled)
        }
    }
}

/// Errors from the ROUT policy layer and the upstream protocol.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Gate is off (the production default).
    Disabled,
    /// Challenge host is not a plain DNS name (IP literals and
    /// address-derived bindings are refused: zero-IP).
    HostInvalid,
    /// Token was issued for a different challenge than the one being
    /// redeemed against. The nonce is not burned.
    ChallengeMismatch,
    /// Token nonce was already redeemed (replay / double spend).
    Replay,
    /// Upstream protocol failure (issuance, verification, keys).
    Protocol(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => write!(f, "privacy pass is disabled (ADR gate)"),
            Self::HostInvalid => write!(f, "challenge host is not a DNS name"),
            Self::ChallengeMismatch => write!(f, "token challenge digest mismatch"),
            Self::Replay => write!(f, "token already redeemed (replay)"),
            Self::Protocol(msg) => write!(f, "privacy pass protocol error: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

fn protocol<E: std::fmt::Debug>(err: E) -> Error {
    Error::Protocol(format!("{err:?}"))
}

fn redeem_error(err: RedeemTokenError) -> Error {
    match err {
        RedeemTokenError::DoubleSpending => Error::Replay,
        other => protocol(other),
    }
}

/// Build a host-bound, zero-IP `TokenChallenge` (RFC 9577): issuer
/// name and origin info are the exact host, no redemption context,
/// and IP literals are refused so no address-derived binding can
/// enter through this seam.
pub fn challenge(token_type: TokenType, host: &str) -> Result<TokenChallenge, Error> {
    let dns_name = host.len() >= 4
        && host.contains('.')
        && host
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
        && !host.starts_with(['-', '.'])
        && !host.ends_with(['-', '.'])
        && !host.contains("..")
        // Refuse IPv4 literals (all-numeric labels): zero-IP.
        && !host
            .split('.')
            .all(|label| !label.is_empty() && label.chars().all(|c| c.is_ascii_digit()));
    if !dns_name {
        return Err(Error::HostInvalid);
    }
    Ok(TokenChallenge::new(
        token_type,
        host,
        None,
        &[host.to_string()],
    ))
}

/// Atomic single-use nonce burn: absent -> reserved -> committed,
/// with reserved -> absent on verification failure so a forged token
/// cannot burn a victim nonce. Exactly one concurrent `reserve`
/// wins; a committed nonce can never be reserved again (replay).
/// Production storage must keep the same atomicity (one conditional
/// insert/update), never check-then-insert.
#[derive(Debug, Default)]
pub struct ReplayStore {
    states: Mutex<HashMap<Nonce, NonceState>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NonceState {
    Reserved,
    Committed,
}

impl ReplayStore {
    /// New empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of committed (burned) nonces.
    #[must_use]
    pub fn committed_count(&self) -> usize {
        self.states
            .lock()
            .expect("replay store lock")
            .values()
            .filter(|state| **state == NonceState::Committed)
            .count()
    }
}

#[async_trait]
impl NonceStore for ReplayStore {
    async fn reserve(&self, nonce: &Nonce) -> bool {
        let mut states = self.states.lock().expect("replay store lock");
        if states.contains_key(nonce) {
            false
        } else {
            states.insert(*nonce, NonceState::Reserved);
            true
        }
    }

    async fn commit(&self, nonce: &Nonce) {
        let mut states = self.states.lock().expect("replay store lock");
        if states.get(nonce) == Some(&NonceState::Reserved) {
            states.insert(*nonce, NonceState::Committed);
        }
    }

    async fn release(&self, nonce: &Nonce) {
        let mut states = self.states.lock().expect("replay store lock");
        if states.get(nonce) == Some(&NonceState::Reserved) {
            states.remove(nonce);
        }
    }
}

#[derive(Debug, Default)]
struct VoprfKeyStore {
    keys: Mutex<HashMap<TruncatedTokenKeyId, VoprfServer<NistP384>>>,
}

#[async_trait]
impl PrivateKeyStore for VoprfKeyStore {
    type CS = NistP384;

    async fn insert(
        &self,
        truncated_token_key_id: TruncatedTokenKeyId,
        server: VoprfServer<NistP384>,
    ) -> bool {
        let mut keys = self.keys.lock().expect("voprf key store lock");
        match keys.entry(truncated_token_key_id) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(server);
                true
            }
            std::collections::hash_map::Entry::Occupied(_) => false,
        }
    }

    async fn get(
        &self,
        truncated_token_key_id: &TruncatedTokenKeyId,
    ) -> Option<VoprfServer<NistP384>> {
        self.keys
            .lock()
            .expect("voprf key store lock")
            .get(truncated_token_key_id)
            .cloned()
    }

    async fn remove(&self, truncated_token_key_id: &TruncatedTokenKeyId) -> bool {
        self.keys
            .lock()
            .expect("voprf key store lock")
            .remove(truncated_token_key_id)
            .is_some()
    }
}

/// VOPRF (type `0x0001`) issuer + verifier. One operator holding
/// both sides is exactly what the ADR refuses for production; this
/// type exists to prove issuance/redemption/replay in CI and to slot
/// behind an independent issuer later.
#[derive(Debug)]
pub struct VoprfIssuer {
    gate: Gate,
    server: VoprfServerSide<NistP384>,
    keys: VoprfKeyStore,
    replay: ReplayStore,
    public_key: privacypass::common::private::PublicKey<NistP384>,
}

impl VoprfIssuer {
    /// Create an issuer with a fresh throwaway keypair. Refused
    /// while the gate is off, so no issuer key can exist by accident.
    pub async fn new(gate: Gate) -> Result<Self, Error> {
        gate.check()?;
        let server = VoprfServerSide::<NistP384>::new();
        let keys = VoprfKeyStore::default();
        let public_key = server.create_keypair(&keys).await.map_err(protocol)?;
        Ok(Self {
            gate,
            server,
            keys,
            replay: ReplayStore::new(),
            public_key,
        })
    }

    /// Issuer public key clients blind against.
    #[must_use]
    pub fn public_key(&self) -> privacypass::common::private::PublicKey<NistP384> {
        self.public_key
    }

    /// Token type for challenges against this issuer (`0x0001`).
    #[must_use]
    pub fn token_type() -> TokenType {
        NistP384::token_type()
    }

    /// Issue a token response for a blinded client request. The
    /// issuer learns neither the nonce nor the final token.
    pub async fn issue(
        &self,
        request: VoprfTokenRequest<NistP384>,
    ) -> Result<privacypass::private_tokens::TokenResponse<NistP384>, Error> {
        self.gate.check()?;
        self.server
            .issue_token_response(&self.keys, request)
            .await
            .map_err(protocol)
    }

    /// Redeem a token against the exact challenge it was issued
    /// for. Wrong challenge: refused before the nonce is touched.
    /// Replay: [`Error::Replay`]. Forged authenticator: protocol
    /// error and the nonce reservation is released, not burned.
    pub async fn redeem(
        &self,
        token: PrivateToken<NistP384>,
        expected_challenge: &TokenChallenge,
    ) -> Result<(), Error> {
        self.gate.check()?;
        if token.challenge_digest() != &expected_challenge.digest().map_err(protocol)? {
            return Err(Error::ChallengeMismatch);
        }
        self.server
            .redeem_token(&self.keys, &self.replay, token)
            .await
            .map_err(redeem_error)
    }

    /// Burned-nonce count (observability for tests/audits).
    #[must_use]
    pub fn burned_count(&self) -> usize {
        self.replay.committed_count()
    }
}

/// Client side of VOPRF issuance: blind a fresh token input for
/// `challenge` against the issuer public key.
pub fn voprf_request(
    public_key: privacypass::common::private::PublicKey<NistP384>,
    challenge: &TokenChallenge,
) -> Result<
    (
        VoprfTokenRequest<NistP384>,
        privacypass::private_tokens::TokenState<NistP384>,
    ),
    Error,
> {
    VoprfTokenRequest::new(public_key, challenge).map_err(protocol)
}

type BlindRsaKeyPair = KeyPair<Sha384, PSS, Deterministic>;

#[derive(Debug, Default)]
struct BlindRsaIssuerKeyStore {
    keys: Mutex<HashMap<TruncatedTokenKeyId, BlindRsaKeyPair>>,
}

#[async_trait]
impl IssuerKeyStore for BlindRsaIssuerKeyStore {
    async fn insert(
        &self,
        truncated_token_key_id: TruncatedTokenKeyId,
        key_pair: BlindRsaKeyPair,
    ) -> bool {
        let mut keys = self.keys.lock().expect("blind rsa issuer store lock");
        match keys.entry(truncated_token_key_id) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(key_pair);
                true
            }
            std::collections::hash_map::Entry::Occupied(_) => false,
        }
    }

    async fn get(&self, truncated_token_key_id: &TruncatedTokenKeyId) -> Option<BlindRsaKeyPair> {
        self.keys
            .lock()
            .expect("blind rsa issuer store lock")
            .get(truncated_token_key_id)
            .cloned()
    }

    async fn remove(&self, truncated_token_key_id: &TruncatedTokenKeyId) -> bool {
        self.keys
            .lock()
            .expect("blind rsa issuer store lock")
            .remove(truncated_token_key_id)
            .is_some()
    }
}

#[derive(Debug, Default)]
struct BlindRsaOriginKeyStore {
    keys: Mutex<HashMap<TruncatedTokenKeyId, Vec<BlindRsaPublicKey>>>,
}

#[async_trait]
impl OriginKeyStore for BlindRsaOriginKeyStore {
    async fn insert(
        &self,
        truncated_token_key_id: TruncatedTokenKeyId,
        public_key: BlindRsaPublicKey,
    ) {
        self.keys
            .lock()
            .expect("blind rsa origin store lock")
            .entry(truncated_token_key_id)
            .or_default()
            .push(public_key);
    }

    async fn get(&self, truncated_token_key_id: &TruncatedTokenKeyId) -> Vec<BlindRsaPublicKey> {
        self.keys
            .lock()
            .expect("blind rsa origin store lock")
            .get(truncated_token_key_id)
            .cloned()
            .unwrap_or_default()
    }

    async fn remove(&self, truncated_token_key_id: &TruncatedTokenKeyId) -> bool {
        self.keys
            .lock()
            .expect("blind rsa origin store lock")
            .remove(truncated_token_key_id)
            .is_some()
    }
}

/// Blind RSA (type `0x0002`) issuer. Holds the private key; the
/// origin verifier below never sees it.
#[derive(Debug)]
pub struct BlindRsaIssuer {
    gate: Gate,
    server: IssuerServer,
    keys: BlindRsaIssuerKeyStore,
    public_key: BlindRsaPublicKey,
}

impl BlindRsaIssuer {
    /// Create an issuer with a fresh throwaway RSA-2048 keypair.
    /// Refused while the gate is off.
    pub async fn new(gate: Gate) -> Result<Self, Error> {
        gate.check()?;
        let server = IssuerServer::new();
        let keys = BlindRsaIssuerKeyStore::default();
        let public_key = server
            .create_keypair(&mut rng(), &keys)
            .await
            .map_err(protocol)?;
        Ok(Self {
            gate,
            server,
            keys,
            public_key,
        })
    }

    /// Issuer public key: publish to clients and origin verifiers.
    #[must_use]
    pub fn public_key(&self) -> BlindRsaPublicKey {
        self.public_key.clone()
    }

    /// Blind-sign a client token request.
    pub async fn issue(
        &self,
        request: BlindRsaTokenRequest,
    ) -> Result<privacypass::public_tokens::TokenResponse, Error> {
        self.gate.check()?;
        self.server
            .issue_token_response(&self.keys, request)
            .await
            .map_err(protocol)
    }
}

/// Blind RSA origin verifier: public keys only, plus the replay
/// burn. This is the side ROUT could run while an independent
/// issuer holds the private key.
#[derive(Debug)]
pub struct BlindRsaVerifier {
    gate: Gate,
    server: OriginServer,
    keys: BlindRsaOriginKeyStore,
    replay: ReplayStore,
}

impl BlindRsaVerifier {
    /// New verifier trusting no issuer yet.
    #[must_use]
    pub fn new(gate: Gate) -> Self {
        Self {
            gate,
            server: OriginServer::new(),
            keys: BlindRsaOriginKeyStore::default(),
            replay: ReplayStore::new(),
        }
    }

    /// Trust an issuer public key for redemption.
    pub async fn trust_issuer(&self, public_key: BlindRsaPublicKey) -> Result<(), Error> {
        let truncated = public_key_to_truncated_token_key_id(&public_key).map_err(protocol)?;
        self.keys.insert(truncated, public_key).await;
        Ok(())
    }

    /// Redeem a token against the exact challenge it was issued
    /// for; same mismatch/replay/forgery semantics as
    /// [`VoprfIssuer::redeem`].
    pub async fn redeem(
        &self,
        token: PublicToken,
        expected_challenge: &TokenChallenge,
    ) -> Result<(), Error> {
        self.gate.check()?;
        if token.challenge_digest() != &expected_challenge.digest().map_err(protocol)? {
            return Err(Error::ChallengeMismatch);
        }
        self.server
            .redeem_token(&self.keys, &self.replay, token)
            .await
            .map_err(redeem_error)
    }

    /// Burned-nonce count (observability for tests/audits).
    #[must_use]
    pub fn burned_count(&self) -> usize {
        self.replay.committed_count()
    }
}

/// Client side of blind RSA issuance: blind a fresh token input
/// for `challenge` against the issuer public key.
pub fn blind_rsa_request(
    public_key: BlindRsaPublicKey,
    challenge: &TokenChallenge,
) -> Result<(BlindRsaTokenRequest, privacypass::public_tokens::TokenState), Error> {
    BlindRsaTokenRequest::new(&mut rng(), public_key, challenge).map_err(protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use privacypass::{Deserialize, Serialize};

    fn tamper_last_byte<T>(token: &T) -> Vec<u8>
    where
        T: Serialize,
    {
        let mut bytes = token.tls_serialize_detached().unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        bytes
    }

    #[test]
    fn production_gate_is_hard_off_and_challenge_is_zero_ip() {
        const { assert!(!PRIVACY_PASS_ENABLED) };
        assert_eq!(Gate::production().check(), Err(Error::Disabled));
        assert!(challenge(TokenType::Public, "rout.be").is_ok());
        for bad in [
            "127.0.0.1",
            "ROUT.BE",
            "-rout.be",
            "rout..be",
            "localhost",
            "",
        ] {
            assert_eq!(
                challenge(TokenType::Public, bad).err(),
                Some(Error::HostInvalid),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn voprf_issuance_redemption_replay_and_forgery() {
        // Issuer cannot even be constructed behind the production gate.
        assert_eq!(
            VoprfIssuer::new(Gate::production()).await.err(),
            Some(Error::Disabled)
        );

        let issuer = VoprfIssuer::new(Gate::ci_proof_only()).await.unwrap();
        let chal = challenge(VoprfIssuer::token_type(), "rout.be").unwrap();
        let other = challenge(VoprfIssuer::token_type(), "admin.rout.be").unwrap();

        let (request, state) = voprf_request(issuer.public_key(), &chal).unwrap();
        let token = issuer
            .issue(request)
            .await
            .unwrap()
            .issue_token(&state)
            .unwrap();
        assert_eq!(token.token_type(), TokenType::PrivateP384);
        assert_eq!(token.authenticator().len(), 48);
        assert_eq!(token.challenge_digest(), &chal.digest().unwrap());

        // Wrong challenge: refused, nonce not burned.
        assert_eq!(
            issuer.redeem(token.clone(), &other).await,
            Err(Error::ChallengeMismatch)
        );
        assert_eq!(issuer.burned_count(), 0);

        // Forged authenticator: refused, reservation released, so
        // the genuine token still redeems afterwards.
        let forged =
            PrivateToken::<NistP384>::tls_deserialize(&mut &tamper_last_byte(&token)[..]).unwrap();
        assert!(matches!(
            issuer.redeem(forged, &chal).await,
            Err(Error::Protocol(_))
        ));
        assert_eq!(issuer.burned_count(), 0);

        // Genuine redemption burns exactly once; replay is refused.
        issuer.redeem(token.clone(), &chal).await.unwrap();
        assert_eq!(issuer.burned_count(), 1);
        assert_eq!(issuer.redeem(token, &chal).await, Err(Error::Replay));
        assert_eq!(issuer.burned_count(), 1);
    }

    #[tokio::test]
    async fn blind_rsa_issuance_redemption_replay_and_forgery() {
        assert_eq!(
            BlindRsaIssuer::new(Gate::production()).await.err(),
            Some(Error::Disabled)
        );

        let issuer = BlindRsaIssuer::new(Gate::ci_proof_only()).await.unwrap();
        let verifier = BlindRsaVerifier::new(Gate::ci_proof_only());
        verifier.trust_issuer(issuer.public_key()).await.unwrap();
        let chal = challenge(TokenType::Public, "rout.be").unwrap();
        let other = challenge(TokenType::Public, "admin.rout.be").unwrap();

        let (request, state) = blind_rsa_request(issuer.public_key(), &chal).unwrap();
        let token = issuer
            .issue(request)
            .await
            .unwrap()
            .issue_token(&state)
            .unwrap();
        assert_eq!(token.token_type(), TokenType::Public);
        assert_eq!(token.authenticator().len(), 256);
        assert_eq!(token.challenge_digest(), &chal.digest().unwrap());

        assert_eq!(
            verifier.redeem(token.clone(), &other).await,
            Err(Error::ChallengeMismatch)
        );
        let forged = PublicToken::tls_deserialize(&mut &tamper_last_byte(&token)[..]).unwrap();
        assert!(matches!(
            verifier.redeem(forged, &chal).await,
            Err(Error::Protocol(_))
        ));
        assert_eq!(verifier.burned_count(), 0);

        verifier.redeem(token.clone(), &chal).await.unwrap();
        assert_eq!(verifier.burned_count(), 1);
        assert_eq!(verifier.redeem(token, &chal).await, Err(Error::Replay));

        // A verifier that never trusted this issuer refuses the
        // next genuine token (key separation is real, not assumed).
        let untrusting = BlindRsaVerifier::new(Gate::ci_proof_only());
        let (request, state) = blind_rsa_request(issuer.public_key(), &chal).unwrap();
        let token2 = issuer
            .issue(request)
            .await
            .unwrap()
            .issue_token(&state)
            .unwrap();
        assert!(matches!(
            untrusting.redeem(token2, &chal).await,
            Err(Error::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn replay_reserve_is_atomic_under_concurrency() {
        let store = std::sync::Arc::new(ReplayStore::new());
        let nonce: Nonce = [7u8; 32];
        let mut handles = Vec::new();
        for _ in 0..32 {
            let store = store.clone();
            handles.push(tokio::spawn(async move { store.reserve(&nonce).await }));
        }
        let mut wins = 0;
        for handle in handles {
            if handle.await.unwrap() {
                wins += 1;
            }
        }
        assert_eq!(wins, 1, "exactly one concurrent reserve may win");
        store.commit(&nonce).await;
        assert!(!store.reserve(&nonce).await, "committed nonce stays burned");
        // Release only frees a reservation, never a committed nonce.
        store.release(&nonce).await;
        assert!(!store.reserve(&nonce).await);
        assert_eq!(store.committed_count(), 1);
    }
}
