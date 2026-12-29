//! GDPR double opt-in with signed, minimal-PII consent receipts.
//!
//! Data-minimisation rules enforced by construction:
//!
//! - The engine never stores a raw email address in a receipt. A subject
//!   is a peppered hash (`SubjectId`); the pepper lives outside this crate
//!   (host secret store), so a leaked receipt table is not a mailing list
//!   and cannot be dictionary-attacked without the pepper.
//! - No IP address, no user-agent, no fingerprint. The receipt proves
//!   *what* was consented to (consent-text hash), *for which list*,
//!   *when* (host-supplied timestamps), and the state transition — that
//!   is the GDPR accountability record, nothing more.
//! - Confirmation tokens are stored only as SHA-256 hashes, expire, and
//!   are single-use. The token itself travels in the confirmation mail.
//!
//! Receipts are signed over canonical bytes ([`ConsentReceipt::signing_bytes`]).
//! The envelope supports Ed25519 and ML-DSA-65 (FIPS 204) so the host can
//! run classical today and post-quantum later, or both, without changing
//! the receipt format. Actual signature generation/verification is
//! injected via [`Signer`]/[`Verifier`]: this crate validates envelope
//! shape (algorithm, key/signature lengths) and canonical bytes, and
//! never implements or fakes signature cryptography itself.

use crate::sha256::{ct_eq, hash_domain, sha256};

/// Signature algorithm of a receipt envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// Ed25519 (RFC 8032): 32-byte public key, 64-byte signature.
    Ed25519,
    /// ML-DSA-65 (FIPS 204): 1952-byte public key, 3309-byte signature.
    MlDsa65,
}

impl SignatureAlgorithm {
    /// Stable wire identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }

    /// Expected public-key length.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa65 => 1952,
        }
    }

    /// Expected signature length.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa65 => 3309,
        }
    }
}

/// Host-injected signature verification. Implementations must be real
/// (e.g. `ed25519-dalek`, `libcrux-ml-dsa` in the host binary); the
/// engine's job is canonical bytes + envelope validation.
pub trait Verifier {
    /// Verify `signature` over `message` under `public_key`/`algorithm`.
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// Host-injected signing.
pub trait Signer {
    /// Algorithm this signer produces.
    fn algorithm(&self) -> SignatureAlgorithm;
    /// Public key bytes.
    fn public_key(&self) -> &[u8];
    /// Sign `message`; `None` on failure (never a placeholder signature).
    fn sign(&self, message: &[u8]) -> Option<Vec<u8>>;
}

/// Pseudonymous subject identifier: peppered hash of the normalized
/// address. The only subject reference a receipt ever carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubjectId(pub [u8; 32]);

impl SubjectId {
    /// Derive from a host-held pepper (≥16 bytes recommended) and the
    /// address. Normalization: trim + ASCII-lowercase the whole address
    /// (the pragmatic mailbox rule; the local part is technically
    /// case-sensitive but every major provider treats it insensitively,
    /// and consent must match the address we mail).
    #[must_use]
    pub fn from_peppered(pepper: &[u8], email: &str) -> Self {
        let normalized = email.trim().to_ascii_lowercase();
        Self(hash_domain(
            "ROUT-POST-SUBJECT-v1",
            &[pepper, normalized.as_bytes()],
        ))
    }
}

/// Consent state machine states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentState {
    /// Signup received, confirmation mail sent, not yet confirmed.
    /// No edition may be sent to a subject in this state.
    Pending,
    /// Double opt-in completed. Editions may be sent.
    Confirmed,
    /// Unsubscribed (or consent withdrawn). Terminal for sending;
    /// re-subscription starts a fresh Pending cycle.
    Unsubscribed,
}

impl ConsentState {
    /// Stable wire identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Unsubscribed => "unsubscribed",
        }
    }
}

/// A signed consent receipt: the accountability record for one transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentReceipt {
    /// List identifier (opaque, host-chosen, e.g. `rout-post-weekly`).
    pub list_id: String,
    /// Pseudonymous subject.
    pub subject: SubjectId,
    /// State after this transition.
    pub state: ConsentState,
    /// SHA-256 of the exact consent text shown to the subject.
    pub consent_text_hash: [u8; 32],
    /// Unix seconds when the transition happened (host clock).
    pub issued_at: u64,
    /// Unix seconds after which a Pending receipt/token is void;
    /// `0` for Confirmed/Unsubscribed (no expiry).
    pub expires_at: u64,
}

impl ConsentReceipt {
    /// Canonical signing bytes: domain-separated, length-prefixed fields.
    /// Changing any field changes the bytes; field boundaries are
    /// unambiguous.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"ROUT-POST-CONSENT-v1\0");
        let fields: [&[u8]; 6] = [
            self.list_id.as_bytes(),
            &self.subject.0,
            self.state.id().as_bytes(),
            &self.consent_text_hash,
            &self.issued_at.to_be_bytes(),
            &self.expires_at.to_be_bytes(),
        ];
        for field in fields {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    /// Hash of the canonical bytes — the value that may additionally be
    /// appended to the transparency log as consent evidence.
    #[must_use]
    pub fn receipt_hash(&self) -> [u8; 32] {
        sha256(&self.signing_bytes())
    }
}

/// A receipt plus its signature envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedReceipt {
    /// The receipt.
    pub receipt: ConsentReceipt,
    /// Signature algorithm.
    pub algorithm: SignatureAlgorithm,
    /// Signer public key.
    pub public_key: Vec<u8>,
    /// Signature over `receipt.signing_bytes()`.
    pub signature: Vec<u8>,
}

/// Why a signed receipt was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptError {
    /// Public key length does not match the algorithm.
    BadPublicKeyLength,
    /// Signature length does not match the algorithm.
    BadSignatureLength,
    /// The injected verifier rejected the signature.
    SignatureInvalid,
    /// List id is empty or oversized.
    BadListId,
}

impl SignedReceipt {
    /// Sign a receipt with a host signer. Fails closed if the signer
    /// returns a malformed envelope.
    ///
    /// # Errors
    /// [`ReceiptError`] on bad list id or malformed signer output.
    pub fn sign(receipt: ConsentReceipt, signer: &dyn Signer) -> Result<Self, ReceiptError> {
        if receipt.list_id.is_empty() || receipt.list_id.len() > 128 {
            return Err(ReceiptError::BadListId);
        }
        let algorithm = signer.algorithm();
        let public_key = signer.public_key().to_vec();
        if public_key.len() != algorithm.public_key_len() {
            return Err(ReceiptError::BadPublicKeyLength);
        }
        let signature = signer
            .sign(&receipt.signing_bytes())
            .ok_or(ReceiptError::SignatureInvalid)?;
        if signature.len() != algorithm.signature_len() {
            return Err(ReceiptError::BadSignatureLength);
        }
        Ok(Self {
            receipt,
            algorithm,
            public_key,
            signature,
        })
    }

    /// Verify envelope shape and signature via the injected verifier.
    ///
    /// # Errors
    /// [`ReceiptError`] describing the first failed check.
    pub fn verify(&self, verifier: &dyn Verifier) -> Result<(), ReceiptError> {
        if self.receipt.list_id.is_empty() || self.receipt.list_id.len() > 128 {
            return Err(ReceiptError::BadListId);
        }
        if self.public_key.len() != self.algorithm.public_key_len() {
            return Err(ReceiptError::BadPublicKeyLength);
        }
        if self.signature.len() != self.algorithm.signature_len() {
            return Err(ReceiptError::BadSignatureLength);
        }
        if verifier.verify(
            self.algorithm,
            &self.public_key,
            &self.receipt.signing_bytes(),
            &self.signature,
        ) {
            Ok(())
        } else {
            Err(ReceiptError::SignatureInvalid)
        }
    }
}

/// Default confirmation-token lifetime: 48 hours.
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 48 * 3600;

/// A pending double opt-in. Stores only the token hash.
#[derive(Debug, Clone)]
pub struct PendingConsent {
    /// List identifier.
    pub list_id: String,
    /// Pseudonymous subject.
    pub subject: SubjectId,
    /// SHA-256 of the confirmation token sent by mail.
    token_hash: [u8; 32],
    /// SHA-256 of the consent text shown at signup.
    pub consent_text_hash: [u8; 32],
    /// Unix seconds of signup.
    pub created_at: u64,
    /// Unix seconds after which the token is void.
    pub expires_at: u64,
    /// Single-use flag.
    consumed: bool,
}

/// Why a confirmation attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmError {
    /// Token does not match (constant-time comparison).
    TokenMismatch,
    /// Token expired.
    Expired,
    /// Token already used (replay).
    AlreadyConsumed,
}

impl PendingConsent {
    /// Start a double opt-in. `token` is 32 bytes from the host CSPRNG;
    /// only its hash is retained. The caller mails the token (hex/base64)
    /// in the confirmation link.
    #[must_use]
    pub fn new(
        list_id: String,
        subject: SubjectId,
        token: &[u8; 32],
        consent_text: &str,
        now: u64,
        ttl_secs: u64,
    ) -> Self {
        Self {
            list_id,
            subject,
            token_hash: sha256(token),
            consent_text_hash: sha256(consent_text.as_bytes()),
            created_at: now,
            expires_at: now.saturating_add(ttl_secs),
            consumed: false,
        }
    }

    /// The Pending receipt to sign/store at signup time.
    #[must_use]
    pub fn pending_receipt(&self) -> ConsentReceipt {
        ConsentReceipt {
            list_id: self.list_id.clone(),
            subject: self.subject,
            state: ConsentState::Pending,
            consent_text_hash: self.consent_text_hash,
            issued_at: self.created_at,
            expires_at: self.expires_at,
        }
    }

    /// Attempt confirmation. On success returns the Confirmed receipt to
    /// sign/store; the token is consumed either way it succeeds, and a
    /// replayed token always fails.
    ///
    /// # Errors
    /// [`ConfirmError`] on mismatch, expiry, or replay.
    pub fn confirm(
        &mut self,
        presented_token: &[u8; 32],
        now: u64,
    ) -> Result<ConsentReceipt, ConfirmError> {
        if self.consumed {
            return Err(ConfirmError::AlreadyConsumed);
        }
        if now > self.expires_at {
            return Err(ConfirmError::Expired);
        }
        if !ct_eq(&sha256(presented_token), &self.token_hash) {
            return Err(ConfirmError::TokenMismatch);
        }
        self.consumed = true;
        Ok(ConsentReceipt {
            list_id: self.list_id.clone(),
            subject: self.subject,
            state: ConsentState::Confirmed,
            consent_text_hash: self.consent_text_hash,
            issued_at: now,
            expires_at: 0,
        })
    }

    /// Whether the token has been consumed.
    #[must_use]
    pub const fn is_consumed(&self) -> bool {
        self.consumed
    }
}

/// Build the Unsubscribed receipt for a subject (consent withdrawal must
/// be as easy as giving it — RFC 8058 one-click lands here).
#[must_use]
pub fn unsubscribe_receipt(
    list_id: String,
    subject: SubjectId,
    consent_text_hash: [u8; 32],
    now: u64,
) -> ConsentReceipt {
    ConsentReceipt {
        list_id,
        subject,
        state: ConsentState::Unsubscribed,
        consent_text_hash,
        issued_at: now,
        expires_at: 0,
    }
}
