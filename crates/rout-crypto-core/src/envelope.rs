//! RVE1 envelope encryption, consolidated from
//! `src/lib/crypto-enclave/pqc-envelope.ts`: header layout, kind /
//! key-holder policy matrix, recipient key-id derivation, AAD
//! construction, bounds, and the seal/open state machine.
//!
//! The hybrid KEM (ML-KEM-1024 + X25519 KitchenSink) and
//! XChaCha20-Poly1305 sit behind the [`EnvelopePrimitive`] trait;
//! the production implementation is `primitives::Rve1Primitive`
//! (feature `primitives`, byte-compatible with the noble TS it
//! replaced). What this module guarantees
//! regardless of primitive: an envelope for a kind can only be
//! sealed to / opened by its owner-confirmed holder, the header and
//! context are bound as AAD, the recipient kid is checked
//! constant-time before decapsulation, every opening failure is the
//! same [`EnvelopeError::Invalid`] (no oracle), and shared secrets
//! zeroize on drop.

use alloc::vec::Vec;

use crate::hash::sha256_parts;
use crate::secret::SecretBytes;

/// Envelope magic.
pub const MAGIC: &[u8; 4] = b"RVE1";
/// Suite byte (1 = KitchenSink ML-KEM-1024+X25519, XChaCha20-Poly1305).
pub const SUITE: u8 = 1;
/// Recipient key-id length.
pub const KID_LEN: usize = 16;
/// Hybrid KEM ciphertext length (ML-KEM-1024 1568 || X25519 32).
pub const KEM_CT_LEN: usize = 1600;
/// AEAD nonce length.
pub const NONCE_LEN: usize = 24;
/// AEAD tag length.
pub const TAG_LEN: usize = 16;
/// Header length before the AEAD body (magic..nonce).
pub const HEADER_LEN: usize = 7 + KID_LEN + KEM_CT_LEN + NONCE_LEN; // 1647
/// Minimum envelope size (header + tag, empty plaintext).
pub const ENVELOPE_MIN_BYTES: usize = HEADER_LEN + TAG_LEN;
/// Maximum envelope size (same bound as db/0221).
pub const ENVELOPE_MAX_BYTES: usize = 65_536;
/// Maximum plaintext size.
pub const ENVELOPE_MAX_PLAINTEXT: usize = ENVELOPE_MAX_BYTES - ENVELOPE_MIN_BYTES;
/// Recipient public-key length (ML-KEM-1024 1568 || X25519 32).
pub const PUBLIC_KEY_BYTES: usize = 1600;
/// Recipient secret-key seed length.
pub const SECRET_KEY_BYTES: usize = 32;
/// Context string bound (bytes, UTF-8).
pub const CONTEXT_MAX_BYTES: usize = 1024;

const OFF_KID: usize = 7;
const OFF_KEM: usize = OFF_KID + KID_LEN;
const OFF_NONCE: usize = OFF_KEM + KEM_CT_LEN;

/// Who may hold the decryption key for an envelope kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyHolder {
    /// Server vault (Master-KEK custody).
    ServerVault,
    /// Member's own device (crypto worker).
    MemberDevice,
    /// A recovery shard's own factor.
    ShardFactor,
    /// Booking guest's link key.
    BookingGuest,
}

impl KeyHolder {
    /// Wire code (mirror of TS `HOLDER_CODE`).
    pub const fn code(self) -> u8 {
        match self {
            Self::ServerVault => 1,
            Self::MemberDevice => 2,
            Self::ShardFactor => 3,
            Self::BookingGuest => 4,
        }
    }

    /// Holder for a wire code, if known.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::ServerVault),
            2 => Some(Self::MemberDevice),
            3 => Some(Self::ShardFactor),
            4 => Some(Self::BookingGuest),
            _ => None,
        }
    }
}

/// Envelope kinds with their owner-confirmed holder. The mapping is
/// exhaustive by construction: there is no kind without a holder and
/// no way to seal/open as another holder through this API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeKind {
    /// Vault token, server vault.
    Vtk,
    /// Credential envelope, member device.
    Vcc,
    /// Recovery shard, shard factor.
    Mpc,
    /// Sealed device metadata, server vault.
    Sdm,
    /// Booking host copy, host device.
    Bkh,
    /// Booking guest copy, guest link key.
    Bkg,
    /// OPAQUE server setup, server vault.
    Opk,
    /// Passkey attestation metadata, server vault.
    Pak,
    /// Host ratchet state, host device.
    Hsk,
    /// Workspace key, manager device.
    Wsk,
    /// Workspace question, manager device.
    Wq,
    /// Workspace answer, visitor reply key.
    Wa,
}

impl EnvelopeKind {
    /// Wire code (mirror of TS `KIND_CODE`).
    pub const fn code(self) -> u8 {
        match self {
            Self::Vtk => 1,
            Self::Vcc => 2,
            Self::Mpc => 3,
            Self::Sdm => 4,
            Self::Bkh => 5,
            Self::Bkg => 6,
            Self::Opk => 7,
            Self::Pak => 8,
            Self::Hsk => 9,
            Self::Wsk => 10,
            Self::Wq => 11,
            Self::Wa => 12,
        }
    }

    /// Kind for a wire code, if known.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Vtk),
            2 => Some(Self::Vcc),
            3 => Some(Self::Mpc),
            4 => Some(Self::Sdm),
            5 => Some(Self::Bkh),
            6 => Some(Self::Bkg),
            7 => Some(Self::Opk),
            8 => Some(Self::Pak),
            9 => Some(Self::Hsk),
            10 => Some(Self::Wsk),
            11 => Some(Self::Wq),
            12 => Some(Self::Wa),
            _ => None,
        }
    }

    /// The only holder allowed to seal/open this kind (mirror of the
    /// TS `*_KIND_KEY_HOLDER` tables).
    pub const fn holder(self) -> KeyHolder {
        match self {
            Self::Vtk | Self::Sdm | Self::Opk | Self::Pak => KeyHolder::ServerVault,
            Self::Vcc | Self::Bkh | Self::Hsk | Self::Wsk | Self::Wq => KeyHolder::MemberDevice,
            Self::Mpc => KeyHolder::ShardFactor,
            Self::Bkg | Self::Wa => KeyHolder::BookingGuest,
        }
    }

    /// All kinds, for exhaustive policy checks.
    pub const ALL: [Self; 12] = [
        Self::Vtk,
        Self::Vcc,
        Self::Mpc,
        Self::Sdm,
        Self::Bkh,
        Self::Bkg,
        Self::Opk,
        Self::Pak,
        Self::Hsk,
        Self::Wsk,
        Self::Wq,
        Self::Wa,
    ];
}

/// Envelope failures. `Invalid` is the single opening-failure bucket
/// (tamper, wrong kind/holder/kid/context/key — no oracle about
/// which). Policy errors are programming errors on our side and stay
/// distinct, mirroring the TS split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Any opening failure / malformed envelope.
    Invalid,
    /// Holder not allowed for the kind (policy/programming error).
    HolderNotAllowed,
    /// Plaintext over the envelope bound.
    PlaintextTooLarge,
    /// Context empty or over 1024 bytes.
    ContextInvalid,
    /// Recipient public key malformed.
    PublicKeyInvalid,
}

/// Recipient key id: SHA-256(`rout.rve1.kid` || publicKey)[0..16)
/// (mirror of TS `keyId`).
pub fn key_id(public_key: &[u8]) -> [u8; KID_LEN] {
    let digest = sha256_parts(&[b"rout.rve1.kid", public_key]);
    let mut kid = [0u8; KID_LEN];
    kid.copy_from_slice(&digest[..KID_LEN]);
    kid
}

/// Parsed envelope header (borrowed views are copied out; the body
/// stays with the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// Envelope kind.
    pub kind: EnvelopeKind,
    /// Holder code as presented.
    pub holder: KeyHolder,
    /// Recipient key id.
    pub kid: [u8; KID_LEN],
}

/// Parse and structurally validate an envelope header: bounds,
/// magic, suite, known kind/holder codes. Policy (kind vs holder)
/// is checked by seal/open, not here, so diagnostics can read a
/// header without granting anything.
pub fn parse_header(envelope: &[u8]) -> Result<EnvelopeHeader, EnvelopeError> {
    if envelope.len() < ENVELOPE_MIN_BYTES || envelope.len() > ENVELOPE_MAX_BYTES {
        return Err(EnvelopeError::Invalid);
    }
    if !crate::ct_eq(&envelope[..4], MAGIC) || envelope[4] != SUITE {
        return Err(EnvelopeError::Invalid);
    }
    let kind = EnvelopeKind::from_code(envelope[5]).ok_or(EnvelopeError::Invalid)?;
    let holder = KeyHolder::from_code(envelope[6]).ok_or(EnvelopeError::Invalid)?;
    let mut kid = [0u8; KID_LEN];
    kid.copy_from_slice(&envelope[OFF_KID..OFF_KEM]);
    Ok(EnvelopeHeader { kind, holder, kid })
}

/// Recipient key id of an envelope, to pick the right key before
/// opening (mirror of TS `envelopeKeyId`).
pub fn envelope_key_id(envelope: &[u8]) -> Result<[u8; KID_LEN], EnvelopeError> {
    Ok(parse_header(envelope)?.kid)
}

/// AAD for the AEAD body: header || u16 BE context length || context
/// (mirror of TS `aad`). Binds kind, holder, kid, KEM ciphertext,
/// nonce and the owner/purpose context string.
pub fn envelope_aad(header: &[u8], context: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    if header.len() != HEADER_LEN || context.is_empty() || context.len() > CONTEXT_MAX_BYTES {
        return Err(EnvelopeError::ContextInvalid);
    }
    let mut aad = Vec::with_capacity(HEADER_LEN + 2 + context.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(&(context.len() as u16).to_be_bytes());
    aad.extend_from_slice(context);
    Ok(aad)
}

/// KEM+AEAD primitive seam. Production implementations must be the
/// RVE1 suite (KitchenSink ML-KEM-1024+X25519, XChaCha20-Poly1305);
/// test fakes must never ship. Shared secrets are [`SecretBytes`]
/// and zeroize on drop in this layer.
pub trait EnvelopePrimitive {
    /// Encapsulate to `recipient_public_key` with caller entropy
    /// (mlkem m 32 || x25519 ephemeral secret 32, noble msgCoder
    /// order): (KEM ciphertext, shared secret). `None` for a
    /// malformed / low-order public key. The core owns no RNG.
    fn encapsulate(
        &self,
        recipient_public_key: &[u8],
        entropy: &[u8; 64],
    ) -> Option<(Vec<u8>, SecretBytes)>;
    /// Decapsulate with the 32-byte secret seed. ML-KEM implicit
    /// rejection means this does not fail on tampered ciphertext;
    /// the AEAD tag check is what rejects it.
    fn decapsulate(&self, kem_ciphertext: &[u8], secret_key: &[u8]) -> SecretBytes;
    /// Public key for a secret seed (kid check on open).
    fn public_key_of(&self, secret_key: &[u8]) -> Vec<u8>;
    /// AEAD seal: body = ciphertext || 16-byte tag.
    fn aead_seal(
        &self,
        shared_secret: &[u8],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8>;
    /// AEAD open: `None` on any authentication failure.
    fn aead_open(
        &self,
        shared_secret: &[u8],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        body: &[u8],
    ) -> Option<Vec<u8>>;
}

/// Seal `plaintext` into an RVE1 envelope. The holder is derived
/// from the kind — there is no parameter to get it wrong. `nonce`
/// and `entropy` are caller entropy (fresh per envelope); the core
/// owns no RNG, exactly like token minting.
pub fn seal_envelope(
    primitive: &dyn EnvelopePrimitive,
    kind: EnvelopeKind,
    recipient_public_key: &[u8],
    plaintext: &[u8],
    context: &str,
    nonce: [u8; NONCE_LEN],
    entropy: &[u8; 64],
) -> Result<Vec<u8>, EnvelopeError> {
    if plaintext.len() > ENVELOPE_MAX_PLAINTEXT {
        return Err(EnvelopeError::PlaintextTooLarge);
    }
    if recipient_public_key.len() != PUBLIC_KEY_BYTES {
        return Err(EnvelopeError::PublicKeyInvalid);
    }
    if context.is_empty() || context.len() > CONTEXT_MAX_BYTES {
        return Err(EnvelopeError::ContextInvalid);
    }
    let (kem_ct, shared_secret) = primitive
        .encapsulate(recipient_public_key, entropy)
        .ok_or(EnvelopeError::PublicKeyInvalid)?;
    if kem_ct.len() != KEM_CT_LEN {
        return Err(EnvelopeError::PublicKeyInvalid);
    }
    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.push(SUITE);
    out.push(kind.code());
    out.push(kind.holder().code());
    out.extend_from_slice(&key_id(recipient_public_key));
    out.extend_from_slice(&kem_ct);
    out.extend_from_slice(&nonce);
    debug_assert_eq!(out.len(), HEADER_LEN);
    let aad = envelope_aad(&out, context.as_bytes())?;
    let body = primitive.aead_seal(shared_secret.expose(), &nonce, &aad, plaintext);
    if body.len() != plaintext.len() + TAG_LEN {
        return Err(EnvelopeError::Invalid);
    }
    out.extend_from_slice(&body);
    Ok(out)
}

/// Open an envelope as its kind's holder. `expected_kind` is what
/// the caller believes this blob is; a blob of any other kind, for
/// any other holder/kid/context, or tampered anywhere, fails with
/// the same [`EnvelopeError::Invalid`]. Plaintext is
/// [`SecretBytes`]; the caller wipes by dropping.
pub fn open_envelope(
    primitive: &dyn EnvelopePrimitive,
    envelope: &[u8],
    expected_kind: EnvelopeKind,
    secret_key: &[u8],
    context: &str,
) -> Result<SecretBytes, EnvelopeError> {
    if context.is_empty() || context.len() > CONTEXT_MAX_BYTES {
        return Err(EnvelopeError::ContextInvalid);
    }
    let header = parse_header(envelope)?;
    if header.kind != expected_kind || header.holder != expected_kind.holder() {
        return Err(EnvelopeError::Invalid);
    }
    if secret_key.len() != SECRET_KEY_BYTES {
        return Err(EnvelopeError::Invalid);
    }
    let public_key = primitive.public_key_of(secret_key);
    if public_key.len() != PUBLIC_KEY_BYTES || !crate::ct_eq(&header.kid, &key_id(&public_key)) {
        return Err(EnvelopeError::Invalid);
    }
    let shared_secret = primitive.decapsulate(&envelope[OFF_KEM..OFF_NONCE], secret_key);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&envelope[OFF_NONCE..HEADER_LEN]);
    let aad = envelope_aad(&envelope[..HEADER_LEN], context.as_bytes())
        .map_err(|_| EnvelopeError::Invalid)?;
    let plaintext = primitive
        .aead_open(
            shared_secret.expose(),
            &nonce,
            &aad,
            &envelope[HEADER_LEN..],
        )
        .ok_or(EnvelopeError::Invalid)?;
    Ok(SecretBytes::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Test-only primitive: XOR stream + tag byte. Proves the state
    /// machine/policy/AAD wiring, NOT confidentiality. Never ship.
    struct FakePrimitive;
    impl EnvelopePrimitive for FakePrimitive {
        fn encapsulate(&self, pk: &[u8], _entropy: &[u8; 64]) -> Option<(Vec<u8>, SecretBytes)> {
            if pk.iter().all(|&b| b == 0) {
                return None;
            }
            Some((vec![0x5Au8; KEM_CT_LEN], SecretBytes::new(vec![0x11u8; 32])))
        }
        fn decapsulate(&self, _ct: &[u8], _sk: &[u8]) -> SecretBytes {
            SecretBytes::new(vec![0x11u8; 32])
        }
        fn public_key_of(&self, _sk: &[u8]) -> Vec<u8> {
            vec![0x22u8; PUBLIC_KEY_BYTES]
        }
        fn aead_seal(&self, ss: &[u8], nonce: &[u8; NONCE_LEN], aad: &[u8], pt: &[u8]) -> Vec<u8> {
            let mut body: Vec<u8> = pt
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ ss[i % ss.len()] ^ nonce[i % NONCE_LEN])
                .collect();
            let tag = crate::hash::sha256_parts(&[ss, aad, &body]);
            body.extend_from_slice(&tag[..TAG_LEN]);
            body
        }
        fn aead_open(
            &self,
            ss: &[u8],
            nonce: &[u8; NONCE_LEN],
            aad: &[u8],
            body: &[u8],
        ) -> Option<Vec<u8>> {
            if body.len() < TAG_LEN {
                return None;
            }
            let (ct, tag) = body.split_at(body.len() - TAG_LEN);
            let expected = crate::hash::sha256_parts(&[ss, aad, ct]);
            if !crate::ct_eq(tag, &expected[..TAG_LEN]) {
                return None;
            }
            Some(
                ct.iter()
                    .enumerate()
                    .map(|(i, b)| b ^ ss[i % ss.len()] ^ nonce[i % NONCE_LEN])
                    .collect(),
            )
        }
    }

    #[test]
    fn holder_matrix_is_exhaustive_and_pinned() {
        let expected = [
            (EnvelopeKind::Vtk, KeyHolder::ServerVault),
            (EnvelopeKind::Vcc, KeyHolder::MemberDevice),
            (EnvelopeKind::Mpc, KeyHolder::ShardFactor),
            (EnvelopeKind::Sdm, KeyHolder::ServerVault),
            (EnvelopeKind::Bkh, KeyHolder::MemberDevice),
            (EnvelopeKind::Bkg, KeyHolder::BookingGuest),
            (EnvelopeKind::Opk, KeyHolder::ServerVault),
            (EnvelopeKind::Pak, KeyHolder::ServerVault),
            (EnvelopeKind::Hsk, KeyHolder::MemberDevice),
            (EnvelopeKind::Wsk, KeyHolder::MemberDevice),
            (EnvelopeKind::Wq, KeyHolder::MemberDevice),
            (EnvelopeKind::Wa, KeyHolder::BookingGuest),
        ];
        for (kind, holder) in expected {
            assert_eq!(kind.holder(), holder);
            assert_eq!(EnvelopeKind::from_code(kind.code()), Some(kind));
        }
        assert_eq!(HEADER_LEN, 1647);
        assert_eq!(ENVELOPE_MIN_BYTES, 1663);
    }

    #[test]
    fn seal_open_roundtrip_and_tamper_matrix() {
        let prim = FakePrimitive;
        let pk = vec![0x22u8; PUBLIC_KEY_BYTES];
        let sealed = seal_envelope(
            &prim,
            EnvelopeKind::Vcc,
            &pk,
            b"credential-secret",
            "rout.test|member-1|vcc",
            [3u8; NONCE_LEN],
            &[7u8; 64],
        )
        .unwrap();
        assert_eq!(&sealed[..4], b"RVE1");
        assert_eq!(envelope_key_id(&sealed).unwrap(), key_id(&pk));
        let opened = open_envelope(
            &prim,
            &sealed,
            EnvelopeKind::Vcc,
            &[9u8; SECRET_KEY_BYTES],
            "rout.test|member-1|vcc",
        )
        .unwrap();
        assert_eq!(opened.expose(), b"credential-secret");

        // Wrong kind, wrong context, tampered header/body/kid: one
        // indistinguishable error.
        assert_eq!(
            open_envelope(
                &prim,
                &sealed,
                EnvelopeKind::Vtk,
                &[9u8; 32],
                "rout.test|member-1|vcc"
            )
            .unwrap_err(),
            EnvelopeError::Invalid
        );
        assert_eq!(
            open_envelope(
                &prim,
                &sealed,
                EnvelopeKind::Vcc,
                &[9u8; 32],
                "rout.test|member-2|vcc"
            )
            .unwrap_err(),
            EnvelopeError::Invalid
        );
        for offset in [0usize, 4, 5, 6, 7, 100, HEADER_LEN, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[offset] ^= 1;
            assert_eq!(
                open_envelope(
                    &prim,
                    &tampered,
                    EnvelopeKind::Vcc,
                    &[9u8; 32],
                    "rout.test|member-1|vcc"
                )
                .unwrap_err(),
                EnvelopeError::Invalid,
                "offset {offset}"
            );
        }
        // Policy/bounds on seal.
        assert_eq!(
            seal_envelope(
                &prim,
                EnvelopeKind::Vcc,
                &pk[..100],
                b"x",
                "ctx",
                [0u8; 24],
                &[7u8; 64]
            )
            .unwrap_err(),
            EnvelopeError::PublicKeyInvalid
        );
        assert_eq!(
            seal_envelope(
                &prim,
                EnvelopeKind::Vcc,
                &pk,
                b"x",
                "",
                [0u8; 24],
                &[7u8; 64]
            )
            .unwrap_err(),
            EnvelopeError::ContextInvalid
        );
        assert_eq!(
            seal_envelope(
                &prim,
                EnvelopeKind::Vcc,
                &pk,
                &vec![0u8; ENVELOPE_MAX_PLAINTEXT + 1],
                "ctx",
                [0u8; 24],
                &[7u8; 64]
            )
            .unwrap_err(),
            EnvelopeError::PlaintextTooLarge
        );
    }

    #[test]
    fn kid_derivation_pinned() {
        // SHA-256("rout.rve1.kid" || 1600 x 0x22)[0..16), pinned in
        // the TS shared-vectors test against pqc-envelope keyId().
        assert_eq!(
            crate::hash::hex_encode(&key_id(&vec![0x22u8; PUBLIC_KEY_BYTES])),
            "37a8565a6234f3338908d64d419a9bdf"
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn holder_matrix_total_over_wire_codes() {
        let code: u8 = kani::any();
        if let Some(kind) = EnvelopeKind::from_code(code) {
            // Every known kind has exactly one holder and round-trips.
            assert_eq!(EnvelopeKind::from_code(kind.code()), Some(kind));
            assert_eq!(
                KeyHolder::from_code(kind.holder().code()),
                Some(kind.holder())
            );
        } else {
            assert!(code == 0 || code > 12);
        }
    }

    #[kani::proof]
    fn header_bounds_fail_closed() {
        for len in [0usize, 100, ENVELOPE_MIN_BYTES - 1] {
            let buf = alloc::vec![0u8; len];
            assert_eq!(parse_header(&buf).unwrap_err(), EnvelopeError::Invalid);
        }
    }
}
