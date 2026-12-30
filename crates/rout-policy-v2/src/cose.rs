//! WebAuthn/Passkey COSE_Key envelope parsing. ROUT / Delplanche.
//!
//! Bounded, zero-allocation CBOR subset parser for a COSE_Key map
//! (RFC 9052 §7 / WebAuthn attested credential data): definite lengths
//! only, no indefinite items, no duplicate labels, no trailing bytes,
//! integer labels only, byte-string key material only. Allowlisted
//! algorithms (no downgrade to e.g. RS256/-257 or none):
//!   -8   EdDSA (Ed25519), kty=1 (OKP), crv=6, x=32
//!   -7   ES256 (P-256),   kty=2 (EC2), crv=1, x=32, y=32
//!   -49  ML-DSA-65,       kty=7 (AKP), x=1952  [EXPERIMENTAL: COSE
//!        ML-DSA algorithm identifiers are draft-stage; the value is
//!        pinned here so a future registration change is a deliberate,
//!        reviewed constant change, never a silent reinterpretation]

use crate::policy::PolicyError;

pub const COSE_ALG_EDDSA: i32 = -8;
pub const COSE_ALG_ES256: i32 = -7;
pub const COSE_ALG_ML_DSA_65_EXPERIMENTAL: i32 = -49;
pub const MAX_COSE_KEY_BYTES: usize = 4096;

pub fn cose_alg_allowed(alg: i32) -> bool {
    alg == COSE_ALG_EDDSA || alg == COSE_ALG_ES256 || alg == COSE_ALG_ML_DSA_65_EXPERIMENTAL
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseKey<'a> {
    pub kty: i32,
    pub alg: i32,
    pub crv: Option<i32>,
    pub x: &'a [u8],
    pub y: Option<&'a [u8]>,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, PolicyError> {
        let b = *self.buf.get(self.pos).ok_or(PolicyError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }
    /// CBOR head: returns (major type, argument). Indefinite (31) and
    /// reserved additional info (28..=30) are rejected.
    fn head(&mut self) -> Result<(u8, u64), PolicyError> {
        let b = self.byte()?;
        let major = b >> 5;
        let ai = b & 0x1f;
        let arg = match ai {
            0..=23 => ai as u64,
            24 => self.byte()? as u64,
            25 => {
                let hi = self.byte()? as u64;
                let lo = self.byte()? as u64;
                (hi << 8) | lo
            }
            26 => {
                let mut v = 0u64;
                for _ in 0..4 {
                    v = (v << 8) | self.byte()? as u64;
                }
                v
            }
            // 27 (u64) not needed for COSE_Key labels/lengths; reject to
            // keep the accepted grammar minimal and canonical.
            _ => return Err(PolicyError::CoseEnvelopeMismatch),
        };
        // Canonical shortest-form: values that fit a smaller head must use it.
        let minimal = match ai {
            24 => arg >= 24,
            25 => arg > 0xff,
            26 => arg > 0xffff,
            _ => true,
        };
        if !minimal {
            return Err(PolicyError::CoseEnvelopeMismatch);
        }
        Ok((major, arg))
    }
    fn int(&mut self) -> Result<i32, PolicyError> {
        let (major, arg) = self.head()?;
        let v = match major {
            0 => arg as i64,
            1 => -1 - arg as i64,
            _ => return Err(PolicyError::CoseEnvelopeMismatch),
        };
        i32::try_from(v).map_err(|_| PolicyError::CoseEnvelopeMismatch)
    }
    fn bytes(&mut self) -> Result<&'a [u8], PolicyError> {
        let (major, len) = self.head()?;
        if major != 2 {
            return Err(PolicyError::CoseEnvelopeMismatch);
        }
        let len = usize::try_from(len).map_err(|_| PolicyError::TooLarge)?;
        let end = self.pos.checked_add(len).ok_or(PolicyError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(PolicyError::Truncated)?;
        self.pos = end;
        Ok(s)
    }
}

/// Parse and validate a COSE_Key envelope. Labels: 1=kty, 3=alg, -1=crv,
/// -2=x, -3=y. Unknown labels are rejected (fail-closed: an envelope we
/// do not fully understand is not bound into policy).
pub fn parse_cose_key(buf: &[u8]) -> Result<CoseKey<'_>, PolicyError> {
    if buf.len() > MAX_COSE_KEY_BYTES {
        return Err(PolicyError::TooLarge);
    }
    let mut r = Reader { buf, pos: 0 };
    let (major, count) = r.head()?;
    if major != 5 || !(3..=5).contains(&count) {
        return Err(PolicyError::CoseEnvelopeMismatch);
    }
    let mut kty: Option<i32> = None;
    let mut alg: Option<i32> = None;
    let mut crv: Option<i32> = None;
    let mut x: Option<&[u8]> = None;
    let mut y: Option<&[u8]> = None;
    let mut seen: [i32; 5] = [i32::MAX; 5];
    let mut n = 0usize;
    while n < count as usize {
        let label = r.int()?;
        let mut dup = false;
        let mut i = 0;
        while i < n {
            if seen[i] == label {
                dup = true;
            }
            i += 1;
        }
        if dup {
            return Err(PolicyError::CoseEnvelopeMismatch);
        }
        seen[n] = label;
        match label {
            1 => kty = Some(r.int()?),
            3 => alg = Some(r.int()?),
            -1 => crv = Some(r.int()?),
            -2 => x = Some(r.bytes()?),
            -3 => y = Some(r.bytes()?),
            _ => return Err(PolicyError::CoseEnvelopeMismatch),
        }
        n += 1;
    }
    if r.pos != buf.len() {
        return Err(PolicyError::TrailingBytes);
    }
    let (kty, alg, x) = match (kty, alg, x) {
        (Some(k), Some(a), Some(x)) => (k, a, x),
        _ => return Err(PolicyError::CoseEnvelopeMismatch),
    };
    if !cose_alg_allowed(alg) {
        return Err(PolicyError::CoseAlgNotAllowed(alg));
    }
    let shape_ok = match alg {
        COSE_ALG_EDDSA => kty == 1 && crv == Some(6) && x.len() == 32 && y.is_none(),
        COSE_ALG_ES256 => {
            kty == 2 && crv == Some(1) && x.len() == 32 && matches!(y, Some(yb) if yb.len() == 32)
        }
        COSE_ALG_ML_DSA_65_EXPERIMENTAL => {
            kty == 7 && crv.is_none() && x.len() == 1952 && y.is_none()
        }
        _ => false,
    };
    if !shape_ok {
        return Err(PolicyError::CoseEnvelopeMismatch);
    }
    Ok(CoseKey {
        kty,
        alg,
        crv,
        x,
        y,
    })
}
