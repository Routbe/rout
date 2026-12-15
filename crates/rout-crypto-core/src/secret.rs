//! Secret byte material that zeroizes on drop and never prints.

use alloc::vec::Vec;
use core::fmt;
use zeroize::Zeroize;

/// Owned secret bytes (token material, verifier, key bytes handed to a
/// verifier). Zeroized on drop, redacted in `Debug`, no `Clone` so a
/// second copy cannot silently outlive the first.
pub struct SecretBytes {
    inner: Vec<u8>,
}

impl SecretBytes {
    /// Take ownership of `bytes`; the caller must not keep a copy.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    /// Borrow the secret for the shortest possible scope.
    pub fn expose(&self) -> &[u8] {
        &self.inner
    }

    /// Length in bytes (not secret).
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Constant-time equality against another secret.
    pub fn ct_eq(&self, other: &SecretBytes) -> bool {
        crate::ct_eq(&self.inner, &other.inner)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    #[test]
    fn debug_is_redacted() {
        let s = SecretBytes::new(vec![1, 2, 3]);
        assert_eq!(format!("{s:?}"), "SecretBytes(<redacted>)");
        assert_eq!(s.len(), 3);
        assert!(!s.is_empty());
        assert!(s.ct_eq(&SecretBytes::new(vec![1, 2, 3])));
        assert!(!s.ct_eq(&SecretBytes::new(vec![1, 2, 4])));
    }
}
