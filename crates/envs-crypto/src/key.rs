use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// A 32-byte symmetric key. Wiped on drop; its Debug output never shows the bytes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key32([u8; 32]);

impl Key32 {
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// # Errors
    /// When the slice is not exactly 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, crate::CryptoError> {
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| crate::CryptoError::Format("a key must be 32 bytes"))?;
        Ok(Self(array))
    }

    /// # Errors
    /// When the operating system random source fails.
    pub fn random() -> Result<Self, crate::CryptoError> {
        let mut bytes = [0u8; 32];
        crate::random::fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::Key32;

    #[test]
    fn debug_never_prints_bytes() {
        let key = Key32::from_bytes([0xAB; 32]);
        let shown = format!("{key:?}");
        assert_eq!(shown, "Key32([redacted])");
    }
}
