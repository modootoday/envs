//! Identities: an X25519 key pair for wraps and an Ed25519 key pair for log signatures.

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::ctx::ctx;
use crate::kdf::sha256;
use crate::{CryptoError, Key32, hpke_wrap};

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// RFC 4648 base32, lowercase, no padding.
#[must_use]
pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// `base32(H(ctx("identity", x25519_public, ed25519_public)))`, 52 characters.
#[must_use]
pub fn fingerprint(x25519_public: &[u8; 32], ed25519_public: &[u8; 32]) -> String {
    base32(&sha256(&ctx("identity", &[x25519_public, ed25519_public])))
}

/// The secret half of an identity. Never serialised by this crate.
pub struct Identity {
    x25519_secret: Key32,
    signing: SigningKey,
    x25519_public: [u8; 32],
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// # Errors
    /// When the random source fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Self::from_secrets(Key32::random()?, &Key32::random()?)
    }

    /// # Errors
    /// When the X25519 secret is refused.
    pub fn from_secrets(x25519_secret: Key32, ed25519_secret: &Key32) -> Result<Self, CryptoError> {
        let x25519_public = hpke_wrap::public_of(&x25519_secret)?;
        let signing = SigningKey::from_bytes(ed25519_secret.expose());
        Ok(Self {
            x25519_secret,
            signing,
            x25519_public,
        })
    }

    #[must_use]
    pub fn x25519_public(&self) -> [u8; 32] {
        self.x25519_public
    }

    #[must_use]
    pub fn ed25519_public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.x25519_public, &self.ed25519_public())
    }

    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    #[must_use]
    pub fn x25519_secret(&self) -> &Key32 {
        &self.x25519_secret
    }
}

/// Accepts an Ed25519 public key only if its encoding is canonical and the point is in the
/// prime-order subgroup and not small order. `genesis` and `identity.add` call this.
///
/// # Errors
/// `Auth` for every refused key.
pub fn check_ed25519_public(ed25519_public: &[u8; 32]) -> Result<(), CryptoError> {
    let point = CompressedEdwardsY(*ed25519_public)
        .decompress_rfc8032()
        .ok_or(CryptoError::Auth)?;
    if point.is_small_order() || !point.is_torsion_free() {
        return Err(CryptoError::Auth);
    }
    Ok(())
}

/// Strict Ed25519 verification: rejects non-canonical `S`, non-canonical or small-order `R`
/// and `A`.
///
/// # Errors
/// `Auth` for every failure, including a weak or malformed public key.
pub fn verify(
    ed25519_public: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    check_ed25519_public(ed25519_public)?;
    let key = VerifyingKey::from_bytes(ed25519_public).map_err(|_| CryptoError::Auth)?;
    let sig = Signature::from_bytes(signature);
    key.verify_strict(message, &sig)
        .map_err(|_| CryptoError::Auth)
}

#[cfg(test)]
mod tests {
    use super::{Identity, base32, check_ed25519_public, fingerprint, verify};
    use crate::{CryptoError, Key32};

    #[test]
    fn base32_rfc4648_vectors() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "my");
        assert_eq!(base32(b"fo"), "mzxq");
        assert_eq!(base32(b"foo"), "mzxw6");
        assert_eq!(base32(b"foob"), "mzxw6yq");
        assert_eq!(base32(b"fooba"), "mzxw6ytb");
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
    }

    #[test]
    fn fingerprint_is_52_chars_and_binds_both_keys() {
        let a = fingerprint(&[1; 32], &[2; 32]);
        assert_eq!(a.len(), 52);
        assert_ne!(a, fingerprint(&[2; 32], &[1; 32]));
    }

    #[test]
    fn sign_and_strict_verify() {
        let id = Identity::from_secrets(Key32::from_bytes([3; 32]), &Key32::from_bytes([4; 32]))
            .unwrap();
        let sig = id.sign(b"entry");
        assert_eq!(verify(&id.ed25519_public(), b"entry", &sig), Ok(()));
        assert_eq!(
            verify(&id.ed25519_public(), b"other", &sig),
            Err(CryptoError::Auth)
        );
        let mut bad = sig;
        bad[63] |= 0xF0;
        assert_eq!(
            verify(&id.ed25519_public(), b"entry", &bad),
            Err(CryptoError::Auth)
        );
    }

    #[test]
    fn mixed_order_and_non_canonical_keys_are_refused() {
        use curve25519_dalek::constants::EIGHT_TORSION;
        let id = Identity::from_secrets(Key32::from_bytes([3; 32]), &Key32::from_bytes([4; 32]))
            .unwrap();
        let good = id.ed25519_public();
        assert_eq!(check_ed25519_public(&good), Ok(()));
        let point = curve25519_dalek::edwards::CompressedEdwardsY(good)
            .decompress()
            .unwrap();
        let mixed = (point + EIGHT_TORSION[1]).compress().to_bytes();
        assert_eq!(check_ed25519_public(&mixed), Err(CryptoError::Auth));
        let mut non_canonical = [0xFF; 32];
        non_canonical[31] = 0x7F;
        assert_eq!(check_ed25519_public(&non_canonical), Err(CryptoError::Auth));
    }

    #[test]
    fn small_order_public_key_is_refused() {
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        assert_eq!(
            verify(&identity_point, b"m", &[0; 64]),
            Err(CryptoError::Auth)
        );
    }
}
