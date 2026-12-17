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

    /// The 32-byte Ed25519 seed, which only the identity file stores.
    #[must_use]
    pub fn ed25519_seed(&self) -> Key32 {
        Key32::from_bytes(self.signing.to_bytes())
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

/// The X25519 points of small order, as canonical little-endian u-coordinates.
const X25519_SMALL_ORDER: [[u8; 32]; 5] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Accepts an X25519 public key only with bit 255 clear, `u` below `2^255 - 19`, and not of
/// small order, so equal keys always have equal bytes.
///
/// # Errors
/// `Auth` for every refused key.
pub fn check_x25519_public(x25519_public: &[u8; 32]) -> Result<(), CryptoError> {
    if x25519_public[31] & 0x80 != 0 {
        return Err(CryptoError::Auth);
    }
    let at_least_p = x25519_public[31] == 0x7f
        && x25519_public[1..31].iter().all(|&b| b == 0xff)
        && x25519_public[0] >= 0xed;
    if at_least_p || X25519_SMALL_ORDER.contains(x25519_public) {
        return Err(CryptoError::Auth);
    }
    Ok(())
}

/// Strict Ed25519 verification: rejects non-canonical `S`, non-canonical or small-order `R`
/// and `A`, and an `A` outside the prime-order subgroup (section 2, SIG).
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
    use super::{
        Identity, X25519_SMALL_ORDER, base32, check_ed25519_public, check_x25519_public,
        fingerprint, verify,
    };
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
        // S + L satisfies the equation, so only the canonical-S check can refuse it.
        let l: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut high_s = sig;
        let mut carry = 0u16;
        for (i, l) in l.iter().enumerate() {
            let sum = u16::from(high_s[32 + i]) + u16::from(*l) + carry;
            high_s[32 + i] = u8::try_from(sum & 0xff).unwrap();
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(
            verify(&id.ed25519_public(), b"entry", &high_s),
            Err(CryptoError::Auth)
        );
        // R encoded as y = p + 1, a non-canonical form of the identity point.
        let mut odd_r = sig;
        odd_r[0] = 0xee;
        odd_r[1..31].fill(0xff);
        odd_r[31] = 0x7f;
        assert_eq!(
            verify(&id.ed25519_public(), b"entry", &odd_r),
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
    fn small_order_public_keys_are_refused() {
        use curve25519_dalek::constants::EIGHT_TORSION;
        for point in EIGHT_TORSION {
            let bytes = point.compress().to_bytes();
            assert_eq!(check_ed25519_public(&bytes), Err(CryptoError::Auth));
        }
    }

    #[test]
    fn x25519_keys_must_be_canonical_and_not_small_order() {
        let id = Identity::from_secrets(Key32::from_bytes([3; 32]), &Key32::from_bytes([4; 32]))
            .unwrap();
        let good = id.x25519_public();
        assert_eq!(check_x25519_public(&good), Ok(()));
        let mut high_bit = good;
        high_bit[31] |= 0x80;
        assert_eq!(check_x25519_public(&high_bit), Err(CryptoError::Auth));
        let mut p_plus_two = [0xff; 32];
        p_plus_two[0] = 0xef;
        p_plus_two[31] = 0x7f;
        assert_eq!(check_x25519_public(&p_plus_two), Err(CryptoError::Auth));
        for point in X25519_SMALL_ORDER {
            assert_eq!(check_x25519_public(&point), Err(CryptoError::Auth));
        }
    }
}
