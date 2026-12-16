//! Hashes, HKDF, HMAC and the password KDFs, with the bounds the format sets.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::{CryptoError, Key32};

#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HKDF-SHA256 with an empty salt and a 32-byte output.
#[must_use]
pub fn hkdf32(ikm: &[u8], info: &[u8]) -> Key32 {
    hkdf32_salted(None, ikm, info)
}

/// HKDF-SHA256 with an explicit salt (used by the v4 reader).
///
/// # Panics
/// Never: 32 bytes is always a valid HKDF-SHA256 output length.
#[must_use]
pub fn hkdf32_salted(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> Key32 {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    Key32::from_bytes(out)
}

/// # Panics
/// Never: HMAC accepts keys of any length.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Argon2id cost parameters, refused outside the bounds of catalog-v5 section 7.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Cost {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Argon2Cost {
    pub const WRITE: Self = Self {
        m_kib: 65_536,
        t: 3,
        p: 1,
    };

    /// # Errors
    /// When a parameter is outside m 65536..=1048576 KiB, t 3..=16, p 1..=4.
    pub fn checked(self) -> Result<Self, CryptoError> {
        let ok = (65_536..=1_048_576).contains(&self.m_kib)
            && (3..=16).contains(&self.t)
            && (1..=4).contains(&self.p);
        if ok {
            Ok(self)
        } else {
            Err(CryptoError::Params("Argon2id cost out of bounds"))
        }
    }
}

/// # Errors
/// When the cost is out of bounds, the salt is not 16 bytes, or memory runs out.
pub fn argon2id(input: &[u8], salt: &[u8], cost: Argon2Cost) -> Result<Key32, CryptoError> {
    let cost = cost.checked()?;
    if salt.len() != 16 {
        return Err(CryptoError::Params("salt must be 16 bytes"));
    }
    let params = argon2::Params::new(cost.m_kib, cost.t, cost.p, Some(32))
        .map_err(|_| CryptoError::Params("Argon2id parameters"))?;
    let hasher = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    hasher
        .hash_password_into(input, salt, &mut out)
        .map_err(|_| CryptoError::Params("Argon2id failed"))?;
    Ok(Key32::from_bytes(out))
}

/// scrypt for reading v4 recovery wraps only; N above 2^20, r above 16 or p above 4 is refused.
///
/// # Errors
/// When the parameters are refused.
pub fn scrypt_v4(input: &[u8], salt: &[u8], n: u64, r: u32, p: u32) -> Result<Key32, CryptoError> {
    if !n.is_power_of_two() || !(2..=1 << 20).contains(&n) || r == 0 || r > 16 || p == 0 || p > 4 {
        return Err(CryptoError::Params("scrypt cost out of bounds"));
    }
    let log_n = u8::try_from(n.trailing_zeros()).map_err(|_| CryptoError::Params("scrypt N"))?;
    let params =
        scrypt::Params::new(log_n, r, p).map_err(|_| CryptoError::Params("scrypt parameters"))?;
    let mut out = [0u8; 32];
    scrypt::scrypt(input, salt, &params, &mut out)
        .map_err(|_| CryptoError::Params("scrypt output"))?;
    Ok(Key32::from_bytes(out))
}

#[cfg(test)]
mod tests {
    use super::{Argon2Cost, hkdf32_salted, hmac_sha256, scrypt_v4, sha256};

    use crate::hex::lower as hex;

    #[test]
    fn sha256_known_answer() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_rfc4231_case_2() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hkdf_rfc5869_case_1_prefix() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let okm = hkdf32_salted(Some(&salt), &ikm, &info);
        assert_eq!(
            hex(okm.expose()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    #[test]
    fn argon2_bounds() {
        assert!(
            Argon2Cost {
                m_kib: 65_535,
                t: 3,
                p: 1
            }
            .checked()
            .is_err()
        );
        assert!(
            Argon2Cost {
                m_kib: 65_536,
                t: 2,
                p: 1
            }
            .checked()
            .is_err()
        );
        assert!(
            Argon2Cost {
                m_kib: 65_536,
                t: 3,
                p: 5
            }
            .checked()
            .is_err()
        );
        assert!(
            Argon2Cost {
                m_kib: 2_000_000,
                t: 3,
                p: 1
            }
            .checked()
            .is_err()
        );
        assert!(Argon2Cost::WRITE.checked().is_ok());
    }

    #[test]
    fn scrypt_bounds() {
        assert!(scrypt_v4(b"x", b"s", 1 << 21, 8, 1).is_err());
        assert!(scrypt_v4(b"x", b"s", 1000, 8, 1).is_err());
        assert!(scrypt_v4(b"x", b"s", 1 << 4, 17, 1).is_err());
    }

    #[test]
    fn scrypt_rfc7914_case_2() {
        let key = scrypt_v4(b"password", b"NaCl", 1024, 8, 16).err();
        assert!(key.is_some(), "p = 16 is above the v4 bound");
        let ok = scrypt_v4(b"password", b"NaCl", 1024, 8, 4).unwrap();
        assert_eq!(ok.expose().len(), 32);
    }
}
