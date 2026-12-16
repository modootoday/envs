//! Recipient wraps: RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};

use crate::{CryptoError, Key32};

type KemX = X25519HkdfSha256;
const ENC_LEN: usize = 32;
const WRAPPED_LEN: usize = ENC_LEN + 32 + 16;

/// Wraps a 32-byte key for the holder of `recipient_x25519`. Returns `enc || ct`.
///
/// # Errors
/// `Format` when the public key fails the section 4 checks or the KEM refuses it.
pub fn seal(recipient_x25519: &[u8; 32], info: &[u8], key: &Key32) -> Result<Vec<u8>, CryptoError> {
    crate::identity::check_x25519_public(recipient_x25519)
        .map_err(|_| CryptoError::Format("recipient public key"))?;
    let pk = <KemX as Kem>::PublicKey::from_bytes(recipient_x25519)
        .map_err(|_| CryptoError::Format("recipient public key"))?;
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, KemX>(
        &OpModeS::Base,
        &pk,
        info,
        key.expose(),
        b"",
    )
    .map_err(|_| CryptoError::Format("recipient public key"))?;
    let mut out = Vec::with_capacity(WRAPPED_LEN);
    out.extend_from_slice(&enc.to_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens a recipient wrap with the holder's X25519 secret key. The plaintext MUST be 32 bytes.
///
/// # Errors
/// `Auth` for every failure, a wrap of the wrong length included.
pub fn open(recipient_secret: &Key32, info: &[u8], wrapped: &[u8]) -> Result<Key32, CryptoError> {
    if wrapped.len() != WRAPPED_LEN {
        return Err(CryptoError::Auth);
    }
    let sk = <KemX as Kem>::PrivateKey::from_bytes(recipient_secret.expose())
        .map_err(|_| CryptoError::Auth)?;
    let enc = <KemX as Kem>::EncappedKey::from_bytes(&wrapped[..ENC_LEN])
        .map_err(|_| CryptoError::Auth)?;
    let plain = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, KemX>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
        &wrapped[ENC_LEN..],
        b"",
    )
    .map_err(|_| CryptoError::Auth)?;
    let plain = zeroize::Zeroizing::new(plain);
    Key32::from_slice(&plain).map_err(|_| CryptoError::Auth)
}

/// The X25519 public key for a secret key, as HPKE clamps and encodes it.
///
/// # Errors
/// When the secret is refused by the KEM.
pub fn public_of(secret: &Key32) -> Result<[u8; 32], CryptoError> {
    let sk = <KemX as Kem>::PrivateKey::from_bytes(secret.expose())
        .map_err(|_| CryptoError::Format("x25519 secret"))?;
    let pk = <KemX as Kem>::sk_to_pk(&sk);
    let bytes = pk.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{open, public_of, seal};
    use crate::{CryptoError, Key32};

    #[test]
    fn wrap_round_trip_and_binding() {
        let secret = Key32::from_bytes([7; 32]);
        let public = public_of(&secret).unwrap();
        let dek = Key32::from_bytes([42; 32]);
        let wrapped = seal(&public, b"info", &dek).unwrap();
        assert_eq!(wrapped.len(), 80);
        assert_eq!(
            open(&secret, b"info", &wrapped).unwrap().expose(),
            dek.expose()
        );
        assert_eq!(
            open(&secret, b"other", &wrapped).err(),
            Some(CryptoError::Auth)
        );
        assert_eq!(
            open(&Key32::from_bytes([8; 32]), b"info", &wrapped).err(),
            Some(CryptoError::Auth)
        );
        let mut flipped = wrapped.clone();
        flipped[40] ^= 1;
        assert_eq!(
            open(&secret, b"info", &flipped).err(),
            Some(CryptoError::Auth)
        );
        assert_eq!(
            open(&secret, b"info", &wrapped[..79]).err(),
            Some(CryptoError::Auth)
        );
    }

    #[test]
    fn small_order_or_non_canonical_recipients_are_refused() {
        let dek = Key32::from_bytes([42; 32]);
        assert!(matches!(
            seal(&[0; 32], b"info", &dek),
            Err(CryptoError::Format(_))
        ));
        let mut high_bit = public_of(&Key32::from_bytes([7; 32])).unwrap();
        high_bit[31] |= 0x80;
        assert!(matches!(
            seal(&high_bit, b"info", &dek),
            Err(CryptoError::Format(_))
        ));
    }
}
