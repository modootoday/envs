//! Recipient wraps: RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};

use crate::{CryptoError, Key32};

type KemX = X25519HkdfSha256;
const ENC_LEN: usize = 32;
const TAG_LEN: usize = 16;
const WRAPPED_LEN: usize = ENC_LEN + 32 + TAG_LEN;

/// Seals an arbitrary-length `plaintext` payload for the holder of `recipient_x25519` using RFC 9180
/// Base HPKE (`X25519HkdfSha256` / `HkdfSha256` / `ChaCha20Poly1305`). Returns `enc(32) || ct`.
///
/// # Errors
/// Returns `CryptoError::Format` when the recipient public key fails section 4 validation or HPKE rejects it.
pub fn seal_bytes(
    recipient_x25519: &[u8; 32],
    info: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let pk = recipient_key(recipient_x25519)?;
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, KemX>(
        &OpModeS::Base,
        &pk,
        info,
        plaintext,
        b"",
    )
    .map_err(|_| CryptoError::Format("recipient public key"))?;
    let mut out = Vec::with_capacity(ENC_LEN + ct.len());
    out.extend_from_slice(&enc.to_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens an arbitrary-length RFC 9180 Base HPKE capsule (`enc(32) || ct`) with `recipient_secret`.
///
/// # Errors
/// Returns `CryptoError::Auth` for any truncation, key mismatch, `info` mismatch, or AEAD failure.
pub fn open_bytes(
    recipient_secret: &Key32,
    info: &[u8],
    wrapped: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
    if wrapped.len() < ENC_LEN + TAG_LEN {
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
    Ok(zeroize::Zeroizing::new(plain))
}

/// Generates an ephemeral X25519 secret and canonical public key pair from OS randomness.
///
/// # Errors
/// Returns `CryptoError::Rng` or `CryptoError::Format` if randomness or KEM key derivation fails.
pub fn ephemeral_x25519_keypair() -> Result<(Key32, [u8; 32]), CryptoError> {
    let raw: [u8; 32] = crate::random::bytes()?;
    let secret = Key32::from_bytes(raw);
    let pubkey = public_of(&secret)?;
    Ok((secret, pubkey))
}

/// Wraps a 32-byte key for the holder of `recipient_x25519`. Returns `enc || ct`.
///
/// # Errors
/// `Format` when the public key fails the section 4 checks or the KEM refuses it.
pub fn seal(recipient_x25519: &[u8; 32], info: &[u8], key: &Key32) -> Result<Vec<u8>, CryptoError> {
    let pk = recipient_key(recipient_x25519)?;
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, KemX>(
        &OpModeS::Base,
        &pk,
        info,
        key.expose(),
        b"",
    )
    .map_err(|_| CryptoError::Format("recipient public key"))?;
    Ok(joined(&enc, &ct))
}

fn recipient_key(recipient_x25519: &[u8; 32]) -> Result<<KemX as Kem>::PublicKey, CryptoError> {
    crate::identity::check_x25519_public(recipient_x25519)
        .map_err(|_| CryptoError::Format("recipient public key"))?;
    <KemX as Kem>::PublicKey::from_bytes(recipient_x25519)
        .map_err(|_| CryptoError::Format("recipient public key"))
}

fn joined(enc: &<KemX as Kem>::EncappedKey, ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(WRAPPED_LEN);
    out.extend_from_slice(&enc.to_bytes());
    out.extend_from_slice(ct);
    out
}

/// Like [`seal`], with the ephemeral key pair taken from `DeriveKeyPair(ikm_e)` (RFC 9180
/// section 7.1.3) instead of fresh randomness. Only the known-answer vectors call it.
#[cfg(feature = "test-vectors")]
pub(crate) fn seal_with_ikm_e(
    recipient_x25519: &[u8; 32],
    info: &[u8],
    key: &Key32,
    ikm_e: &[u8; 32],
) -> Result<Vec<u8>, CryptoError> {
    let pk = recipient_key(recipient_x25519)?;
    let mut rng = OneShot(Some(*ikm_e));
    let (enc, ct) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, KemX>(
        &OpModeS::Base,
        &pk,
        info,
        key.expose(),
        b"",
        &mut rng,
    )
    .map_err(|_| CryptoError::Format("recipient public key"))?;
    Ok(joined(&enc, &ct))
}

/// Yields its 32 bytes once, as the one ephemeral IKM an X25519 encapsulation draws, and
/// panics on any other request, so a vector can never silently mix in other bytes.
#[cfg(feature = "test-vectors")]
struct OneShot(Option<[u8; 32]>);

#[cfg(feature = "test-vectors")]
impl hpke::rand_core::TryRng for OneShot {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("an X25519 encapsulation draws only its 32-byte IKM")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("an X25519 encapsulation draws only its 32-byte IKM")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let ikm = self.0.take().expect("the ephemeral IKM is drawn once");
        dst.copy_from_slice(&ikm);
        Ok(())
    }
}

#[cfg(feature = "test-vectors")]
impl hpke::rand_core::TryCryptoRng for OneShot {}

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
    use super::{ephemeral_x25519_keypair, open, open_bytes, public_of, seal, seal_bytes};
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

    #[test]
    fn arbitrary_bytes_capsule_round_trip_and_tamper_checks() {
        let (sk, pk) = ephemeral_x25519_keypair().unwrap();
        let payload = br#"{"secrets":{"SYNTHETIC_KEY":"val_1234567890"}}"#;
        let info = b"broker-v1-capsule-test";
        let sealed = seal_bytes(&pk, info, payload).unwrap();
        assert_eq!(sealed.len(), 32 + payload.len() + 16);
        let opened = open_bytes(&sk, info, &sealed).unwrap();
        assert_eq!(opened.as_slice(), payload);

        assert_eq!(
            open_bytes(&sk, b"wrong-info", &sealed).err(),
            Some(CryptoError::Auth)
        );
        let (other_sk, _) = ephemeral_x25519_keypair().unwrap();
        assert_eq!(
            open_bytes(&other_sk, info, &sealed).err(),
            Some(CryptoError::Auth)
        );
        let mut tampered = sealed.clone();
        tampered[40] ^= 0x01;
        assert_eq!(
            open_bytes(&sk, info, &tampered).err(),
            Some(CryptoError::Auth)
        );
        assert_eq!(
            open_bytes(&sk, info, &sealed[..47]).err(),
            Some(CryptoError::Auth)
        );
    }

    #[cfg(feature = "test-vectors")]
    #[test]
    fn fixed_ephemeral_capsule_matches_ts_interop() {
        use hpke::Serializable as _;

        let secret_key = Key32::from_bytes([0x11; 32]);
        let pub_key = public_of(&secret_key).unwrap();
        let ikm_e = [0x22; 32];
        let info = b"envs:v5:broker-interop";
        let pt = b"hello-oidc-broker";
        let pk = super::recipient_key(&pub_key).unwrap();
        let mut rng = super::OneShot(Some(ikm_e));
        let (enc, ct) = hpke::single_shot_seal_with_rng::<
            hpke::aead::ChaCha20Poly1305,
            hpke::kdf::HkdfSha256,
            super::KemX,
        >(&hpke::OpModeS::Base, &pk, info, pt, b"", &mut rng)
        .unwrap();
        let mut wrapped = enc.to_bytes().to_vec();
        wrapped.extend_from_slice(&ct);
        assert_eq!(
            crate::hex::lower(&wrapped),
            "e3b9708aaa21a7f1e62a95ee28d1e5d60b0fceed6c68599013a54b318e9e0b156c8b832c6e89cb0da9308b430830de7cacce257d0ed9ceff40dcf3a5d625ce74f0"
        );
        assert_eq!(
            open_bytes(&secret_key, info, &wrapped).unwrap().as_slice(),
            pt
        );
    }
}
