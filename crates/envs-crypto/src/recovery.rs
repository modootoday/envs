//! Recovery codes and passphrases, and the root wraps they open (catalog-v5 section 7.2).

use unicode_general_category::{GeneralCategory, get_general_category};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::ctx::ctx;
use crate::kdf::{Argon2Cost, argon2id};
use crate::{CryptoError, Key32, envelope, random};

pub const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_CHARS: usize = 26;
const MIN_PASSPHRASE_CHARS: usize = 16;

/// A new code from the top 130 bits of 17 random bytes, in groups of five.
///
/// # Errors
/// When the random source fails.
pub fn new_code() -> Result<Zeroizing<String>, CryptoError> {
    let raw = Zeroizing::new(random::bytes::<17>()?);
    Ok(code_from_bytes(&raw))
}

fn code_from_bytes(raw: &[u8; 17]) -> Zeroizing<String> {
    let mut chars = Zeroizing::new(String::with_capacity(31));
    for i in 0..CODE_CHARS {
        let bit = i * 5;
        let pair = (u16::from(raw[bit / 8]) << 8) | u16::from(raw[bit / 8 + 1]);
        let index = (pair >> (11 - bit % 8)) & 31;
        if i > 0 && i % 5 == 0 {
            chars.push('-');
        }
        chars.push(char::from(ALPHABET[usize::from(index)]));
    }
    chars
}

/// The characters normalise drops: space, tab, CR, LF and the hyphen.
#[must_use]
pub const fn is_separator(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\n' | '-')
}

/// Upper-cases ASCII letters, drops the separators, maps I and L to 1 and O to 0.
///
/// # Errors
/// Unless the result is 26 characters from the alphabet.
pub fn normalise(code: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut out = Zeroizing::new(Vec::with_capacity(CODE_CHARS));
    for ch in code.chars() {
        if is_separator(ch) {
            continue;
        }
        let up = ch.to_ascii_uppercase();
        let mapped = match up {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        };
        let byte =
            u8::try_from(mapped).map_err(|_| CryptoError::Input("recovery code character"))?;
        if !ALPHABET.contains(&byte) {
            return Err(CryptoError::Input("recovery code character"));
        }
        out.push(byte);
    }
    if out.len() != CODE_CHARS {
        return Err(CryptoError::Input("a recovery code has 26 characters"));
    }
    Ok(out)
}

/// The PWKDF input for a passphrase a reader is given: its NFC form, nothing refused.
#[must_use]
pub fn passphrase_input(passphrase: &str) -> Zeroizing<Vec<u8>> {
    let nfc: Zeroizing<String> = Zeroizing::new(passphrase.nfc().collect());
    Zeroizing::new(nfc.as_bytes().to_vec())
}

/// The PWKDF input for a new passphrase. Writers refuse unassigned code points, whose NFC may
/// change in a later Unicode version, and passphrases shorter than 16 characters.
///
/// # Errors
/// When the passphrase has an unassigned code point or is too short.
pub fn passphrase_for_writer(passphrase: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if passphrase
        .chars()
        .any(|ch| get_general_category(ch) == GeneralCategory::Unassigned)
    {
        return Err(CryptoError::Input(
            "a passphrase may not hold unassigned code points",
        ));
    }
    let input = passphrase_input(passphrase);
    let chars = std::str::from_utf8(&input).map_or(0, |s| s.chars().count());
    if chars < MIN_PASSPHRASE_CHARS {
        return Err(CryptoError::Input(
            "a passphrase needs at least 16 characters",
        ));
    }
    Ok(input)
}

/// The method of a password-derived root wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Recovery,
    Passphrase,
}

impl Method {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Recovery => "recovery",
            Self::Passphrase => "passphrase",
        }
    }
}

/// `ctx("wrap-password", catalog_id, target, wrap_id, method, salt, u32(m), u32(t), u32(p))`.
#[must_use]
pub fn wrap_context(
    catalog_id: &[u8],
    target: &[u8],
    wrap_id: &[u8],
    method: Method,
    salt: &[u8; 16],
    cost: Argon2Cost,
) -> Vec<u8> {
    ctx(
        "wrap-password",
        &[
            catalog_id,
            target,
            wrap_id,
            method.name().as_bytes(),
            salt,
            &cost.m_kib.to_be_bytes(),
            &cost.t.to_be_bytes(),
            &cost.p.to_be_bytes(),
        ],
    )
}

/// Seals `key` under `PWKDF(input, salt, cost)` with `key_epoch = 0`.
///
/// # Errors
/// When the cost is out of bounds or a primitive fails.
pub fn seal(
    input: &[u8],
    salt: &[u8; 16],
    cost: Argon2Cost,
    key: &Key32,
    context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let wrap_key = argon2id(input, salt, cost)?;
    envelope::seal(&wrap_key, 0, key.expose(), context)
}

/// # Errors
/// `Params` for a cost out of bounds, `Auth` for a wrong input or altered bytes.
pub fn open(
    input: &[u8],
    salt: &[u8; 16],
    cost: Argon2Cost,
    wrapped: &[u8],
    context: &[u8],
) -> Result<Key32, CryptoError> {
    let wrap_key = argon2id(input, salt, cost)?;
    let (epoch, plain) = envelope::open(&wrap_key, wrapped, context)?;
    if epoch != 0 {
        return Err(CryptoError::Auth);
    }
    Key32::from_slice(&plain).map_err(|_| CryptoError::Auth)
}

#[cfg(test)]
mod tests {
    use super::{
        ALPHABET, Method, code_from_bytes, normalise, open, passphrase_for_writer,
        passphrase_input, seal, wrap_context,
    };
    use crate::kdf::{Argon2Cost, argon2id};
    use crate::{CryptoError, Key32, envelope};

    #[test]
    fn code_layout_and_alphabet() {
        let code = code_from_bytes(&[0xFF; 17]);
        assert_eq!(code.as_str(), "ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-Z");
        let zero = code_from_bytes(&[0; 17]);
        assert_eq!(zero.as_str(), "00000-00000-00000-00000-00000-0");
        let mixed = code_from_bytes(&[
            0x08, 0x86, 0x42, 0x98, 0xE8, 0x4A, 0x96, 0xC6, 0xB9, 0xE0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        assert!(mixed.starts_with("12345-6789A-BCDEF"), "{}", mixed.as_str());
    }

    #[test]
    fn normalise_maps_lookalikes() {
        let n = normalise("o1234-56789-abcde-fghjk-mnpqr-s").unwrap();
        assert_eq!(n.as_slice(), b"0123456789ABCDEFGHJKMNPQRS");
        let n = normalise("il000 00000 00000 00000 00000 0").unwrap();
        assert_eq!(&n[..2], b"11");
        assert!(normalise("U0000-00000-00000-00000-00000-0").is_err());
        assert!(normalise("0000").is_err());
        assert!(normalise("0000\u{a0}00000-00000-00000-00000-00000-0").is_err());
        assert!(normalise("0000\u{b}00000-00000-00000-00000-00000-0").is_err());
        assert!(normalise("\u{0130}0000-00000-00000-00000-00000-0").is_err());
        assert!(n.iter().all(|b| ALPHABET.contains(b)));
    }

    #[test]
    fn passphrase_is_nfc_and_writers_check_it() {
        assert!(passphrase_for_writer("short").is_err());
        assert_eq!(passphrase_input("short").as_slice(), b"short");
        let composed = passphrase_for_writer("caf\u{00E9} caf\u{00E9} caf\u{00E9} x").unwrap();
        let decomposed = passphrase_input("cafe\u{0301} cafe\u{0301} cafe\u{0301} x");
        assert_eq!(composed.as_slice(), decomposed.as_slice());
        assert!(passphrase_for_writer("sixteen chars ok \u{0378}").is_err());
    }

    #[test]
    fn password_wraps_round_trip_and_bind_their_context() {
        let salt = [5u8; 16];
        let key = Key32::from_bytes([9; 32]);
        let cost = Argon2Cost::WRITE;
        let ctx = wrap_context(&[1; 16], &[0; 20], &[2; 16], Method::Recovery, &salt, cost);
        let other = wrap_context(
            &[1; 16],
            &[0; 20],
            &[2; 16],
            Method::Passphrase,
            &salt,
            cost,
        );
        assert_ne!(ctx, other);
        let input = normalise("0123456789ABCDEFGHJKMNPQRS").unwrap();
        let wrapped = seal(&input, &salt, cost, &key, &ctx).unwrap();
        assert_eq!(wrapped.len(), 82);
        let opened = open(&input, &salt, cost, &wrapped, &ctx).unwrap();
        assert_eq!(opened.expose(), key.expose());
        assert_eq!(
            open(&input, &salt, cost, &wrapped, &other).err(),
            Some(CryptoError::Auth)
        );
        assert_eq!(
            open(&input, &[6; 16], cost, &wrapped, &ctx).err(),
            Some(CryptoError::Auth)
        );
        let wrap_key = argon2id(&input, &salt, cost).unwrap();
        let epoch_one = envelope::seal(&wrap_key, 1, key.expose(), &ctx).unwrap();
        assert_eq!(
            open(&input, &salt, cost, &epoch_one, &ctx).err(),
            Some(CryptoError::Auth)
        );
    }
}
