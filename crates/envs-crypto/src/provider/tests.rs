use zeroize::Zeroizing;

use super::{IdentityKey, KeyProvider, Passphrase, RecoveryCode, UnlockRequest};
use crate::identity::Identity;
use crate::kdf::Argon2Cost;
use crate::recovery::{self, Method, normalise, passphrase_input, wrap_context};
use crate::{CryptoError, Key32, hpke_wrap};

const SALT: [u8; 16] = [7; 16];
const CODE: &str = "0123456789ABCDEFGHJKMNPQRS";

fn secret(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

fn password_wrap(method: Method, input: &[u8], key: &Key32) -> (Vec<u8>, Vec<u8>) {
    let context = wrap_context(
        &[1; 16],
        &[0; 20],
        &[2; 16],
        method,
        &SALT,
        Argon2Cost::WRITE,
    );
    let wrapped = recovery::seal(input, &SALT, Argon2Cost::WRITE, key, &context).unwrap();
    (wrapped, context)
}

fn request<'a>(
    method: Method,
    cost: Argon2Cost,
    wrapped: &'a [u8],
    context: &'a [u8],
) -> UnlockRequest<'a> {
    UnlockRequest::Password {
        method,
        salt: &SALT,
        cost,
        wrapped,
        context,
    }
}

#[test]
fn a_recovery_code_opens_its_wrap_only() {
    let key = Key32::from_bytes([3; 32]);
    let (wrapped, context) = password_wrap(Method::Recovery, &normalise(CODE).unwrap(), &key);
    let typed = RecoveryCode::new(secret("o1234-56789-abcde-fghjk-mnpqr-s"));
    let req = request(Method::Recovery, Argon2Cost::WRITE, &wrapped, &context);
    assert_eq!(typed.unlock(&req).unwrap().as_slice(), key.expose());
    let other = RecoveryCode::new(secret("ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-Z"));
    assert_eq!(other.unlock(&req).err(), Some(CryptoError::Auth));
    let malformed = RecoveryCode::new(secret("0123\u{a0}456789ABCDEFGHJKMNPQRS"));
    assert!(matches!(malformed.unlock(&req), Err(CryptoError::Input(_))));
    let as_passphrase = request(Method::Passphrase, Argon2Cost::WRITE, &wrapped, &context);
    assert!(matches!(
        typed.unlock(&as_passphrase),
        Err(CryptoError::Unsupported(_))
    ));
    let recipient = UnlockRequest::Recipient {
        holder: "x",
        info: b"",
        wrapped: &wrapped,
    };
    assert!(matches!(
        typed.unlock(&recipient),
        Err(CryptoError::Unsupported(_))
    ));
}

#[test]
fn a_passphrase_is_read_as_nfc_and_bounds_hold() {
    let key = Key32::from_bytes([4; 32]);
    let composed = "caf\u{00E9} caf\u{00E9} caf\u{00E9} x";
    let (wrapped, context) = password_wrap(Method::Passphrase, &passphrase_input(composed), &key);
    let decomposed = Passphrase::new(secret("cafe\u{0301} cafe\u{0301} cafe\u{0301} x"));
    let req = request(Method::Passphrase, Argon2Cost::WRITE, &wrapped, &context);
    assert_eq!(decomposed.unlock(&req).unwrap().as_slice(), key.expose());
    let wrong = Passphrase::new(secret("caf\u{00E9} caf\u{00E9} caf\u{00E9} y"));
    assert_eq!(wrong.unlock(&req).err(), Some(CryptoError::Auth));
    for cost in [
        Argon2Cost {
            m_kib: 65_535,
            ..Argon2Cost::WRITE
        },
        Argon2Cost {
            t: 17,
            ..Argon2Cost::WRITE
        },
        Argon2Cost {
            p: 0,
            ..Argon2Cost::WRITE
        },
    ] {
        let req = request(Method::Passphrase, cost, &wrapped, &context);
        assert!(matches!(
            decomposed.unlock(&req),
            Err(CryptoError::Params(_))
        ));
    }
    let as_code = request(Method::Recovery, Argon2Cost::WRITE, &wrapped, &context);
    assert!(matches!(
        decomposed.unlock(&as_code),
        Err(CryptoError::Unsupported(_))
    ));
}

#[test]
fn an_identity_opens_wraps_addressed_to_it() {
    let id = Identity::generate().unwrap();
    let other = Identity::generate().unwrap();
    let key = Key32::from_bytes([5; 32]);
    let wrapped = hpke_wrap::seal(&id.x25519_public(), b"info", &key).unwrap();
    let fp = id.fingerprint();
    let provider = IdentityKey::new(id);
    let req = UnlockRequest::Recipient {
        holder: &fp,
        info: b"info",
        wrapped: &wrapped,
    };
    assert_eq!(provider.unlock(&req).unwrap().as_slice(), key.expose());
    let other_info = UnlockRequest::Recipient {
        holder: &fp,
        info: b"other",
        wrapped: &wrapped,
    };
    assert_eq!(provider.unlock(&other_info).err(), Some(CryptoError::Auth));
    let other_fp = other.fingerprint();
    let elsewhere = UnlockRequest::Recipient {
        holder: &other_fp,
        info: b"info",
        wrapped: &wrapped,
    };
    assert!(matches!(
        provider.unlock(&elsewhere),
        Err(CryptoError::Unsupported(_))
    ));
    let stolen = IdentityKey::new(other);
    let spoofed = UnlockRequest::Recipient {
        holder: &other_fp,
        info: b"info",
        wrapped: &wrapped,
    };
    assert_eq!(stolen.unlock(&spoofed).err(), Some(CryptoError::Auth));
    assert_eq!(provider.describe(), format!("identity {fp}"));
}

#[test]
fn debug_and_describe_never_show_a_secret() {
    let code = RecoveryCode::new(secret(CODE));
    let pass = Passphrase::new(secret("a passphrase nobody may see"));
    let id = IdentityKey::new(
        Identity::from_secrets(
            Key32::from_bytes([0x5a; 32]),
            &Key32::from_bytes([0x6b; 32]),
        )
        .unwrap(),
    );
    let shown = format!("{code:?} {pass:?} {id:?}");
    assert!(shown.contains("RecoveryCode([redacted])"));
    assert!(shown.contains("Passphrase([redacted])"));
    assert!(shown.contains("[redacted]"));
    assert!(!shown.contains(CODE));
    assert!(!shown.contains("nobody"));
    assert!(!shown.contains("90, 90"));
    for label in [code.describe(), pass.describe(), id.describe()] {
        assert!(!label.contains(CODE) && !label.contains("nobody"));
    }
}
