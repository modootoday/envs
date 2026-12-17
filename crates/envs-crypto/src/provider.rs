//! Key providers: each turns one kind of user secret into the 32-byte key a wrap holds.
//! Callers hand a provider a request and never see the secret it was built from.

use std::fmt;

use zeroize::Zeroizing;

use crate::identity::Identity;
use crate::kdf::{Argon2Cost, V4_SCRYPT};
use crate::recovery::{self, Method};
use crate::{CryptoError, Key32, hpke_wrap, v4};

/// What a provider is asked to open.
#[derive(Debug, Clone, Copy)]
pub enum UnlockRequest<'a> {
    /// A `recovery` or `passphrase` root wrap (catalog-v5 section 7.2).
    Password {
        method: Method,
        salt: &'a [u8; 16],
        cost: Argon2Cost,
        wrapped: &'a [u8],
        context: &'a [u8],
    },
    /// A `recipient` wrap addressed to `holder` (catalog-v5 section 7.2).
    Recipient {
        holder: &'a str,
        info: &'a [u8],
        wrapped: &'a [u8],
    },
    /// The data key of a version 4 catalog, from its `dek_wraps` rows (catalog-v5 section 12).
    V4 { wraps: &'a [v4::Wrap<'a>] },
}

pub trait KeyProvider: fmt::Debug {
    /// Opens the requested wrap.
    ///
    /// # Errors
    /// `Unsupported` when this provider cannot open that kind of wrap; otherwise as the
    /// primitive, never naming the secret.
    fn unlock(&self, request: &UnlockRequest<'_>) -> Result<Zeroizing<[u8; 32]>, CryptoError>;

    /// A label that names the kind of provider and nothing secret.
    fn describe(&self) -> String;
}

fn exposed(key: &Key32) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(*key.expose())
}

/// A version 5 recovery code, or a version 4 one when the request is `V4`.
pub struct RecoveryCode(Zeroizing<String>);

impl RecoveryCode {
    #[must_use]
    pub fn new(code: Zeroizing<String>) -> Self {
        Self(code)
    }
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCode([redacted])")
    }
}

impl KeyProvider for RecoveryCode {
    fn unlock(&self, request: &UnlockRequest<'_>) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        match *request {
            UnlockRequest::Password {
                method: Method::Recovery,
                salt,
                cost,
                wrapped,
                context,
            } => {
                let input = recovery::normalise(&self.0)?;
                recovery::open(&input, salt, cost, wrapped, context).map(|k| exposed(&k))
            }
            UnlockRequest::V4 { wraps } => {
                let mut tried = wraps
                    .iter()
                    .filter(|w| w.method == "recovery" && !w.retired)
                    .take(v4::MAX_WRAPS_TRIED)
                    .peekable();
                if tried.peek().is_some() && !tried.any(|w| (w.n, w.r, w.p) == V4_SCRYPT) {
                    return Err(CryptoError::Params(
                        "version 4 wrote only scrypt N 2^15, r 8, p 1",
                    ));
                }
                v4::unlock_dek(wraps, &v4::Unlock::Recovery(&self.0)).map(|k| exposed(&k))
            }
            _ => Err(CryptoError::Unsupported(
                "a recovery code opens recovery wraps only",
            )),
        }
    }

    fn describe(&self) -> String {
        "recovery code".to_owned()
    }
}

/// A passphrase as the user typed it; readers normalise it to NFC (catalog-v5 section 7.2).
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    #[must_use]
    pub fn new(text: Zeroizing<String>) -> Self {
        Self(text)
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase([redacted])")
    }
}

impl KeyProvider for Passphrase {
    fn unlock(&self, request: &UnlockRequest<'_>) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        match *request {
            UnlockRequest::Password {
                method: Method::Passphrase,
                salt,
                cost,
                wrapped,
                context,
            } => {
                let input = recovery::passphrase_input(&self.0);
                recovery::open(&input, salt, cost, wrapped, context).map(|k| exposed(&k))
            }
            _ => Err(CryptoError::Unsupported(
                "a passphrase opens passphrase wraps only",
            )),
        }
    }

    fn describe(&self) -> String {
        "passphrase".to_owned()
    }
}

/// An identity, usually opened from an identity file; it opens the wraps addressed to it.
pub struct IdentityKey(Identity);

impl IdentityKey {
    #[must_use]
    pub fn new(identity: Identity) -> Self {
        Self(identity)
    }

    /// The identity itself, which also signs log entries.
    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.0
    }
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKey")
            .field("fingerprint", &self.0.fingerprint())
            .field("secrets", &"[redacted]")
            .finish()
    }
}

impl KeyProvider for IdentityKey {
    fn unlock(&self, request: &UnlockRequest<'_>) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        match *request {
            UnlockRequest::Recipient {
                holder,
                info,
                wrapped,
            } => {
                if holder != self.0.fingerprint() {
                    return Err(CryptoError::Unsupported(
                        "the wrap is addressed to another identity",
                    ));
                }
                hpke_wrap::open(self.0.x25519_secret(), info, wrapped).map(|k| exposed(&k))
            }
            _ => Err(CryptoError::Unsupported(
                "an identity opens recipient wraps only",
            )),
        }
    }

    fn describe(&self) -> String {
        format!("identity {}", self.0.fingerprint())
    }
}

/// `ENVS_KEK`, which opens version 4 catalogs only and never a version 5 wrap.
pub struct EnvsKek(Key32);

impl EnvsKek {
    #[must_use]
    pub fn new(kek: Key32) -> Self {
        Self(kek)
    }

    /// # Errors
    /// `Input` unless the text is 32 bytes in standard base64 with padding; never repeats it.
    pub fn from_base64(text: &str) -> Result<Self, CryptoError> {
        v4::decode_kek(text).map(Self)
    }
}

impl fmt::Debug for EnvsKek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnvsKek([redacted])")
    }
}

impl KeyProvider for EnvsKek {
    fn unlock(&self, request: &UnlockRequest<'_>) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        match *request {
            UnlockRequest::V4 { wraps } => {
                v4::unlock_dek(wraps, &v4::Unlock::Kek(&self.0)).map(|k| exposed(&k))
            }
            _ => Err(CryptoError::Unsupported(
                "ENVS_KEK opens version 4 catalogs only",
            )),
        }
    }

    fn describe(&self) -> String {
        "ENVS_KEK (version 4 only)".to_owned()
    }
}

#[cfg(test)]
mod tests;
