//! The identity file (docs/format/identity-v1.md): an identity's private keys, sealed under a
//! passphrase or kept plain. Fixed-width fields only, so every file has one encoding.

mod disk;
#[cfg(test)]
mod tests;

use std::fmt;

use zeroize::Zeroizing;

use crate::ctx::ctx;
use crate::identity::{Identity, check_ed25519_public, check_x25519_public};
use crate::kdf::{Argon2Cost, argon2id};
use crate::recovery::{passphrase_for_writer, passphrase_input};
use crate::{CryptoError, Key32, envelope, random};

pub use disk::{FileError, load, save};

pub const MAGIC: &[u8; 6] = b"ENVSID";
pub const VERSION: u8 = 1;
const KIND_PLAIN: u8 = 0;
const KIND_PASSPHRASE: u8 = 1;
const HEADER: usize = 6 + 1 + 1 + 32 + 32;
const SECRETS: usize = 64;
const PARAMS: usize = 16 + 4 + 4 + 4;
const SEALED: usize = 4 + 1 + 4 + 1 + 24 + SECRETS + 16;
pub const PLAIN_LEN: usize = HEADER + SECRETS;
pub const SEALED_LEN: usize = HEADER + PARAMS + SEALED;

/// How the private keys are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    Plain,
    Passphrase,
}

/// A decoded file whose keys are not yet checked. Debug never shows a secret.
pub struct IdentityFile {
    x25519_public: [u8; 32],
    ed25519_public: [u8; 32],
    body: Body,
}

enum Body {
    Plain(Zeroizing<[u8; SECRETS]>),
    Sealed {
        prefix: Vec<u8>,
        salt: [u8; 16],
        cost: Argon2Cost,
        sealed: Vec<u8>,
    },
}

impl fmt::Debug for IdentityFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityFile")
            .field("protection", &self.protection())
            .field("secrets", &"[redacted]")
            .finish_non_exhaustive()
    }
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn header(kind: u8, identity: &Identity) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEALED_LEN);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(kind);
    out.extend_from_slice(&identity.x25519_public());
    out.extend_from_slice(&identity.ed25519_public());
    out
}

fn secrets_of(identity: &Identity) -> Zeroizing<[u8; SECRETS]> {
    let mut out = Zeroizing::new([0u8; SECRETS]);
    out[..32].copy_from_slice(identity.x25519_secret().expose());
    out[0] &= 0xf8;
    out[31] &= 0x7f;
    out[31] |= 0x40;
    out[32..].copy_from_slice(identity.ed25519_seed().expose());
    out
}

// X25519 ignores the bits clamping sets, so only the clamped form keeps one encoding per key.
fn is_clamped(x25519_secret: &[u8]) -> bool {
    x25519_secret[0].trailing_zeros() >= 3 && x25519_secret[31] & 0xc0 == 0x40
}

/// `ctx("identity-file", prefix)`, where `prefix` is every byte before the sealed keys.
#[must_use]
pub fn context(prefix: &[u8]) -> Vec<u8> {
    ctx("identity-file", &[prefix])
}

/// A plain file. Its privacy rests on the file mode alone (section 5 of identity-v1).
#[must_use]
pub fn encode_plain(identity: &Identity) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(header(KIND_PLAIN, identity));
    out.extend_from_slice(secrets_of(identity).as_slice());
    out
}

/// A file sealed under a new passphrase, with the writer cost and a fresh salt and nonce.
///
/// # Errors
/// When the passphrase is refused (section 7.2 of catalog-v5) or a primitive fails.
pub fn encode_sealed(identity: &Identity, passphrase: &str) -> Result<Vec<u8>, CryptoError> {
    let input = passphrase_for_writer(passphrase)?;
    let salt: [u8; 16] = random::bytes()?;
    let nonce: [u8; 24] = random::bytes()?;
    seal_with(identity, &input, &salt, Argon2Cost::WRITE, &nonce)
}

pub(crate) fn seal_with(
    identity: &Identity,
    input: &[u8],
    salt: &[u8; 16],
    cost: Argon2Cost,
    nonce: &[u8; 24],
) -> Result<Vec<u8>, CryptoError> {
    let mut out = header(KIND_PASSPHRASE, identity);
    out.extend_from_slice(salt);
    out.extend_from_slice(&cost.m_kib.to_be_bytes());
    out.extend_from_slice(&cost.t.to_be_bytes());
    out.extend_from_slice(&cost.p.to_be_bytes());
    let key = argon2id(input, salt, cost)?;
    let secrets = secrets_of(identity);
    let sealed = envelope::seal_with_nonce(&key, 0, nonce, secrets.as_slice(), &context(&out))?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

impl IdentityFile {
    /// Checks the layout only: magic, version, kind and exact length.
    ///
    /// # Errors
    /// `Format` for anything that is not a version 1 identity file.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < HEADER || &bytes[..6] != MAGIC {
            return Err(CryptoError::Format("not an envs identity file"));
        }
        if bytes[6] != VERSION {
            return Err(CryptoError::Format("identity file version is not 1"));
        }
        let mut x25519_public = [0u8; 32];
        x25519_public.copy_from_slice(&bytes[8..40]);
        let mut ed25519_public = [0u8; 32];
        ed25519_public.copy_from_slice(&bytes[40..HEADER]);
        let body = match (bytes[7], bytes.len()) {
            (KIND_PLAIN, PLAIN_LEN) => {
                let mut secrets = Zeroizing::new([0u8; SECRETS]);
                secrets.copy_from_slice(&bytes[HEADER..]);
                Body::Plain(secrets)
            }
            (KIND_PASSPHRASE, SEALED_LEN) => {
                let mut salt = [0u8; 16];
                salt.copy_from_slice(&bytes[HEADER..HEADER + 16]);
                let cost = Argon2Cost {
                    m_kib: u32_at(bytes, HEADER + 16),
                    t: u32_at(bytes, HEADER + 20),
                    p: u32_at(bytes, HEADER + 24),
                };
                Body::Sealed {
                    prefix: bytes[..HEADER + PARAMS].to_vec(),
                    salt,
                    cost,
                    sealed: bytes[HEADER + PARAMS..].to_vec(),
                }
            }
            (KIND_PLAIN | KIND_PASSPHRASE, _) => {
                return Err(CryptoError::Format("identity file length"));
            }
            _ => return Err(CryptoError::Format("identity file protection kind")),
        };
        Ok(Self {
            x25519_public,
            ed25519_public,
            body,
        })
    }

    #[must_use]
    pub fn protection(&self) -> Protection {
        match self.body {
            Body::Plain(_) => Protection::Plain,
            Body::Sealed { .. } => Protection::Passphrase,
        }
    }

    /// The identity, after its private keys reproduce both stored public keys.
    ///
    /// # Errors
    /// `Input` when a sealed file gets no passphrase, `Params` for a cost outside section 7.2,
    /// `Auth` for a wrong passphrase, altered bytes or keys that do not match.
    pub fn open(&self, passphrase: Option<&str>) -> Result<Identity, CryptoError> {
        let secrets = match &self.body {
            Body::Plain(secrets) => secrets.clone(),
            Body::Sealed {
                prefix,
                salt,
                cost,
                sealed,
            } => {
                let passphrase = passphrase
                    .ok_or(CryptoError::Input("this identity file needs a passphrase"))?;
                let key = argon2id(&passphrase_input(passphrase), salt, *cost)?;
                let (epoch, plain) = envelope::open(&key, sealed, &context(prefix))?;
                if epoch != 0 || plain.len() != SECRETS {
                    return Err(CryptoError::Auth);
                }
                let mut secrets = Zeroizing::new([0u8; SECRETS]);
                secrets.copy_from_slice(&plain);
                secrets
            }
        };
        if !is_clamped(&secrets[..32]) {
            return Err(CryptoError::Auth);
        }
        let x25519 = Key32::from_slice(&secrets[..32])?;
        let ed25519 = Key32::from_slice(&secrets[32..])?;
        let identity = Identity::from_secrets(x25519, &ed25519).map_err(|_| CryptoError::Auth)?;
        if identity.x25519_public() != self.x25519_public
            || identity.ed25519_public() != self.ed25519_public
        {
            return Err(CryptoError::Auth);
        }
        check_x25519_public(&self.x25519_public)?;
        check_ed25519_public(&self.ed25519_public)?;
        Ok(identity)
    }
}
