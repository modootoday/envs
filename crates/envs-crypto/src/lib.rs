//! Sealing, key wrapping and signatures for the envs catalog (docs/format/catalog-v5.md).
//! Every primitive comes from a reviewed library; this crate only composes them.

pub mod ctx;
pub mod envelope;
pub mod error;
#[cfg(feature = "test-vectors")]
#[doc(hidden)]
pub mod fixed;
pub mod hex;
pub mod hpke_wrap;
pub mod identity;
pub mod identity_file;
pub mod kdf;
pub mod key;
pub mod provider;
pub mod random;
pub mod recovery;
pub mod v4;
pub mod v5;

pub use error::CryptoError;
pub use key::Key32;
