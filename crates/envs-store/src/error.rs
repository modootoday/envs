//! Errors of the store. None of them carries key material, names or values.

use std::fmt;

use envs_crypto::error::CryptoError;

/// A replay failure (section 6.1): the log is invalid from `seq` on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayError {
    pub seq: u64,
    pub reason: &'static str,
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "log entry {} is invalid: {}", self.seq, self.reason)
    }
}

impl std::error::Error for ReplayError {}

/// A read failure (section 6.1): only the value being read is affected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    NoSuchSet,
    NoSuchSecret,
    /// The secret has no `current` alias and no number was named.
    NoDefault,
    NoSuchVersion,
    Destroyed,
    Disabled,
    Expired,
    /// The unlock method opens no wrap that reaches this key.
    NoAccess,
    /// An envelope or wrap did not open.
    Envelope,
    DekCommit,
    KeyEpoch,
    Padding,
    /// Decrypted content breaks section 2 or Appendix A.
    Content(&'static str),
    BlobMissing,
    BlobMismatch,
    NameMismatch,
    /// The caller's clock is not a valid section 2 time.
    Clock,
    Storage,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NoSuchSet => "no such set",
            Self::NoSuchSecret => "no live secret with that name in the set",
            Self::NoDefault => "the secret has no current alias",
            Self::NoSuchVersion => "no such version",
            Self::Destroyed => "the version is destroyed or past its destroy time",
            Self::Disabled => "the version is disabled",
            Self::Expired => "the version has expired",
            Self::NoAccess => "no key available to open this value",
            Self::Envelope => "an envelope or wrap did not open",
            Self::DekCommit => "a set key does not match its commitment",
            Self::KeyEpoch => "an envelope has the wrong key epoch",
            Self::Padding => "bad padding",
            Self::Content(what) => return write!(f, "decrypted content is malformed: {what}"),
            Self::BlobMissing => "the sealed blob is missing",
            Self::BlobMismatch => "the sealed blob has the wrong length or hash",
            Self::NameMismatch => "the decrypted name does not match",
            Self::Clock => "the clock value is not a valid time",
            Self::Storage => "the blob store could not be read",
        };
        f.write_str(text)
    }
}

impl std::error::Error for ReadError {}

#[derive(Debug)]
pub enum StoreError {
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
    /// The file breaks section 8 (schema, rows, WAL header).
    File(&'static str),
    /// A replay failure above the trusted `last.seq`; the user may accept a truncation.
    Replay(ReplayError),
    /// A replay failure at or below the trusted `last.seq`.
    Tampered(ReplayError),
    Read(ReadError),
    /// No trust record exists for this genesis hash (section 9.2 step 2).
    NotTrusted {
        genesis_hash: [u8; 32],
    },
    /// A different genesis is found where another was expected.
    Replaced {
        expected: [u8; 32],
        found: [u8; 32],
    },
    /// The log is shorter than the trusted `last`.
    Rollback {
        last_seq: u64,
        log_seq: u64,
    },
    /// The log holds another entry at the trusted `last.seq`.
    Fork {
        seq: u64,
    },
    /// The trust record file is malformed.
    TrustRecord(&'static str),
    /// The signer lacks the authority for an operation it was asked to sign.
    Authority(&'static str),
    /// The caller's request is not valid.
    Input(&'static str),
    /// The log moved under the writer since it verified it.
    Conflict,
    Crypto(CryptoError),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "sqlite: {e}"),
            Self::Io(e) => write!(f, "io: {e}"),
            Self::File(what) => write!(f, "catalog file refused: {what}"),
            Self::Replay(e) => write!(f, "{e}"),
            Self::Tampered(e) => write!(f, "catalog was tampered with: {e}"),
            Self::Read(e) => write!(f, "read failed: {e}"),
            Self::NotTrusted { genesis_hash } => write!(
                f,
                "catalog is not trusted; trust it with: envs trust {}",
                envs_crypto::hex::lower(genesis_hash)
            ),
            Self::Replaced { expected, found } => write!(
                f,
                "catalog was replaced: expected genesis {}, found {}",
                envs_crypto::hex::lower(expected),
                envs_crypto::hex::lower(found)
            ),
            Self::Rollback { last_seq, log_seq } => write!(
                f,
                "catalog was rolled back: trusted entry {last_seq}, log ends at {log_seq}"
            ),
            Self::Fork { seq } => write!(f, "catalog forked at trusted entry {seq}"),
            Self::TrustRecord(what) => write!(f, "trust record refused: {what}"),
            Self::Authority(what) => write!(f, "not allowed: {what}"),
            Self::Input(what) => write!(f, "invalid request: {what}"),
            Self::Conflict => f.write_str("the log changed since it was verified"),
            Self::Crypto(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<CryptoError> for StoreError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<ReadError> for StoreError {
    fn from(e: ReadError) -> Self {
        Self::Read(e)
    }
}
