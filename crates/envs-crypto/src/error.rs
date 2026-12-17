use std::fmt;

/// Errors never carry key material or plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// The bytes are not in the expected shape (magic, format, lengths).
    Format(&'static str),
    /// Authentication failed: wrong key, wrong context or altered bytes. Never more specific.
    Auth,
    /// Stored or supplied parameters are outside the accepted bounds.
    Params(&'static str),
    /// The operating system random source failed.
    Random,
    /// A recovery code or passphrase was not accepted.
    Input(&'static str),
    /// A key provider was asked to open a wrap of a kind it does not hold a secret for.
    Unsupported(&'static str),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(what) => write!(f, "malformed input: {what}"),
            Self::Auth => {
                f.write_str("did not authenticate: wrong key, wrong context, or altered bytes")
            }
            Self::Params(what) => write!(f, "parameters refused: {what}"),
            Self::Random => f.write_str("the operating system random source failed"),
            Self::Input(what) => write!(f, "input refused: {what}"),
            Self::Unsupported(what) => write!(f, "not this key provider's wrap: {what}"),
        }
    }
}

impl std::error::Error for CryptoError {}
