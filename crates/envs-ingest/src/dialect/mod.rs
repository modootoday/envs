//! Dialects: one grammar each, matching its reference reader, quirks included.

mod dotenv16;
mod envs0;
mod node_parseenv;

use std::fmt;

use zeroize::Zeroizing;

use crate::cst::Document;

/// The key a JavaScript object assignment drops; every reference reader loses it.
pub(crate) const RESERVED_KEY: &str = "__proto__";

/// A grammar for env files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dialect {
    /// motdotla/dotenv 16.3.1, the regex parser; Next.js and wrangler pin this version.
    Dotenv16,
    /// Node `util.parseEnv`, which Vite 8 uses.
    NodeParseEnv,
    /// The envs 0.x reader, for files 0.x wrote.
    Envs0,
}

/// Why a dialect refused an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The bytes are not UTF-8; `line` is the first line holding an invalid sequence.
    NotUtf8 { line: u32 },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotUtf8 { line } => write!(f, "line {line} is not valid UTF-8"),
        }
    }
}

impl std::error::Error for ParseError {}

impl Dialect {
    pub const ALL: [Self; 3] = [Self::Dotenv16, Self::NodeParseEnv, Self::Envs0];

    /// Stable name used in profiles and in the conformance corpus.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Dotenv16 => "dotenv16",
            Self::NodeParseEnv => "node-parseenv",
            Self::Envs0 => "envs0",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.name() == name)
    }

    /// Parses bytes into a document that prints back to the same bytes.
    ///
    /// # Errors
    /// `ParseError::NotUtf8` when the input is not UTF-8.
    pub fn parse(self, bytes: &[u8]) -> Result<Document, ParseError> {
        let text = std::str::from_utf8(bytes).map_err(|e| {
            let before = &bytes[..e.valid_up_to()];
            let lines = before.split(|b| *b == b'\n').count();
            ParseError::NotUtf8 {
                line: u32::try_from(lines).unwrap_or(u32::MAX),
            }
        })?;
        Ok(match self {
            Self::Dotenv16 => dotenv16::parse(text),
            Self::NodeParseEnv => node_parseenv::parse(text),
            Self::Envs0 => envs0::parse(text),
        })
    }

    /// Prints a document; for an unedited document this is its source, byte for byte.
    #[must_use]
    pub fn print(self, document: &Document) -> Zeroizing<Vec<u8>> {
        document.to_bytes()
    }

    /// Whether a key can be written as an assignment that this dialect reads back.
    pub(crate) fn accepts_key(self, key: &str) -> bool {
        if key == RESERVED_KEY {
            return false;
        }
        match self {
            Self::Dotenv16 | Self::Envs0 => {
                !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            }
            Self::NodeParseEnv => {
                let trimmed = key.trim_matches([' ', '\t', '\n']);
                !key.is_empty()
                    && trimmed == key
                    && !key.contains(['=', '\n', '\r'])
                    && !key.starts_with('#')
                    && !key.starts_with("export ")
            }
        }
    }
}
