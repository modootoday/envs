//! Dialects: one grammar each, matching its reference reader, quirks included.

mod compose;
mod compose_raw;
pub(crate) mod compose_template;
pub(crate) mod devcontainer;
mod direnv;
mod dotenv16;
pub(crate) mod envrc;
mod envrc_stop;
mod envs0;
mod node_parseenv;
mod systemd;

use std::fmt;

use zeroize::Zeroizing;

use crate::cst::Document;
use crate::finding::FindingCode;

/// The key a JavaScript object assignment drops; every JavaScript reference reader loses it.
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
    /// The compose-go 2.18.0 dotenv reader: the Compose project `.env` and `env_file`.
    /// Values are kept as compose-go hands them to interpolation, which is a later stage.
    Compose,
    /// The Compose `env_file` format `raw`: the docker/cli 29.10.2 key=value reader.
    ComposeRaw,
    /// direnv 2.38.2 `pkg/dotenv`, used by `dotenv` in an `.envrc`. Values are kept as
    /// direnv hands them to expansion, which is a later stage.
    DirenvDotenv,
    /// systemd 262.2 `EnvironmentFile=`.
    Systemd,
    /// The literal lines of a direnv 2.38.2 `.envrc`, which is a bash script and is never run:
    /// top-level exports of literal values, and dotenv calls, kept as includes.
    EnvrcLiteral,
    /// The `containerEnv` and `remoteEnv` objects of a `devcontainer.json`, read as the Dev
    /// Containers CLI 0.93.0 reads the file (jsonc-parser 3.3.1). Variable references such
    /// as `${localEnv:VAR}` stay literal text.
    DevcontainerJson,
}

/// Why a dialect refused an input. Neither variant carries any text of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The bytes are not UTF-8; `line` is the first line holding an invalid sequence.
    NotUtf8 { line: u32 },
    /// The reference reader fails on this input, or envs cannot confirm how the reference
    /// reads it (`FindingCode::Unconfirmed`); `line` is where the reason was found.
    Refused { line: u32, code: FindingCode },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotUtf8 { line } => write!(f, "line {line} is not valid UTF-8"),
            Self::Refused { line, code } => write!(f, "line {line} refused: {}", code.name()),
        }
    }
}

impl std::error::Error for ParseError {}

impl Dialect {
    pub const ALL: [Self; 9] = [
        Self::Dotenv16,
        Self::NodeParseEnv,
        Self::Envs0,
        Self::Compose,
        Self::ComposeRaw,
        Self::DirenvDotenv,
        Self::Systemd,
        Self::EnvrcLiteral,
        Self::DevcontainerJson,
    ];

    /// Stable name used in profiles and in the conformance corpus.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Dotenv16 => "dotenv16",
            Self::NodeParseEnv => "node-parseenv",
            Self::Envs0 => "envs0",
            Self::Compose => "compose",
            Self::ComposeRaw => "compose-raw",
            Self::DirenvDotenv => "direnv-dotenv",
            Self::Systemd => "systemd",
            Self::EnvrcLiteral => "envrc-literal",
            Self::DevcontainerJson => "devcontainer-json",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.name() == name)
    }

    /// Parses bytes into a document that prints back to the same bytes.
    ///
    /// # Errors
    /// `ParseError::NotUtf8` when the input is not UTF-8, and `ParseError::Refused` when the
    /// reference reader fails on it or envs cannot confirm how the reference reads it.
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
            Self::Compose => compose::parse(text)?,
            Self::ComposeRaw => compose_raw::parse(text)?,
            Self::DirenvDotenv => direnv::parse(text)?,
            Self::Systemd => systemd::parse(text)?,
            Self::EnvrcLiteral => envrc::parse(text)?,
            Self::DevcontainerJson => devcontainer::parse(text)?,
        })
    }

    /// Prints a document; for an unedited document this is its source, byte for byte.
    #[must_use]
    pub fn print(self, document: &Document) -> Zeroizing<Vec<u8>> {
        document.to_bytes()
    }

    /// Whether the reference stores values in a JavaScript object, which drops __proto__.
    pub(crate) fn drops_reserved_key(self) -> bool {
        matches!(
            self,
            Self::Dotenv16 | Self::NodeParseEnv | Self::Envs0 | Self::DevcontainerJson
        )
    }

    /// The text written before the key of an appended line, or None when the dialect does
    /// not append: a devcontainer key would need a choice between its two objects.
    pub(crate) fn append_prefix(self) -> Option<&'static str> {
        match self {
            Self::DevcontainerJson => None,
            Self::EnvrcLiteral => Some("export "),
            _ => Some(""),
        }
    }

    /// Whether a lone CR ends a line for this dialect.
    pub(crate) fn lone_cr_ends_line(self) -> bool {
        matches!(
            self,
            Self::Dotenv16
                | Self::Envs0
                | Self::DirenvDotenv
                | Self::Systemd
                | Self::DevcontainerJson
        )
    }

    /// Whether a key can be written as an assignment that this dialect reads back.
    pub(crate) fn accepts_key(self, key: &str) -> bool {
        if self.drops_reserved_key() && key == RESERVED_KEY {
            return false;
        }
        let ascii_with = |extra: &[u8]| {
            !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
        };
        match self {
            Self::Dotenv16 | Self::Envs0 => ascii_with(b"_.-"),
            Self::NodeParseEnv => {
                let trimmed = key.trim_matches([' ', '\t', '\n']);
                !key.is_empty()
                    && trimmed == key
                    && !key.contains(['=', '\n', '\r'])
                    && !key.starts_with('#')
                    && !key.starts_with("export ")
            }
            Self::Compose => ascii_with(b"_.-[]"),
            Self::ComposeRaw => {
                !key.is_empty()
                    && !key.starts_with('#')
                    && key.bytes().all(|b| b.is_ascii_graphic() && b != b'=')
            }
            Self::DirenvDotenv => ascii_with(b"_."),
            Self::Systemd => ascii_with(b"_") && !key.starts_with(|c: char| c.is_ascii_digit()),
            Self::EnvrcLiteral => envrc::accepts_key(key),
            Self::DevcontainerJson => devcontainer::accepts_key(key),
        }
    }
}
