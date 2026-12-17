//! Findings: what a dialect skipped or refused, by line and code, never by text.

/// Why a line was reported, or why an input was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FindingCode {
    /// The reference reader ignores this line without an error.
    SkippedLine,
    /// envs 0.x: a line with no `=`.
    NotEnvLine,
    /// Nothing before the separator: envs 0.x reports it; Compose and its raw format fail.
    EmptyKey,
    /// A key the reference does not take: envs 0.x reports it, Compose and its raw format
    /// fail, and systemd drops the assignment.
    InvalidKey,
    /// A quote that never closes: envs 0.x stops reading; Compose and direnv fail.
    UnterminatedQuote,
    /// envs 0.x: text after a closing quote that is not a comment.
    TrailingContent,
    /// An edit had to change the quote style of a value to keep it readable.
    QuoteStyleChanged,
    /// An assignment to __proto__, which no JavaScript reference reader stores; it is not read.
    ReservedKey,
    /// Compose and its raw format: a key with no value takes the value of the same name
    /// from the environment, and is left out when there is none.
    InheritedKey,
    /// direnv: a line its grammar does not match, which fails the whole file.
    InvalidLine,
    /// systemd: a NUL byte, which fails the whole file.
    NulByte,
    /// Compose raw format: a line of 64 KiB or more, which fails the whole file.
    LineTooLong,
    /// Compose: a `$` that does not start a valid template, which fails the whole file.
    InvalidTemplate,
    /// systemd: a file more than 64 KiB past 64 MiB minus one byte, which fails to load.
    FileTooLarge,
    /// systemd: an assignment longer than the smallest `ARG_MAX` allows; whether systemd
    /// keeps it depends on the host, so envs refuses it.
    AssignmentTooLong,
    /// envs could not confirm how the reference reads this input, so it refuses it.
    Unconfirmed,
}

impl FindingCode {
    /// Stable name used in reports and in the conformance corpus.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::SkippedLine => "skipped-line",
            Self::NotEnvLine => "not-env-line",
            Self::EmptyKey => "empty-key",
            Self::InvalidKey => "invalid-key",
            Self::UnterminatedQuote => "unterminated-quote",
            Self::TrailingContent => "trailing-content",
            Self::QuoteStyleChanged => "quote-style-changed",
            Self::ReservedKey => "reserved-key",
            Self::InheritedKey => "inherited-key",
            Self::InvalidLine => "invalid-line",
            Self::NulByte => "nul-byte",
            Self::LineTooLong => "line-too-long",
            Self::InvalidTemplate => "invalid-template",
            Self::FileTooLarge => "file-too-large",
            Self::AssignmentTooLong => "assignment-too-long",
            Self::Unconfirmed => "unconfirmed",
        }
    }
}

/// A reported line. It carries a one-based line number and a code, never the line's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Finding {
    pub line: u32,
    pub code: FindingCode,
}
