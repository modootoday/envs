//! Findings: what a dialect skipped or refused, by line and code, never by text.

/// Why a line was reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FindingCode {
    /// The reference reader ignores this line without an error.
    SkippedLine,
    /// envs 0.x: a line with no `=`.
    NotEnvLine,
    /// envs 0.x: nothing before `=`.
    EmptyKey,
    /// envs 0.x: a key outside `[A-Za-z0-9_.-]`.
    InvalidKey,
    /// envs 0.x: a quote that never closes; the rest of the file is not read.
    UnterminatedQuote,
    /// envs 0.x: text after a closing quote that is not a comment.
    TrailingContent,
    /// An edit had to change the quote style of a value to keep it readable.
    QuoteStyleChanged,
    /// An assignment to __proto__, which no reference reader stores; it is not read.
    ReservedKey,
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
        }
    }
}

/// A reported line. It carries a one-based line number and a code, never the line's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Finding {
    pub line: u32,
    pub code: FindingCode,
}
