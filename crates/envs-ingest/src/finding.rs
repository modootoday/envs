//! Findings: what a dialect or an expansion stage skipped or refused, by line and code,
//! never by text.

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
    /// devcontainer: `${localEnv}` or `${containerEnv}` with no name, which the CLI fails on.
    InvalidTemplate,
    /// systemd: a file more than 64 KiB past 64 MiB minus one byte, which fails to load.
    FileTooLarge,
    /// systemd: an assignment longer than the smallest `ARG_MAX` allows; whether systemd
    /// keeps it depends on the host, so envs refuses it.
    AssignmentTooLong,
    /// envs could not confirm how the reference reads this input, so it refuses it.
    Unconfirmed,
    /// envrc: a line envs does not evaluate, so it takes nothing from it; bash still runs it.
    NotReadable,
    /// envrc: an export of a name that bash or direnv sets, guards or leaves out of the
    /// environment, so the value written is not the value loaded.
    SpecialVariable,
    /// devcontainer: input the reference JSONC parser reports an error for.
    InvalidJson,
    /// devcontainer: an environment object, or a value in one, of a type the schema does
    /// not allow.
    InvalidValue,
    /// devcontainer: a containerEnv value with a control character, which the Dev Containers
    /// CLI does not hand to the container unchanged; the value is still read as written.
    AlteredByTool,
    /// Expansion: a reference to a variable that is not set, which became empty text.
    UnsetVariable,
    /// Compose expansion: `?` or `:?` on a variable that is missing, which fails the file.
    RequiredVariable,
    /// Expansion: command substitution or a backtick, kept as literal text; envs never runs it.
    CommandSubstitution,
    /// Expansion: an `encrypted:` value, kept as literal text; envs never decrypts it.
    EncryptedValue,
    /// devcontainer expansion: `${containerEnv:...}`, which only the container can resolve;
    /// envs keeps it as literal text.
    ContainerVariable,
    /// devcontainer expansion: a variable the CLI does not know, or one the caller gave envs
    /// no value for; it stays as literal text.
    UnresolvedVariable,
    /// dotenv-expand 13: a reference that leads back to a text already seen, which the
    /// reference replaces with its default.
    CyclicReference,
    /// Expansion: the reference would not stop, or would take more steps than envs follows.
    ExpansionLimit,
    /// dotenv-expand: a key or a reference named after a member every JavaScript object
    /// inherits, such as constructor, which the reference mishandles.
    ReservedName,
    /// Profile: a file the layout names is missing; the tool fails, or warns and goes on.
    MissingFile,
    /// Profile: no file of the layout exists, which the tool reports as an error.
    NoFiles,
    /// Profile: a parameter value the tool refuses, such as the Vite mode `local`.
    ForbiddenParameter,
    /// Profile: a parameter envs cannot read without running code took its documented default.
    AssumedDefault,
    /// envs-scopes: a file name segment that is neither an environment, a domain nor `local`;
    /// the reference skips the file.
    UnknownLayer,
    /// Profile: a file the reference would read is passed over, such as a second
    /// devcontainer configuration.
    IgnoredFile,
    /// Profile: a path the tool refuses because it is not absolute.
    RelativePath,
    /// Profile: a file whose bytes are not UTF-8.
    NotUtf8,
    /// Profile: the caller could not read a file the layout names.
    ReadFailed,
    /// Profile: a file the dialect refused; the code of the refusal is reported with it.
    FileRefused,
    /// example: a line with a key and no separator, which declares nothing.
    NotDeclaration,
    /// example: a key declared twice.
    DuplicateKey,
    /// Profile: a key that looks like a secret carries a prefix the tool exposes to clients.
    ClientExposure,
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
            Self::NotReadable => "not-readable",
            Self::SpecialVariable => "special-variable",
            Self::InvalidJson => "invalid-json",
            Self::InvalidValue => "invalid-value",
            Self::AlteredByTool => "altered-by-tool",
            Self::UnsetVariable => "unset-variable",
            Self::RequiredVariable => "required-variable",
            Self::CommandSubstitution => "command-substitution",
            Self::EncryptedValue => "encrypted-value",
            Self::ContainerVariable => "container-variable",
            Self::UnresolvedVariable => "unresolved-variable",
            Self::CyclicReference => "cyclic-reference",
            Self::ExpansionLimit => "expansion-limit",
            Self::ReservedName => "reserved-name",
            Self::MissingFile => "missing-file",
            Self::NoFiles => "no-files",
            Self::ForbiddenParameter => "forbidden-parameter",
            Self::AssumedDefault => "assumed-default",
            Self::UnknownLayer => "unknown-layer",
            Self::IgnoredFile => "ignored-file",
            Self::RelativePath => "relative-path",
            Self::NotUtf8 => "not-utf8",
            Self::ReadFailed => "read-failed",
            Self::FileRefused => "file-refused",
            Self::NotDeclaration => "not-declaration",
            Self::DuplicateKey => "duplicate-key",
            Self::ClientExposure => "client-exposure",
        }
    }
}

/// A reported line. It carries a one-based line number and a code, never the line's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Finding {
    pub line: u32,
    pub code: FindingCode,
}
