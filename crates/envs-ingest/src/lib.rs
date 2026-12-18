//! Readers and writers for standard env layouts.
//!
//! A dialect parses bytes into a Document, a syntax tree that keeps every byte, so printing
//! an unedited document gives back its input. Values are held in zeroizing buffers and
//! never appear in Debug output, errors or findings. An expansion stage resolves variable
//! references in the values afterwards, the way a named tool does. A profile says which
//! files a tool reads and who wins; `profile` resolves it over a caller's tree and merges.

mod cst;
mod dialect;
mod edit;
mod expand;
mod finding;
pub mod profile;
mod quote;
mod text;
mod tile;

pub use cst::{Document, Entry, Include, LineSpan, Node, NodeKind, QuoteStyle};
pub use dialect::{Dialect, ParseError};
pub use edit::EditError;
pub use expand::{Expanded, Expansion, ExpansionError, ExpansionFinding, HostContext, Lookup};
pub use finding::{Finding, FindingCode};

/// Version of the envs engine this crate was built with.
#[must_use]
pub fn engine_version() -> &'static str {
    envs_core::VERSION
}
