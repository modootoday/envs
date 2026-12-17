//! Readers and writers for standard env layouts.
//!
//! A dialect parses bytes into a Document, a syntax tree that keeps every byte, so printing
//! an unedited document gives back its input. Values are held in zeroizing buffers and
//! never appear in Debug output, errors or findings.

mod cst;
mod dialect;
mod edit;
mod finding;
mod quote;
mod text;
mod tile;

pub use cst::{Document, Entry, Include, LineSpan, Node, NodeKind, QuoteStyle};
pub use dialect::{Dialect, ParseError};
pub use edit::EditError;
pub use finding::{Finding, FindingCode};

/// Version of the envs engine this crate was built with.
#[must_use]
pub fn engine_version() -> &'static str {
    envs_core::VERSION
}
