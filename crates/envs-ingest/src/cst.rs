//! The lossless syntax tree: nodes tile the source bytes, so printing is concatenation.

use std::collections::HashMap;
use std::fmt;
use std::ops::Range;

use zeroize::Zeroizing;

use crate::dialect::Dialect;
use crate::finding::Finding;

/// How a value was written in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuoteStyle {
    Bare,
    Single,
    Double,
    Backtick,
}

impl QuoteStyle {
    /// Stable name used in the conformance corpus.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Bare => "bare",
            Self::Single => "single",
            Self::Double => "double",
            Self::Backtick => "backtick",
        }
    }
}

/// First and last one-based line of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineSpan {
    pub first: u32,
    pub last: u32,
}

/// What a node of the tree holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    /// Whitespace only.
    Blank,
    /// A comment line.
    Comment,
    /// A line the dialect does not read; it has a finding.
    Skipped,
    /// An assignment; the index points into the document's entries.
    Entry(usize),
}

/// A run of whole lines of the source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub(crate) span: Range<usize>,
    pub kind: NodeKind,
    pub lines: LineSpan,
}

/// One assignment as the dialect reads it.
pub struct Entry {
    pub(crate) key: String,
    pub(crate) value: Zeroizing<String>,
    pub(crate) quote: QuoteStyle,
    /// systemd: the value joins several quoted or bare parts, so no one style rewrites it.
    pub(crate) concatenated: bool,
    pub(crate) exported: bool,
    pub(crate) lines: LineSpan,
    /// Source bytes to replace when the value changes, quotes included.
    pub(crate) value_span: Range<usize>,
    /// Whole lines the entry occupies, terminator included.
    pub(crate) span: Range<usize>,
}

impl Entry {
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The decoded value. Callers must not print it.
    #[must_use]
    pub fn value(&self) -> &Zeroizing<String> {
        &self.value
    }

    /// The style of the value, or of its first part when systemd joins several parts.
    #[must_use]
    pub fn quote(&self) -> QuoteStyle {
        self.quote
    }

    #[must_use]
    pub fn exported(&self) -> bool {
        self.exported
    }

    #[must_use]
    pub fn lines(&self) -> LineSpan {
        self.lines
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("key", &self.key)
            .field("value", &"<redacted>")
            .field("quote", &self.quote)
            .field("exported", &self.exported)
            .field("lines", &self.lines)
            .finish_non_exhaustive()
    }
}

/// A parsed env file that keeps every byte of its source.
pub struct Document {
    pub(crate) dialect: Dialect,
    pub(crate) source: Zeroizing<Vec<u8>>,
    pub(crate) nodes: Vec<Node>,
    pub(crate) entries: Vec<Entry>,
    pub(crate) findings: Vec<Finding>,
    /// Findings raised by edits; kept across the re-parse each edit does.
    pub(crate) edit_findings: Vec<Finding>,
}

impl Document {
    #[must_use]
    pub fn dialect(&self) -> Dialect {
        self.dialect
    }

    /// Every assignment in file order, duplicates included.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The entry that wins for a key: the last one in the file, in every dialect here.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Entry> {
        self.entries.iter().rev().find(|e| e.key == key)
    }

    /// Winning entries, one per key, in order of each key's first appearance.
    #[must_use]
    pub fn resolved(&self) -> Vec<&Entry> {
        let mut slots: HashMap<&str, usize> = HashMap::new();
        let mut out: Vec<&Entry> = Vec::new();
        for entry in &self.entries {
            if let Some(&i) = slots.get(entry.key.as_str()) {
                out[i] = entry;
            } else {
                slots.insert(&entry.key, out.len());
                out.push(entry);
            }
        }
        out
    }

    /// Nodes in source order; together they cover the whole source.
    #[must_use]
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// Parse findings followed by edit findings.
    #[must_use]
    pub fn findings(&self) -> Vec<Finding> {
        let mut out = self.findings.clone();
        out.extend_from_slice(&self.edit_findings);
        out
    }

    /// True when the source starts with a UTF-8 byte order mark.
    #[must_use]
    pub fn has_bom(&self) -> bool {
        self.source.starts_with(&[0xEF, 0xBB, 0xBF])
    }

    /// The document as bytes: the concatenation of its nodes.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.source.len()));
        for node in &self.nodes {
            out.extend_from_slice(&self.source[node.span.clone()]);
        }
        out
    }
}

impl fmt::Debug for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Document")
            .field("dialect", &self.dialect)
            .field("bytes", &self.source.len())
            .field("entries", &self.entries)
            .field("findings", &self.findings())
            .finish_non_exhaustive()
    }
}
