//! Expansion stages: a pass over parsed entries that resolves variable references the way a
//! named tool does. A stage never changes a document; it returns new values. The caller
//! supplies the environment, and envs never reads its own process environment here. envs
//! runs no command substitution and decrypts nothing: such text stays literal, with a finding.

mod compose;
mod devcontainer;
mod direnv;
mod dotenv_expand10;
mod dotenv_expand13;
mod js;
mod work;

use std::collections::HashSet;
use std::fmt;

use work::Work;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, QuoteStyle};
use crate::finding::FindingCode;

/// An expansion stage, named by a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Expansion {
    /// Values are taken as the dialect reads them, as systemd `EnvironmentFile=` does.
    None,
    /// dotenv-expand 10.0.0, which Next.js bundles: forward references resolve.
    DotenvExpand10,
    /// dotenv-expand 13.0.0, whose `lib/main.js` 12.0.2 and 12.0.3 share byte for byte:
    /// no forward references, and an empty value counts as unset.
    DotenvExpand13,
    /// The template syntax of compose-go 2.18.0, applied as its dotenv parser applies it.
    Compose,
    /// direnv 2.38.2 `pkg/dotenv`, which expands as it parses.
    Direnv,
    /// The variable substitution of the Dev Containers CLI 0.93.0.
    Devcontainer,
}

/// The environment a stage reads, which the caller supplies.
pub trait Lookup {
    fn get(&self, name: &str) -> Option<Zeroizing<String>>;
}

impl<F> Lookup for F
where
    F: Fn(&str) -> Option<Zeroizing<String>>,
{
    fn get(&self, name: &str) -> Option<Zeroizing<String>> {
        self(name)
    }
}

/// What a tool knows besides the environment: the host and container folders and the
/// container id for the Dev Containers CLI, and the directory of each unit for direnv. A
/// variable whose value is missing here is reported. Build one from Default and set fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostContext {
    pub local_workspace_folder: Option<String>,
    pub container_workspace_folder: Option<String>,
    pub devcontainer_id: Option<String>,
    /// The CLI lower-cases variable names on Windows; the lookup must then ignore case.
    pub windows: bool,
    /// The absolute directory of each unit's file, by unit index. direnv sets PWD to it
    /// before it reads the file.
    pub unit_directories: Vec<String>,
}

impl HostContext {
    /// An empty context, the same as Default.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// A point a stage reported, located by unit, entry and line; it never carries text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExpansionFinding {
    pub unit: usize,
    pub entry: usize,
    pub line: u32,
    pub code: FindingCode,
}

/// Why a stage refused its input: the reference fails on it, never stops, or reads it in a
/// way envs does not follow. It carries no text of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpansionError(pub ExpansionFinding);

impl fmt::Display for ExpansionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let at = self.0;
        write!(
            f,
            "unit {} line {} refused: {}",
            at.unit,
            at.line,
            at.code.name()
        )
    }
}

impl std::error::Error for ExpansionError {}

/// The values a stage produced, one slot per entry of each unit, and its findings.
pub struct Expanded {
    values: Vec<Vec<Option<Zeroizing<String>>>>,
    findings: Vec<ExpansionFinding>,
}

impl Expanded {
    /// The value of an entry, or None when a later entry of the same key replaced it before
    /// the reference read it.
    #[must_use]
    pub fn value(&self, unit: usize, entry: usize) -> Option<&Zeroizing<String>> {
        self.values.get(unit)?.get(entry)?.as_ref()
    }

    /// The slots of one unit, in the order of its entries.
    #[must_use]
    pub fn unit(&self, unit: usize) -> &[Option<Zeroizing<String>>] {
        self.values.get(unit).map_or(&[], Vec::as_slice)
    }

    /// Findings in the order the stage met them.
    #[must_use]
    pub fn findings(&self) -> &[ExpansionFinding] {
        &self.findings
    }
}

impl fmt::Debug for Expanded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Expanded")
            .field("units", &self.values.len())
            .field("findings", &self.findings)
            .finish_non_exhaustive()
    }
}

impl Expansion {
    pub const ALL: [Self; 6] = [
        Self::None,
        Self::DotenvExpand10,
        Self::DotenvExpand13,
        Self::Compose,
        Self::Direnv,
        Self::Devcontainer,
    ];

    /// Stable name used in profiles and in the conformance corpus.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::DotenvExpand10 => "dotenv-expand-10",
            Self::DotenvExpand13 => "dotenv-expand-13",
            Self::Compose => "compose",
            Self::Direnv => "direnv",
            Self::Devcontainer => "devcontainer",
        }
    }

    /// Reads a stage name; `dotenv-expand-12` names the 13 stage, whose code it shares.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        if name == "dotenv-expand-12" {
            return Some(Self::DotenvExpand13);
        }
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    /// Expands units in the order the reference reads them. A unit is what one call of the
    /// reference reads: one parsed object for dotenv-expand, one file for compose-go and
    /// direnv, one configuration for the Dev Containers CLI. State the reference carries from
    /// one call to the next, such as the process environment dotenv-expand writes, is carried.
    ///
    /// # Errors
    /// `ExpansionError` when the reference fails on a unit, would not stop, or reads it in a
    /// way envs does not follow; no values are returned then.
    pub fn expand(
        self,
        units: &[Vec<&Entry>],
        env: &dyn Lookup,
        host: &HostContext,
    ) -> Result<Expanded, ExpansionError> {
        let mut out = Out::new(units);
        if self != Self::None {
            flag_literals(units, &mut out);
        }
        let input = units.iter().flatten().map(|e| e.value().len()).sum();
        let mut work = Work::new(input);
        match self {
            Self::None => {
                for (u, unit) in units.iter().enumerate() {
                    for (i, entry) in unit.iter().enumerate() {
                        out.set(u, i, entry.value().clone());
                    }
                }
            }
            Self::DotenvExpand10 => dotenv_expand10::run(units, env, &mut work, &mut out)?,
            Self::DotenvExpand13 => dotenv_expand13::run(units, env, &mut work, &mut out)?,
            Self::Compose => compose::run(units, env, &mut work, &mut out)?,
            Self::Direnv => direnv::run(units, env, host, &mut work, &mut out)?,
            Self::Devcontainer => devcontainer::run(units, env, host, &mut out)?,
        }
        Ok(Expanded {
            values: out.values,
            findings: out.findings,
        })
    }

    /// Expands documents with every entry of each in file order, one unit per document.
    ///
    /// # Errors
    /// As `expand`.
    pub fn expand_documents(
        self,
        documents: &[&Document],
        env: &dyn Lookup,
        host: &HostContext,
    ) -> Result<Expanded, ExpansionError> {
        let units: Vec<Vec<&Entry>> = documents
            .iter()
            .map(|d| d.entries().iter().collect())
            .collect();
        self.expand(&units, env, host)
    }
}

/// Command substitution and encrypted values are never evaluated; their text stays literal.
/// The check is lexical: a single-quoted value, and a $( after a backslash or another $, are
/// not reported.
fn flag_literals(units: &[Vec<&Entry>], out: &mut Out) {
    for (u, unit) in units.iter().enumerate() {
        for (i, entry) in unit.iter().enumerate() {
            let value = entry.value();
            let at = Site::of(u, i, entry);
            if entry.quote() != QuoteStyle::Single && looks_like_command(value) {
                out.find(at, FindingCode::CommandSubstitution);
            }
            if value.starts_with("encrypted:") {
                out.find(at, FindingCode::EncryptedValue);
            }
        }
    }
}

fn looks_like_command(value: &str) -> bool {
    let b = value.as_bytes();
    let opens = (0..b.len().saturating_sub(1))
        .any(|k| b[k] == b'$' && b[k + 1] == b'(' && (k == 0 || !matches!(b[k - 1], b'\\' | b'$')));
    opens || value.contains('`')
}

/// Appends to a secret buffer. Growing moves the text to a new buffer and zeroes the old one,
/// where String growth would leave the old allocation as it was.
pub(crate) fn push(buf: &mut Zeroizing<String>, text: &str) {
    let need = buf.len() + text.len();
    if need > buf.capacity() {
        let mut grown = Zeroizing::new(String::with_capacity(need.max(buf.capacity() * 2)));
        grown.push_str(buf);
        *buf = grown;
    }
    buf.push_str(text);
}

/// Where a stage is: the entry it reads.
#[derive(Clone, Copy)]
pub(crate) struct Site {
    unit: usize,
    entry: usize,
    line: u32,
}

impl Site {
    fn of(unit: usize, entry: usize, e: &Entry) -> Self {
        Self {
            unit,
            entry,
            line: e.lines().first,
        }
    }

    fn finding(self, code: FindingCode) -> ExpansionFinding {
        ExpansionFinding {
            unit: self.unit,
            entry: self.entry,
            line: self.line,
            code,
        }
    }

    fn refuse(self, code: FindingCode) -> ExpansionError {
        ExpansionError(self.finding(code))
    }
}

/// The values and findings a stage builds; a finding is kept once per entry and code.
pub(crate) struct Out {
    values: Vec<Vec<Option<Zeroizing<String>>>>,
    findings: Vec<ExpansionFinding>,
    seen: HashSet<ExpansionFinding>,
}

impl Out {
    fn new(units: &[Vec<&Entry>]) -> Self {
        Self {
            values: units.iter().map(|u| vec![None; u.len()]).collect(),
            findings: Vec::new(),
            seen: HashSet::new(),
        }
    }

    fn set(&mut self, unit: usize, entry: usize, value: Zeroizing<String>) {
        self.values[unit][entry] = Some(value);
    }

    fn get(&self, unit: usize, entry: usize) -> Option<&Zeroizing<String>> {
        self.values[unit][entry].as_ref()
    }

    fn find(&mut self, at: Site, code: FindingCode) {
        let f = at.finding(code);
        if self.seen.insert(f) {
            self.findings.push(f);
        }
    }
}

/// The text of a missing variable.
fn empty() -> Zeroizing<String> {
    Zeroizing::new(String::new())
}
