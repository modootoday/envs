//! What a profile reads: a project tree the caller implements, and the caller's parameters.
//! The library opens no file and reads no process variable of its own.

use std::collections::BTreeMap;
use std::fmt;

use zeroize::Zeroizing;

use crate::expand::HostContext;

/// What a path names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    /// A named pipe, which Vite and Next.js read like a file.
    Fifo,
    Dir,
    Other,
}

/// Why the caller could not read a file. It carries no text of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadError;

/// A project tree. Paths are relative to the project root and use `/`; an absolute path,
/// which only systemd uses, starts with `/`. The root itself is the empty path.
pub trait Tree {
    /// What the path names, following links; None when nothing is there.
    fn kind(&self, path: &str) -> Option<Kind>;

    /// The names in a directory, in any order; empty when it is not a directory.
    fn list(&self, dir: &str) -> Vec<String>;

    /// The bytes of a file.
    ///
    /// # Errors
    /// `ReadError` when the file cannot be read.
    fn read(&self, path: &str) -> Result<Zeroizing<Vec<u8>>, ReadError>;
}

/// A file named by the caller, such as a Compose `env_file` entry or a systemd
/// `EnvironmentFile=` value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRef {
    pub path: String,
    /// False for Compose `required: false`; systemd items carry this in their `-` prefix.
    pub required: bool,
    /// Compose `format: raw`: the docker CLI reader, with no interpolation.
    pub raw: bool,
}

impl FileRef {
    #[must_use]
    pub fn new(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            required: true,
            raw: false,
        }
    }
}

/// One key of a caller overlay. A key with no value is a bare name, as in Compose
/// `environment: [FOO]`.
pub struct OverlayEntry {
    pub key: String,
    pub value: Option<Zeroizing<String>>,
}

impl fmt::Debug for OverlayEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlayEntry")
            .field("key", &self.key)
            .field("set", &self.value.is_some())
            .finish_non_exhaustive()
    }
}

/// What the caller knows about the run: parameters, file lists, overlays read from
/// configuration files, and the names of the process variables.
#[derive(Debug, Default)]
pub struct Inputs {
    pub values: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
    pub files: BTreeMap<String, Vec<FileRef>>,
    pub overlays: BTreeMap<String, Vec<OverlayEntry>>,
    /// The names in the process environment, for the layouts that take every process
    /// variable; values are always read through the lookup.
    pub process_names: Vec<String>,
    /// What the Dev Containers CLI knows besides the environment.
    pub host: HostContext,
}

impl Inputs {
    /// Sets a parameter.
    #[must_use]
    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.values.insert(name.to_owned(), value.to_owned());
        self
    }
}
