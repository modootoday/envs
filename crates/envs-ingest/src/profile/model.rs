//! The profile data model. A profile names targets; a target names stages of files in load
//! order, a merge rule, a process environment rank and an expansion plan. Built-in profiles
//! are const data of these types; a project profile borrows the same types from its own store.

use crate::dialect::Dialect;
use crate::expand::Expansion;
use crate::finding::FindingCode;

/// The tool a profile follows, at the version its rules were read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference<'p> {
    pub tool: &'p str,
    pub version: &'p str,
    pub published: &'p str,
}

/// A layout: which files a tool reads, where, in what order, and who wins.
#[derive(Clone, Copy, Debug)]
pub struct Profile<'p> {
    pub name: &'p str,
    pub reference: Reference<'p>,
    pub params: &'p [Param<'p>],
    pub lists: &'p [ListParam<'p>],
    pub detect: &'p [Signal<'p>],
    /// Parameter values that refuse every target: the tool fails on them, or envs does not
    /// follow how the tool reads them.
    pub refuse: &'p [Refusal<'p>],
    pub targets: &'p [Target<'p>],
}

/// A condition under which a profile refuses, with the code it reports and the parameter.
#[derive(Clone, Copy, Debug)]
pub struct Refusal<'p> {
    pub when: Cond<'p>,
    pub code: FindingCode,
    pub param: &'p str,
}

/// Where a parameter takes its value when neither the caller nor the environment gives one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback<'p> {
    /// The parameter stays unset.
    Unset,
    /// A fixed value.
    Value(&'p str),
    /// A fixed value the tool reads from code envs does not run; using it raises
    /// `assumed-default`.
    Assumed(&'p str),
    /// The value of another parameter.
    Param(&'p str),
    /// A value chosen by another parameter: the first case whose key matches, else `otherwise`.
    Map {
        param: &'p str,
        cases: &'p [(&'p str, &'p str)],
        otherwise: &'p str,
    },
}

/// A text parameter, such as a mode or an environment name.
#[derive(Clone, Copy, Debug)]
pub struct Param<'p> {
    pub name: &'p str,
    /// Process variables read, in order, when the caller gives no value.
    pub env: &'p [&'p str],
    /// When not empty, only these values of a process variable count; others are ignored.
    pub env_values: &'p [&'p str],
    /// A process variable value is lower-cased before it is compared.
    pub env_fold_case: bool,
    /// Renames applied to a value read from a process variable.
    pub env_aliases: &'p [(&'p str, &'p str)],
    pub fallback: Fallback<'p>,
}

/// A list parameter, such as several file paths or client prefixes.
#[derive(Clone, Copy, Debug)]
pub struct ListParam<'p> {
    pub name: &'p str,
    /// Process variables read, in order, when the caller gives no list.
    pub env: &'p [&'p str],
    /// How a process variable splits into items; None keeps it as one item.
    pub split: Option<char>,
    pub fallback: &'p [&'p str],
    /// The fallback is read from code envs does not run; using it raises `assumed-default`.
    pub assumed: bool,
    /// Item values the tool refuses.
    pub forbidden: &'p [&'p str],
}

/// A condition over parameters, checked when the plan is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond<'p> {
    Always,
    Never,
    /// The parameter has a value.
    Set(&'p str),
    /// The parameter has no value.
    Unset(&'p str),
    /// The parameter has this value.
    Is(&'p str, &'p str),
    /// The parameter has no value, or another one.
    Not(&'p str, &'p str),
    /// The parameter reads as true: set, and not `false`, `0`, `no`, `off` or empty.
    True(&'p str),
    /// The parameter is unset or reads as false.
    False(&'p str),
    /// The list parameter has items.
    Listed(&'p str),
    /// The list parameter has no items.
    Unlisted(&'p str),
    All(&'p [Cond<'p>]),
}

/// What the tool does when a named file is missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// Passed over in silence.
    Skip,
    /// Passed over with a `missing-file` finding; the other files still load.
    Warn,
    /// The tool fails; the target is refused.
    Fail,
}

/// One file of a stage. The path is relative to the target's base and may hold `{param}`.
#[derive(Clone, Copy, Debug)]
pub struct FileRule<'p> {
    pub path: &'p str,
    pub when: Cond<'p>,
    pub dialect: Dialect,
    pub expansion: Expansion,
}

/// How a list item names a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemForm {
    /// A path relative to the base, or absolute.
    Path,
    /// A systemd `EnvironmentFile=` value: absolute, `-` makes it optional, an empty value
    /// clears the files before it, and a glob in the last component reads every match.
    Systemd,
}

/// A step of a target, in load order.
#[derive(Clone, Copy, Debug)]
pub enum Stage<'p> {
    /// Every listed file that exists, in order. `base` names a directory parameter that
    /// replaces the target's base; `pending` marks a stage whose reading is not yet confirmed,
    /// which raises `unconfirmed` whenever it contributes a file.
    Files {
        when: Cond<'p>,
        base: Option<&'p str>,
        files: &'p [FileRule<'p>],
        missing: Missing,
        pending: bool,
    },
    /// The first listed file that exists, and no other.
    FirstExisting {
        when: Cond<'p>,
        files: &'p [FileRule<'p>],
    },
    /// Read only when no earlier stage of the target found a file.
    Fallback {
        when: Cond<'p>,
        files: &'p [FileRule<'p>],
    },
    /// The files a list parameter or a caller list names, in order.
    List {
        when: Cond<'p>,
        base: Option<&'p str>,
        list: &'p str,
        form: ItemForm,
        dialect: Dialect,
        expansion: Expansion,
        missing: Missing,
    },
    /// The `.env` and `.env.d` layers of `@modootoday/envs-config`.
    Scopes { dialect: Dialect },
    /// The nearest directory holding one of `names`, from the `cwd` parameter up to the root;
    /// its rc file is read in statement order and its dotenv calls load further files.
    Script {
        names: &'p [FileRule<'p>],
        include_dialect: Dialect,
        include_expansion: Expansion,
    },
    /// One object of a configuration file: the first of `files` that exists.
    Config {
        files: &'p [&'p str],
        scope: &'p str,
        dialect: Dialect,
        expansion: Expansion,
    },
}

/// Which definition of a key wins among the files of a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Merge {
    First,
    Last,
}

/// Where the process environment ranks against the files of a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rank {
    /// A key present in the process environment wins, even when its value is empty.
    Above,
    /// A key with a non-empty process value wins.
    AboveIfNonEmpty,
    /// The files win.
    Below,
    /// The process environment is not consulted.
    Ignored,
}

/// A rule fixed by the profile, or switched by a parameter that reads as true.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Switch<'p, T> {
    Fixed(T),
    By { param: &'p str, on: T, off: T },
}

/// What an expansion unit is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// One unit per file, in load order; state carries from one to the next.
    PerFile,
    /// One unit: the merged object, each key once at its first position with its winning value.
    Merged,
}

/// Where expansion and inherited keys look names up, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source<'p> {
    Process,
    /// The process environment, when the parameter reads as true.
    ProcessIf(&'p str),
    /// The merged values of an earlier target of the same profile.
    Target(&'p str),
    /// A caller overlay, such as the Compose service `environment:`.
    Overlay(&'p str),
}

/// A tag put on keys that a tool hands to a client bundle; it never filters what loads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exposure<'p> {
    /// The list parameter that holds the prefixes.
    pub prefixes: &'p str,
    pub tag: &'p str,
    /// Every prefixed process variable overwrites the exposed value, even an empty one.
    pub process_overlay: bool,
}

/// Which entries count as a file when a stage looks for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accept {
    /// Regular files only; anything else counts as absent.
    File,
    /// Regular files and named pipes.
    FileOrFifo,
    /// Anything that exists; a path that is not a file refuses the target with `unconfirmed`,
    /// as the tool would try to read it.
    Any,
}

/// One environment a tool builds, such as the Compose project or a Compose service.
#[derive(Clone, Copy, Debug)]
pub struct Target<'p> {
    pub name: &'p str,
    /// The parameter naming the directory files are relative to, from the project root;
    /// None for the root itself.
    pub base: Option<&'p str>,
    pub stages: &'p [Stage<'p>],
    pub accept: Accept,
    /// When no file of the target exists, the tool fails with `no-files`.
    pub require_any: bool,
    /// A parameter naming an expansion stage that replaces the stage of every file.
    pub expansion_param: Option<&'p str>,
    pub merge: Switch<'p, Merge>,
    pub process: Switch<'p, Rank>,
    /// Files from stages before this index never meet the process environment, as wrangler
    /// reads `.dev.vars` without it.
    pub process_from: usize,
    /// When true, every process variable the caller names joins the target.
    pub process_keys: Cond<'p>,
    pub unit: Unit,
    pub lookup: &'p [Source<'p>],
    /// Caller overlays ranked above every file, highest last.
    pub above: &'p [&'p str],
    /// Caller overlays or earlier targets ranked below every file, lowest first.
    pub below: &'p [Source<'p>],
    pub exposure: Option<Exposure<'p>>,
    /// When the list parameter is given, only keys in it or in a `below` source are kept.
    pub keep_only: Option<&'p str>,
    /// Keys only: values are never kept, as for an example file.
    pub keys_only: bool,
    /// A file with any finding refuses the whole target, as envs 0.x reads.
    pub all_or_nothing: bool,
}

/// Evidence that a project uses a layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal<'p> {
    /// A file or directory at this path from the project root.
    Path(&'p str),
    /// A root entry whose name ends with this suffix, such as `.service`.
    Suffix(&'p str),
    /// A root entry whose name starts with this prefix, such as `.dev.vars`.
    Prefix(&'p str),
    /// A dependency named in the root `package.json`.
    Package(&'p str),
    /// A `devcontainer.json` one level below `.devcontainer`.
    Nested(&'p str, &'p str),
}
