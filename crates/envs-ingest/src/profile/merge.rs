//! The merge: each planned file is read through the caller's tree, parsed by its dialect and
//! expanded by its stage; then files, overlays and the process environment are ranked as the
//! tool ranks them. Every value carries where it came from; no value reaches a finding.

use std::collections::HashMap;
use std::fmt;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, LineSpan};
use crate::dialect::{Dialect, ParseError};
use crate::expand::{Expansion, ExpansionFinding, Lookup};
use crate::finding::FindingCode;

use super::model::{Merge, Rank, Source, Unit};
use super::path;
use super::plan::{LayoutFinding, Plan, PlannedFile, TargetPlan};
use super::tree::{Inputs, Kind, Tree};

/// Where a file value was defined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    pub profile: String,
    /// Relative to the project root, or absolute for systemd.
    pub path: String,
    pub dialect: Dialect,
    pub lines: LineSpan,
}

/// Where the winning value of a key came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    File(Provenance),
    /// The process environment the caller supplied.
    Process,
    /// A caller overlay, by name.
    Overlay(String),
    /// An earlier target of the same profile, by name.
    Target(String),
}

/// A key as the tool sees it, with its winning value.
pub struct Value {
    pub key: String,
    /// Empty for a keys-only target. Callers must not print it.
    pub value: Zeroizing<String>,
    pub origin: Origin,
    /// The exposure tag, such as `client`, when the key carries an exposed prefix.
    pub exposure: Option<String>,
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Value")
            .field("key", &self.key)
            .field("value", &"<redacted>")
            .field("origin", &self.origin)
            .field("exposure", &self.exposure)
            .finish_non_exhaustive()
    }
}

/// The values of one target, in order of each key's first appearance.
#[derive(Debug)]
pub struct MergedTarget {
    pub name: String,
    pub values: Vec<Value>,
    pub refused: Option<FindingCode>,
}

impl MergedTarget {
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.values.iter().find(|v| v.key == key)
    }
}

/// The result of a merge.
#[derive(Debug)]
pub struct Merged {
    pub targets: Vec<MergedTarget>,
    pub findings: Vec<LayoutFinding>,
}

impl Merged {
    #[must_use]
    pub fn target(&self, name: &str) -> Option<&MergedTarget> {
        self.targets.iter().find(|t| t.name == name)
    }
}

type Map = HashMap<String, Zeroizing<String>>;

/// Expanded values, one slot per entry of each unit.
type Slots = Vec<Vec<Option<Zeroizing<String>>>>;

/// One definition of a key in a file, in load order.
struct Def {
    key: String,
    value: Zeroizing<String>,
    file: usize,
    lines: LineSpan,
}

/// A file as read: the planned file and its parsed document.
struct Loaded<'a> {
    file: &'a PlannedFile<'a>,
    doc: Document,
}

impl Plan<'_> {
    /// Applies the plan: reads, parses, expands and ranks. The tree and the lookup must be
    /// the ones the plan was made with.
    #[must_use]
    pub fn merge(&self, tree: &dyn Tree, inputs: &Inputs, env: &dyn Lookup) -> Merged {
        let mut findings = self.findings.clone();
        let mut targets: Vec<MergedTarget> = Vec::new();
        for t in &self.targets {
            let mut work = Work {
                profile: self.profile.name,
                plan: t,
                tree,
                inputs,
                env,
                done: &targets,
                findings: &mut findings,
                defs: Vec::new(),
                paths: Vec::new(),
            };
            let merged = work.run();
            targets.push(merged);
        }
        Merged { targets, findings }
    }
}

struct Work<'a, 'p> {
    profile: &'p str,
    plan: &'a TargetPlan<'p>,
    tree: &'a dyn Tree,
    inputs: &'a Inputs,
    env: &'a dyn Lookup,
    done: &'a [MergedTarget],
    findings: &'a mut Vec<LayoutFinding>,
    defs: Vec<Def>,
    /// Path and dialect of each file a definition points into.
    paths: Vec<(String, Dialect, Expansion)>,
}

/// Raised when the target is refused; the finding is already recorded.
struct Refused(FindingCode);

impl<'a> Work<'a, '_> {
    fn note(&mut self, subject: &str, line: u32, code: FindingCode, cause: Option<FindingCode>) {
        self.findings.push(LayoutFinding {
            target: self.plan.target.name.to_owned(),
            subject: subject.to_owned(),
            line,
            code,
            cause,
        });
    }

    fn empty(&self, refused: Option<FindingCode>) -> MergedTarget {
        MergedTarget {
            name: self.plan.target.name.to_owned(),
            values: Vec::new(),
            refused,
        }
    }

    fn run(&mut self) -> MergedTarget {
        if let Some(code) = self.plan.refused {
            return self.empty(Some(code));
        }
        let plan = self.plan;
        let result = if plan.files.first().is_some_and(|f| f.script) {
            self.script(&plan.files[0])
        } else {
            self.files()
        };
        if let Err(Refused(code)) = result {
            return self.empty(Some(code));
        }
        let mut out = Ranked::new(self.plan.merge, self.profile, &self.paths);
        for def in self.defs.drain(..) {
            out.define(def);
        }
        self.finish(out)
    }

    /// The lookup a stage reads, built from the plan's sources.
    fn sources(&self) -> Vec<Layer<'a>> {
        self.plan
            .lookup
            .iter()
            .filter_map(|s| match *s {
                Source::Process => Some(Layer::Env(self.env)),
                Source::ProcessIf(_) => None,
                Source::Target(name) => self
                    .done
                    .iter()
                    .find(|t| t.name == name)
                    .map(|t| Layer::Map(values_of(t))),
                Source::Overlay(name) => Some(Layer::Map(self.overlay(name))),
            })
            .collect()
    }

    fn overlay(&self, name: &str) -> Map {
        self.inputs
            .overlays
            .get(name)
            .map(|o| {
                o.iter()
                    .filter_map(|e| e.value.clone().map(|v| (e.key.clone(), v)))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn load(&mut self, file: &PlannedFile<'_>) -> Result<Option<Document>, Refused> {
        let Ok(bytes) = self.tree.read(&file.path) else {
            return self.fail(file, 0, FindingCode::ReadFailed, None);
        };
        match file.dialect.parse(&bytes) {
            Ok(doc) => {
                for f in doc.findings() {
                    self.note(&file.path, f.line, f.code, None);
                }
                Ok(Some(doc))
            }
            Err(ParseError::NotUtf8 { line }) => self.fail(file, line, FindingCode::NotUtf8, None),
            Err(ParseError::Refused { line, code }) => {
                self.fail(file, line, FindingCode::FileRefused, Some(code))
            }
        }
    }

    fn fail(
        &mut self,
        file: &PlannedFile<'_>,
        line: u32,
        code: FindingCode,
        cause: Option<FindingCode>,
    ) -> Result<Option<Document>, Refused> {
        self.note(&file.path, line, code, cause);
        if file.required {
            Err(Refused(code))
        } else {
            Ok(None)
        }
    }

    fn files(&mut self) -> Result<(), Refused> {
        let plan = self.plan;
        let mut loaded: Vec<Loaded<'_>> = Vec::new();
        for file in &plan.files {
            if let Some(doc) = self.load(file)? {
                self.check(file, &doc)?;
                loaded.push(Loaded { file, doc });
            }
        }
        for l in &loaded {
            self.paths
                .push((l.file.path.clone(), l.file.dialect, l.file.expansion));
        }
        let units: Vec<Vec<&Entry>> = loaded
            .iter()
            .map(|l| {
                l.doc
                    .entries()
                    .iter()
                    .filter(|e| l.file.scope.is_none() || e.scope() == l.file.scope)
                    .collect()
            })
            .collect();
        match plan.unit {
            Unit::PerFile => self.per_file(&loaded, &units)?,
            Unit::Merged => self.merged(&loaded, &units)?,
        }
        self.inherited(&loaded);
        Ok(())
    }

    /// Checks a document as the target needs: keys-only declarations, or all-or-nothing.
    fn check(&mut self, file: &PlannedFile<'_>, doc: &Document) -> Result<(), Refused> {
        let target = self.plan.target;
        if target.all_or_nothing
            && let Some(first) = doc.findings().first()
        {
            self.note(
                &file.path,
                first.line,
                FindingCode::FileRefused,
                Some(first.code),
            );
            return Err(Refused(FindingCode::FileRefused));
        }
        if target.keys_only {
            for f in doc.findings() {
                if f.code == FindingCode::SkippedLine && bare_key(doc, f.line).is_some() {
                    self.note(&file.path, f.line, FindingCode::NotDeclaration, None);
                }
            }
            let mut seen: Vec<&str> = Vec::new();
            for e in doc.entries() {
                if seen.contains(&e.key()) {
                    self.note(&file.path, e.lines().first, FindingCode::DuplicateKey, None);
                } else {
                    seen.push(e.key());
                }
            }
        }
        Ok(())
    }

    fn expand(
        &mut self,
        stage: Expansion,
        units: &[Vec<&Entry>],
        unit_files: &[usize],
    ) -> Result<Slots, Refused> {
        let layers = self.sources();
        let lookup = |name: &str| layers.iter().find_map(|l| l.get(name));
        match stage.expand(units, &lookup, &self.inputs.host) {
            Ok(x) => {
                let found: Vec<ExpansionFinding> = x.findings().to_vec();
                for f in found {
                    let path = self.paths[unit_files[f.unit]].0.clone();
                    self.note(&path, f.line, f.code, None);
                }
                Ok((0..units.len()).map(|u| x.unit(u).to_vec()).collect())
            }
            Err(e) => {
                let at = e.0;
                let path = self.paths[unit_files[at.unit]].0.clone();
                self.note(&path, at.line, FindingCode::FileRefused, Some(at.code));
                Err(Refused(FindingCode::FileRefused))
            }
        }
    }

    /// One unit per file; files sharing a stage are expanded together, in load order.
    fn per_file(&mut self, loaded: &[Loaded<'_>], units: &[Vec<&Entry>]) -> Result<(), Refused> {
        let mut values: Slots = vec![Vec::new(); loaded.len()];
        let mut stages: Vec<Expansion> = Vec::new();
        for l in loaded {
            if !stages.contains(&l.file.expansion) {
                stages.push(l.file.expansion);
            }
        }
        for stage in stages {
            let picked: Vec<usize> = (0..loaded.len())
                .filter(|&i| loaded[i].file.expansion == stage)
                .collect();
            let group: Vec<Vec<&Entry>> = picked.iter().map(|&i| units[i].clone()).collect();
            let out = self.expand(stage, &group, &picked)?;
            for (slot, vals) in picked.into_iter().zip(out) {
                values[slot] = vals;
            }
        }
        for (fi, unit) in units.iter().enumerate() {
            for (i, entry) in unit.iter().enumerate() {
                if let Some(v) = values[fi].get(i).cloned().flatten() {
                    self.defs.push(Def {
                        key: entry.key().to_owned(),
                        value: v,
                        file: fi,
                        lines: entry.lines(),
                    });
                }
            }
        }
        Ok(())
    }

    /// One unit: the merged object, each key at its first position with its winning entry.
    fn merged(&mut self, loaded: &[Loaded<'_>], units: &[Vec<&Entry>]) -> Result<(), Refused> {
        let mut slot: HashMap<&str, usize> = HashMap::new();
        let mut order: Vec<(&Entry, usize)> = Vec::new();
        for (fi, unit) in units.iter().enumerate() {
            let mut own: HashMap<&str, usize> = HashMap::new();
            for &entry in unit {
                let key = entry.key();
                match slot.get(key) {
                    None => {
                        slot.insert(key, order.len());
                        own.insert(key, fi);
                        order.push((entry, fi));
                    }
                    Some(&s) => {
                        let later = self.plan.merge == Merge::Last;
                        if later || own.contains_key(key) {
                            order[s] = (entry, fi);
                            own.insert(key, fi);
                        }
                    }
                }
            }
        }
        let stage = loaded.first().map_or(Expansion::None, |l| l.file.expansion);
        let unit: Vec<&Entry> = order.iter().map(|(e, _)| *e).collect();
        let files: Vec<usize> = order.iter().map(|(_, f)| *f).collect();
        let layers = self.sources();
        let lookup = |name: &str| layers.iter().find_map(|l| l.get(name));
        let result = stage.expand(&[unit], &lookup, &self.inputs.host);
        let x = match result {
            Ok(x) => x,
            Err(e) => {
                let at = e.0;
                let path = self.paths[files[at.entry]].0.clone();
                self.note(&path, at.line, FindingCode::FileRefused, Some(at.code));
                return Err(Refused(FindingCode::FileRefused));
            }
        };
        for f in x.findings() {
            let path = self.paths[files[f.entry]].0.clone();
            self.note(&path, f.line, f.code, None);
        }
        for (i, (entry, fi)) in order.iter().enumerate() {
            if let Some(v) = x.value(0, i) {
                self.defs.push(Def {
                    key: entry.key().to_owned(),
                    value: v.clone(),
                    file: *fi,
                    lines: entry.lines(),
                });
            }
        }
        Ok(())
    }

    /// Compose: a key with no value takes the value of that name from the lookup, and is
    /// left out when there is none.
    fn inherited(&mut self, loaded: &[Loaded<'_>]) {
        let layers = self.sources();
        let mut found: Vec<Def> = Vec::new();
        for (fi, l) in loaded.iter().enumerate() {
            if !matches!(l.file.dialect, Dialect::Compose | Dialect::ComposeRaw) {
                continue;
            }
            for f in l.doc.findings() {
                if f.code != FindingCode::InheritedKey {
                    continue;
                }
                let Some(key) = bare_key(&l.doc, f.line) else {
                    continue;
                };
                if let Some(value) = layers.iter().find_map(|s| s.get(&key)) {
                    found.push(Def {
                        key,
                        value,
                        file: fi,
                        lines: LineSpan {
                            first: f.line,
                            last: f.line,
                        },
                    });
                }
            }
        }
        self.defs.extend(found);
    }

    /// direnv: the rc file's exports and dotenv calls, in statement order.
    fn script(&mut self, rc: &PlannedFile<'_>) -> Result<(), Refused> {
        let Some(doc) = self.load(rc)? else {
            return Ok(());
        };
        self.paths.push((rc.path.clone(), rc.dialect, rc.expansion));
        if rc.dialect != Dialect::EnvrcLiteral {
            let mut exported = Map::new();
            self.dotenv(&doc, 0, &mut exported);
            return Ok(());
        }
        let dir = path::parent(&rc.path).to_owned();
        let mut steps: Vec<(u32, Result<usize, usize>)> = Vec::new();
        for (i, e) in doc.entries().iter().enumerate() {
            steps.push((e.lines().first, Ok(i)));
        }
        for (i, inc) in doc.includes().iter().enumerate() {
            steps.push((inc.line(), Err(i)));
        }
        steps.sort_by_key(|s| s.0);
        let mut exported = Map::new();
        for (_, step) in steps {
            match step {
                Ok(i) => {
                    let e = &doc.entries()[i];
                    exported.insert(e.key().to_owned(), e.value().clone());
                    self.defs.push(Def {
                        key: e.key().to_owned(),
                        value: e.value().clone(),
                        file: 0,
                        lines: e.lines(),
                    });
                }
                Err(i) => {
                    let inc = &doc.includes()[i];
                    self.include(&dir, inc.path(), inc.required(), inc.line(), &mut exported)?;
                }
            }
        }
        Ok(())
    }

    fn include(
        &mut self,
        dir: &str,
        target: Option<&str>,
        required: bool,
        line: u32,
        exported: &mut Map,
    ) -> Result<(), Refused> {
        let rc = self.paths[0].0.clone();
        let Some(full) = path::join(dir, target.unwrap_or(".env")) else {
            self.note(&rc, line, FindingCode::Unconfirmed, None);
            return Ok(());
        };
        match self.tree.kind(&full) {
            Some(Kind::File) => {}
            Some(_) => {
                self.note(&full, line, FindingCode::Unconfirmed, None);
                return Ok(());
            }
            None => {
                if required {
                    self.note(&full, line, FindingCode::MissingFile, None);
                }
                return Ok(());
            }
        }
        let file = PlannedFile {
            path: full,
            dialect: Dialect::DirenvDotenv,
            expansion: Expansion::Direnv,
            required: false,
            stage: 0,
            meets_process: true,
            scope: None,
            script: false,
        };
        let Some(doc) = self.load(&file)? else {
            return Ok(());
        };
        let index = self.paths.len();
        self.paths
            .push((file.path.clone(), file.dialect, file.expansion));
        self.dotenv(&doc, index, exported);
        Ok(())
    }

    /// Expands one dotenv file against what the rc exported so far, then the environment.
    fn dotenv(&mut self, doc: &Document, index: usize, exported: &mut Map) {
        let unit: Vec<&Entry> = doc.entries().iter().collect();
        let env = self.env;
        let lookup = |name: &str| exported.get(name).cloned().or_else(|| env.get(name));
        let result = Expansion::Direnv.expand(&[unit], &lookup, &self.inputs.host);
        let x = match result {
            Ok(x) => x,
            Err(e) => {
                let path = self.paths[index].0.clone();
                self.note(&path, e.0.line, FindingCode::FileRefused, Some(e.0.code));
                return;
            }
        };
        for f in x.findings() {
            let path = self.paths[index].0.clone();
            self.note(&path, f.line, f.code, None);
        }
        for (i, e) in doc.entries().iter().enumerate() {
            if let Some(v) = x.value(0, i) {
                exported.insert(e.key().to_owned(), v.clone());
                self.defs.push(Def {
                    key: e.key().to_owned(),
                    value: v.clone(),
                    file: index,
                    lines: e.lines(),
                });
            }
        }
    }

    /// Overlays, the process environment, filters and exposure tags.
    fn finish(&mut self, mut out: Ranked) -> MergedTarget {
        let plan = self.plan;
        let target = plan.target;
        let mut below: Vec<String> = Vec::new();
        for source in target.below.iter().rev() {
            let (values, origin) = match *source {
                Source::Overlay(name) => (self.overlay(name), Origin::Overlay(name.to_owned())),
                Source::Target(name) => match self.done.iter().find(|t| t.name == name) {
                    Some(t) => (values_of(t), Origin::Target(name.to_owned())),
                    None => continue,
                },
                Source::Process | Source::ProcessIf(_) => continue,
            };
            let mut keys: Vec<&String> = values.keys().collect();
            keys.sort();
            for key in keys {
                out.below(key, &values[key], &origin);
                below.push(key.clone());
            }
        }
        for name in target.above {
            let Some(entries) = self.inputs.overlays.get(*name) else {
                continue;
            };
            for e in entries {
                if let Some(v) = &e.value {
                    out.set(&e.key, v.clone(), Origin::Overlay((*name).to_owned()));
                } else {
                    self.note(&e.key, 0, FindingCode::Unconfirmed, None);
                    out.remove(&e.key);
                }
            }
        }
        self.process(&mut out);
        if let Some(keep) = &plan.keep_only {
            out.values
                .retain(|v| keep.contains(&v.key) || below.contains(&v.key));
            out.reindex();
        }
        self.expose(&mut out);
        if target.keys_only {
            for v in &mut out.values {
                v.value = Zeroizing::new(String::new());
            }
        }
        MergedTarget {
            name: target.name.to_owned(),
            values: out.values,
            refused: None,
        }
    }

    fn process(&mut self, out: &mut Ranked) {
        let plan = self.plan;
        if !plan.files.iter().all(|f| f.meets_process) {
            return;
        }
        let next = plan
            .files
            .iter()
            .any(|f| f.expansion == Expansion::DotenvExpand10);
        for v in &mut out.values {
            let Some(p) = self.env.get(&v.key) else {
                continue;
            };
            let wins = match plan.process {
                Rank::Above => true,
                Rank::AboveIfNonEmpty => !p.is_empty(),
                Rank::Below | Rank::Ignored => false,
            };
            if !wins {
                continue;
            }
            if next && p.contains('$') && matches!(v.origin, Origin::File(_)) {
                self.findings.push(LayoutFinding {
                    target: plan.target.name.to_owned(),
                    subject: v.key.clone(),
                    line: 0,
                    code: FindingCode::Unconfirmed,
                    cause: None,
                });
            }
            v.value = p;
            v.origin = Origin::Process;
        }
        if plan.process_keys {
            for name in &self.inputs.process_names {
                if out.index.contains_key(name) {
                    continue;
                }
                if let Some(p) = self.env.get(name) {
                    out.set(name, p, Origin::Process);
                }
            }
        }
    }

    fn expose(&mut self, out: &mut Ranked) {
        let plan = self.plan;
        let Some(exposure) = plan.target.exposure else {
            return;
        };
        let tagged = |key: &str| plan.prefixes.iter().any(|p| key.starts_with(p.as_str()));
        if exposure.process_overlay {
            for name in &self.inputs.process_names {
                if tagged(name)
                    && let Some(p) = self.env.get(name)
                {
                    out.set(name, p, Origin::Process);
                }
            }
        }
        for v in &mut out.values {
            if !tagged(&v.key) {
                continue;
            }
            v.exposure = Some(exposure.tag.to_owned());
            if looks_secret(&v.key) {
                self.findings.push(LayoutFinding {
                    target: plan.target.name.to_owned(),
                    subject: v.key.clone(),
                    line: 0,
                    code: FindingCode::ClientExposure,
                    cause: None,
                });
            }
        }
    }
}

/// A source a stage looks names up in.
enum Layer<'a> {
    Env(&'a dyn Lookup),
    Map(Map),
}

impl Layer<'_> {
    fn get(&self, name: &str) -> Option<Zeroizing<String>> {
        match self {
            Layer::Env(env) => env.get(name),
            Layer::Map(m) => m.get(name).cloned(),
        }
    }
}

fn values_of(t: &MergedTarget) -> Map {
    t.values
        .iter()
        .map(|v| (v.key.clone(), v.value.clone()))
        .collect()
}

/// Names that usually hold credentials; a client prefix on one of them is reported.
fn looks_secret(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    ["SECRET", "TOKEN", "PASSWORD", "PRIVATE", "CREDENTIAL"]
        .iter()
        .any(|w| upper.contains(w))
}

/// The key of a line that holds a name and nothing else, such as a bare `KEY` line.
fn bare_key(doc: &Document, line: u32) -> Option<String> {
    let node = doc.nodes.iter().find(|n| n.lines.first == line)?;
    let text = std::str::from_utf8(&doc.source[node.span.clone()]).ok()?;
    let text = text.trim_start_matches('\u{feff}').trim();
    let text = text.strip_prefix("export ").map_or(text, str::trim_start);
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
        .unwrap_or(text.len());
    let (key, rest) = text.split_at(end);
    let rest = rest.trim_start();
    if key.is_empty() || !(rest.is_empty() || rest.starts_with('#')) {
        return None;
    }
    Some(key.to_owned())
}

/// Values ranked by the target's merge rule, in order of first appearance.
struct Ranked {
    merge: Merge,
    profile: String,
    files: Vec<(String, Dialect)>,
    values: Vec<Value>,
    index: HashMap<String, usize>,
    /// The file that defined each key from files.
    owner: HashMap<String, usize>,
}

impl Ranked {
    fn new(merge: Merge, profile: &str, paths: &[(String, Dialect, Expansion)]) -> Self {
        Self {
            merge,
            profile: profile.to_owned(),
            files: paths.iter().map(|(p, d, _)| (p.clone(), *d)).collect(),
            values: Vec::new(),
            index: HashMap::new(),
            owner: HashMap::new(),
        }
    }

    fn define(&mut self, def: Def) {
        if let Some(&owner) = self.owner.get(&def.key)
            && self.merge == Merge::First
            && owner != def.file
        {
            return;
        }
        let (path, dialect) = self.files[def.file].clone();
        let origin = Origin::File(Provenance {
            profile: self.profile.clone(),
            path,
            dialect,
            lines: def.lines,
        });
        self.owner.insert(def.key.clone(), def.file);
        self.set(&def.key, def.value, origin);
    }

    fn set(&mut self, key: &str, value: Zeroizing<String>, origin: Origin) {
        if let Some(&i) = self.index.get(key) {
            self.values[i].value = value;
            self.values[i].origin = origin;
            return;
        }
        self.index.insert(key.to_owned(), self.values.len());
        self.values.push(Value {
            key: key.to_owned(),
            value,
            origin,
            exposure: None,
        });
    }

    /// A value ranked below every file; sources are applied highest first.
    fn below(&mut self, key: &str, value: &Zeroizing<String>, origin: &Origin) {
        if self.index.contains_key(key) {
            return;
        }
        self.set(key, value.clone(), origin.clone());
    }

    fn remove(&mut self, key: &str) {
        self.values.retain(|v| v.key != key);
        self.reindex();
    }

    fn reindex(&mut self) {
        self.index = self
            .values
            .iter()
            .enumerate()
            .map(|(i, v)| (v.key.clone(), i))
            .collect();
    }
}
