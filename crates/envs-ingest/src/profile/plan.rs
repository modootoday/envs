//! The resolver: a profile, a project tree, the caller's inputs and the process environment
//! give an ordered plan of files per target. It lists directories and checks what paths
//! name; the only file it reads is the envs-scopes domain registry.

use std::collections::BTreeMap;
use std::fmt;

use crate::dialect::Dialect;
use crate::expand::{Expansion, Lookup};
use crate::finding::FindingCode;

use super::model::{
    Accept, Cond, Fallback, FileRule, ItemForm, ListParam, Merge, Missing, Param, Profile, Rank,
    Source, Stage, Switch, Target, Unit,
};
use super::tree::{FileRef, Inputs, Kind, Tree};
use super::{path, scopes};

/// A point the resolver or the merge reported. It names a target and a path or parameter,
/// never a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutFinding {
    pub target: String,
    /// A path relative to the project root, a parameter name, or empty.
    pub subject: String,
    /// One-based line in the file, or 0.
    pub line: u32,
    pub code: FindingCode,
    /// The dialect or expansion code behind `file-refused` and similar wrappers.
    pub cause: Option<FindingCode>,
}

impl fmt::Display for LayoutFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.target.is_empty() {
            write!(f, "{} ", self.target)?;
        }
        f.write_str(self.code.name())?;
        if !self.subject.is_empty() {
            write!(f, " {}", self.subject)?;
        }
        if self.line > 0 {
            write!(f, ":{}", self.line)?;
        }
        if let Some(cause) = self.cause {
            write!(f, " ({})", cause.name())?;
        }
        Ok(())
    }
}

/// One file of a target, in load order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedFile<'p> {
    /// Relative to the project root, or absolute for systemd.
    pub path: String,
    pub dialect: Dialect,
    pub expansion: Expansion,
    /// A file whose refusal fails the tool, rather than one it passes over.
    pub required: bool,
    /// The index of the profile stage that named the file.
    pub stage: usize,
    /// Whether the process environment ranks against this file's keys.
    pub meets_process: bool,
    /// devcontainer: the object read, containerEnv or remoteEnv.
    pub scope: Option<&'p str>,
    /// direnv: an rc file whose dotenv calls name further files.
    pub script: bool,
}

/// The plan of one target.
#[derive(Clone, Debug)]
pub struct TargetPlan<'p> {
    pub target: &'p Target<'p>,
    pub files: Vec<PlannedFile<'p>>,
    pub merge: Merge,
    pub process: Rank,
    /// Every process variable the caller names joins the target.
    pub process_keys: bool,
    pub unit: Unit,
    pub lookup: Vec<Source<'p>>,
    /// Client prefixes; keys starting with one are tagged, never filtered.
    pub prefixes: Vec<String>,
    pub keep_only: Option<Vec<String>>,
    /// Set when the tool would fail, or envs cannot confirm how it reads the layout.
    pub refused: Option<FindingCode>,
}

/// The ordered plan of a profile: resolved parameters, targets and findings.
#[derive(Clone, Debug)]
pub struct Plan<'p> {
    pub profile: &'p Profile<'p>,
    pub params: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
    pub targets: Vec<TargetPlan<'p>>,
    pub findings: Vec<LayoutFinding>,
}

impl<'p> Plan<'p> {
    #[must_use]
    pub fn target(&self, name: &str) -> Option<&TargetPlan<'p>> {
        self.targets.iter().find(|t| t.target.name == name)
    }
}

/// Resolved parameters and the conditions over them.
pub(crate) struct Params<'a> {
    pub(crate) values: BTreeMap<String, String>,
    pub(crate) lists: BTreeMap<String, Vec<String>>,
    pub(crate) inputs: &'a Inputs,
}

/// How a tool reads a boolean option: false, 0, no, off and empty are false.
pub(crate) fn truthy(value: &str) -> bool {
    !matches!(
        value.to_ascii_lowercase().as_str(),
        "false" | "0" | "no" | "off" | ""
    )
}

impl Params<'_> {
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    fn is_true(&self, name: &str) -> bool {
        self.get(name).is_some_and(truthy)
    }

    fn listed(&self, name: &str) -> bool {
        self.lists.get(name).is_some_and(|l| !l.is_empty())
    }

    pub(crate) fn holds(&self, cond: &Cond<'_>) -> bool {
        match *cond {
            Cond::Always => true,
            Cond::Never => false,
            Cond::Set(p) => self.get(p).is_some(),
            Cond::Unset(p) => self.get(p).is_none(),
            Cond::Is(p, v) => self.get(p) == Some(v),
            Cond::Not(p, v) => self.get(p) != Some(v),
            Cond::True(p) => self.is_true(p),
            Cond::False(p) => !self.is_true(p),
            Cond::Listed(p) => self.listed(p),
            Cond::Unlisted(p) => !self.listed(p),
            Cond::All(all) => all.iter().all(|c| self.holds(c)),
        }
    }

    fn switch<T: Copy>(&self, s: Switch<'_, T>) -> T {
        match s {
            Switch::Fixed(v) => v,
            Switch::By { param, on, off } => {
                if self.is_true(param) {
                    on
                } else {
                    off
                }
            }
        }
    }

    /// Fills each `{name}` with its parameter; None when one is unset.
    pub(crate) fn fill(&self, template: &str) -> Option<String> {
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let close = rest[open..].find('}')? + open;
            out.push_str(self.get(&rest[open + 1..close])?);
            rest = &rest[close + 1..];
        }
        out.push_str(rest);
        Some(out)
    }

    /// The files a list stage names: the caller's typed list, else the resolved list.
    fn items(&self, list: &str) -> Vec<FileRef> {
        if let Some(files) = self.inputs.files.get(list) {
            return files.clone();
        }
        self.lists
            .get(list)
            .map(|l| l.iter().map(|p| FileRef::new(p)).collect())
            .unwrap_or_default()
    }
}

fn resolve_param(
    p: &Param<'_>,
    inputs: &Inputs,
    env: &dyn Lookup,
    done: &BTreeMap<String, String>,
    assumed: &mut Vec<String>,
) -> Option<String> {
    if let Some(v) = inputs.values.get(p.name) {
        return Some(v.clone());
    }
    for var in p.env {
        let Some(raw) = env.get(var) else {
            continue;
        };
        let mut v = String::from(raw.as_str());
        if p.env_fold_case {
            v = v.to_lowercase();
        }
        if !p.env_values.is_empty() && !p.env_values.contains(&v.as_str()) {
            continue;
        }
        if let Some((_, to)) = p.env_aliases.iter().find(|(from, _)| *from == v) {
            v = (*to).to_owned();
        }
        return Some(v);
    }
    match p.fallback {
        Fallback::Unset => None,
        Fallback::Value(v) => Some(v.to_owned()),
        Fallback::Assumed(v) => {
            assumed.push(p.name.to_owned());
            Some(v.to_owned())
        }
        Fallback::Param(other) => done.get(other).cloned(),
        Fallback::Map {
            param,
            cases,
            otherwise,
        } => {
            let key = done.get(param).map(String::as_str);
            let hit = cases.iter().find(|(case, _)| Some(*case) == key);
            Some(hit.map_or(otherwise, |(_, v)| *v).to_owned())
        }
    }
}

fn resolve_list(
    l: &ListParam<'_>,
    env: &dyn Lookup,
    assumed: &mut Vec<String>,
) -> Option<Vec<String>> {
    for var in l.env {
        if let Some(raw) = env.get(var) {
            return Some(match l.split {
                Some(c) => raw.split(c).map(str::to_owned).collect(),
                None => vec![String::from(raw.as_str())],
            });
        }
    }
    if l.fallback.is_empty() {
        return None;
    }
    if l.assumed {
        assumed.push(l.name.to_owned());
    }
    Some(l.fallback.iter().map(|s| (*s).to_owned()).collect())
}

fn finding(target: &str, subject: &str, code: FindingCode) -> LayoutFinding {
    LayoutFinding {
        target: target.to_owned(),
        subject: subject.to_owned(),
        line: 0,
        code,
        cause: None,
    }
}

impl<'p> Profile<'p> {
    /// Resolves the profile over a tree: which files each target reads, in load order, with
    /// the merge rule, the process rank and the expansion plan. No env file is read.
    #[must_use]
    pub fn plan(&'p self, tree: &dyn Tree, inputs: &Inputs, env: &dyn Lookup) -> Plan<'p> {
        let mut assumed = Vec::new();
        let mut values = BTreeMap::new();
        for p in self.params {
            if let Some(v) = resolve_param(p, inputs, env, &values, &mut assumed) {
                values.insert(p.name.to_owned(), v);
            }
        }
        let mut lists = inputs.lists.clone();
        for (name, files) in &inputs.files {
            lists.insert(name.clone(), files.iter().map(|f| f.path.clone()).collect());
        }
        for l in self.lists {
            if lists.contains_key(l.name) {
                continue;
            }
            if let Some(items) = resolve_list(l, env, &mut assumed) {
                lists.insert(l.name.to_owned(), items);
            }
        }
        let params = Params {
            values,
            lists,
            inputs,
        };
        let mut findings: Vec<LayoutFinding> = assumed
            .iter()
            .map(|name| finding("", name, FindingCode::AssumedDefault))
            .collect();
        let refusal = self.refusal(&params, &mut findings);
        let mut targets: Vec<TargetPlan<'p>> = Vec::new();
        for t in self.targets {
            let plan = Planner {
                target: t,
                params: &params,
                tree,
                findings: &mut findings,
                files: Vec::new(),
            }
            .run(refusal);
            targets.push(plan);
        }
        Plan {
            profile: self,
            params: params.values,
            lists: params.lists,
            targets,
            findings,
        }
    }

    fn refusal(
        &self,
        params: &Params<'_>,
        findings: &mut Vec<LayoutFinding>,
    ) -> Option<FindingCode> {
        for r in self.refuse {
            if params.holds(&r.when) {
                findings.push(finding("", r.param, r.code));
                return Some(r.code);
            }
        }
        for l in self.lists {
            let Some(items) = params.lists.get(l.name) else {
                continue;
            };
            if items.iter().any(|i| l.forbidden.contains(&i.as_str())) {
                findings.push(finding("", l.name, FindingCode::ForbiddenParameter));
                return Some(FindingCode::ForbiddenParameter);
            }
        }
        None
    }
}

/// Plans one target, stage by stage.
struct Planner<'a, 'p> {
    target: &'p Target<'p>,
    params: &'a Params<'a>,
    tree: &'a dyn Tree,
    findings: &'a mut Vec<LayoutFinding>,
    files: Vec<PlannedFile<'p>>,
}

impl<'p> Planner<'_, 'p> {
    fn run(mut self, refusal: Option<FindingCode>) -> TargetPlan<'p> {
        let t = self.target;
        let mut refused = refusal;
        if refused.is_none() {
            for (i, stage) in t.stages.iter().enumerate() {
                if let Err(code) = self.stage(i, stage) {
                    refused = Some(code);
                    break;
                }
            }
        }
        if refused.is_none() && t.require_any && self.files.is_empty() {
            self.note("", FindingCode::NoFiles);
            refused = Some(FindingCode::NoFiles);
        }
        if refused.is_none() {
            refused = self.override_expansion();
        }
        if refused.is_some() {
            self.files.clear();
        }
        let params = self.params;
        let lookup = t
            .lookup
            .iter()
            .filter_map(|s| match *s {
                Source::ProcessIf(p) if params.is_true(p) => Some(Source::Process),
                Source::ProcessIf(_) => None,
                other => Some(other),
            })
            .collect();
        let prefixes = t
            .exposure
            .and_then(|e| params.lists.get(e.prefixes).cloned())
            .unwrap_or_default();
        TargetPlan {
            target: t,
            files: self.files,
            merge: params.switch(t.merge),
            process: params.switch(t.process),
            process_keys: params.holds(&t.process_keys),
            unit: t.unit,
            lookup,
            prefixes,
            keep_only: t
                .keep_only
                .and_then(|n| params.inputs.lists.get(n).cloned()),
            refused,
        }
    }

    fn note(&mut self, subject: &str, code: FindingCode) {
        self.findings.push(finding(self.target.name, subject, code));
    }

    fn refuse(&mut self, subject: &str, code: FindingCode) -> Result<(), FindingCode> {
        self.note(subject, code);
        Err(code)
    }

    fn override_expansion(&mut self) -> Option<FindingCode> {
        let name = self.target.expansion_param?;
        let value = self.params.get(name)?;
        let Some(stage) = Expansion::from_name(value) else {
            self.note(name, FindingCode::ForbiddenParameter);
            return Some(FindingCode::ForbiddenParameter);
        };
        for f in &mut self.files {
            f.expansion = stage;
        }
        None
    }

    fn base(&self, over: Option<&str>) -> String {
        over.or(self.target.base)
            .and_then(|p| self.params.get(p))
            .unwrap_or("")
            .to_owned()
    }

    /// Whether a path counts as a file; Err when the tool would read something that is not.
    fn present(&mut self, path: &str) -> Result<bool, FindingCode> {
        match (self.tree.kind(path), self.target.accept) {
            (None, _)
            | (Some(Kind::Fifo | Kind::Dir | Kind::Other), Accept::File)
            | (Some(Kind::Dir | Kind::Other), Accept::FileOrFifo) => Ok(false),
            (Some(Kind::File | Kind::Fifo), _) => Ok(true),
            (Some(Kind::Dir | Kind::Other), Accept::Any) => {
                self.refuse(path, FindingCode::Unconfirmed)?;
                Ok(false)
            }
        }
    }

    fn push(&mut self, file: PlannedFile<'p>) -> bool {
        if self
            .files
            .iter()
            .any(|f| f.path == file.path && f.scope == file.scope)
        {
            return false;
        }
        self.files.push(file);
        true
    }

    fn planned(&self, stage: usize, path: String, rule: &FileRule<'_>) -> PlannedFile<'p> {
        PlannedFile {
            path,
            dialect: rule.dialect,
            expansion: rule.expansion,
            required: true,
            stage,
            meets_process: stage >= self.target.process_from,
            scope: None,
            script: false,
        }
    }

    fn stage(&mut self, i: usize, stage: &Stage<'p>) -> Result<(), FindingCode> {
        match *stage {
            Stage::Files {
                when,
                base,
                files,
                missing,
                pending,
            } => {
                if !self.params.holds(&when) {
                    return Ok(());
                }
                let base = self.base(base);
                for rule in files {
                    if self.rule(i, &base, rule, missing)? && pending {
                        let path = self
                            .files
                            .last()
                            .map(|f| f.path.clone())
                            .unwrap_or_default();
                        self.note(&path, FindingCode::Unconfirmed);
                    }
                }
                Ok(())
            }
            Stage::FirstExisting { when, files } => {
                if !self.params.holds(&when) {
                    return Ok(());
                }
                let base = self.base(None);
                for rule in files {
                    if self.rule(i, &base, rule, Missing::Skip)? {
                        break;
                    }
                }
                Ok(())
            }
            Stage::Fallback { when, files } => {
                if !self.params.holds(&when) || !self.files.is_empty() {
                    return Ok(());
                }
                let base = self.base(None);
                for rule in files {
                    self.rule(i, &base, rule, Missing::Skip)?;
                }
                for f in self.files.iter_mut().filter(|f| f.stage == i) {
                    f.required = false;
                }
                Ok(())
            }
            Stage::List {
                when,
                base,
                list,
                form,
                dialect,
                expansion,
                missing,
            } => {
                if !self.params.holds(&when) {
                    return Ok(());
                }
                let rule = FileRule {
                    path: "",
                    when: Cond::Always,
                    dialect,
                    expansion,
                };
                let base = self.base(base);
                match form {
                    ItemForm::Path => self.list(i, &base, list, &rule, missing),
                    ItemForm::Systemd => self.systemd(i, list, &rule),
                }
            }
            Stage::Scopes { dialect } => {
                let files = scopes::plan(self.tree, self.params, self.target.name, self.findings)?;
                for path in files {
                    let rule = FileRule {
                        path: "",
                        when: Cond::Always,
                        dialect,
                        expansion: Expansion::None,
                    };
                    let file = self.planned(i, path, &rule);
                    self.push(file);
                }
                Ok(())
            }
            Stage::Script { names, .. } => {
                self.script(i, names);
                Ok(())
            }
            Stage::Config {
                files,
                scope,
                dialect,
                expansion,
            } => self.config(i, files, scope, dialect, expansion),
        }
    }

    /// Plans one file rule; true when the file was added.
    fn rule(
        &mut self,
        i: usize,
        base: &str,
        rule: &FileRule<'_>,
        missing: Missing,
    ) -> Result<bool, FindingCode> {
        if !self.params.holds(&rule.when) {
            return Ok(false);
        }
        let Some(name) = self.params.fill(rule.path) else {
            return Ok(false);
        };
        let Some(full) = path::join(base, &name) else {
            self.refuse(&name, FindingCode::Unconfirmed)?;
            return Ok(false);
        };
        if self.present(&full)? {
            let file = self.planned(i, full, rule);
            return Ok(self.push(file));
        }
        match missing {
            Missing::Skip => {}
            Missing::Warn => self.note(&full, FindingCode::MissingFile),
            Missing::Fail => self.refuse(&full, FindingCode::MissingFile)?,
        }
        Ok(false)
    }

    fn list(
        &mut self,
        i: usize,
        base: &str,
        list: &str,
        rule: &FileRule<'_>,
        missing: Missing,
    ) -> Result<(), FindingCode> {
        for item in self.params.items(list) {
            if item.path.starts_with('~') {
                self.note(&item.path, FindingCode::Unconfirmed);
                continue;
            }
            let mut r = *rule;
            if item.raw {
                r.dialect = Dialect::ComposeRaw;
                r.expansion = Expansion::None;
            }
            let missing = if item.required {
                missing
            } else {
                Missing::Skip
            };
            let Some(full) = path::join(base, &item.path) else {
                self.refuse(&item.path, FindingCode::Unconfirmed)?;
                continue;
            };
            if self.present(&full)? {
                let mut file = self.planned(i, full, &r);
                file.required = item.required;
                self.push(file);
                continue;
            }
            match missing {
                Missing::Skip => {}
                Missing::Warn => self.note(&full, FindingCode::MissingFile),
                Missing::Fail => self.refuse(&full, FindingCode::MissingFile)?,
            }
        }
        Ok(())
    }

    /// systemd `EnvironmentFile=`: absolute paths, `-` for optional, an empty value clears
    /// the list, and a glob in the last component reads its matches in byte order.
    fn systemd(&mut self, i: usize, list: &str, rule: &FileRule<'_>) -> Result<(), FindingCode> {
        for item in self.params.items(list) {
            if item.path.is_empty() {
                self.files.retain(|f| f.stage != i);
                continue;
            }
            let (optional, raw) = match item.path.strip_prefix('-') {
                Some(rest) => (true, rest.to_owned()),
                None => (!item.required, item.path.clone()),
            };
            let fail = |s: &mut Self, code| {
                if optional {
                    s.note(&raw, code);
                    Ok(())
                } else {
                    s.refuse(&raw, code)
                }
            };
            if raw.contains('%') || raw.contains('[') {
                fail(self, FindingCode::Unconfirmed)?;
                continue;
            }
            let Some(full) = path::join("", &raw).filter(|_| raw.starts_with('/')) else {
                fail(self, FindingCode::RelativePath)?;
                continue;
            };
            let matches = if path::has_glob(&full) {
                self.note(&full, FindingCode::Unconfirmed);
                path::glob(self.tree, &full)
            } else if self.present(&full)? {
                vec![full.clone()]
            } else {
                Vec::new()
            };
            if matches.is_empty() {
                fail(self, FindingCode::MissingFile)?;
                continue;
            }
            for m in matches {
                let mut file = self.planned(i, m, rule);
                file.required = !optional;
                self.push(file);
            }
        }
        Ok(())
    }

    /// direnv: the nearest directory from cwd up to the root that holds an rc file.
    fn script(&mut self, i: usize, names: &[FileRule<'_>]) {
        let mut dir = self.params.get("cwd").unwrap_or("").to_owned();
        loop {
            for rule in names {
                if !self.params.holds(&rule.when) {
                    continue;
                }
                let Some(full) = path::join(&dir, rule.path) else {
                    continue;
                };
                if self.tree.kind(&full) == Some(Kind::File) {
                    let mut file = self.planned(i, full, rule);
                    file.script = rule.dialect == Dialect::EnvrcLiteral;
                    self.push(file);
                    return;
                }
            }
            match dir.rfind('/') {
                Some(cut) => dir.truncate(cut),
                None if dir.is_empty() => return,
                None => dir.clear(),
            }
        }
    }

    /// devcontainer: the configuration named by the config parameter, else the first that
    /// exists; any other is reported as ignored.
    fn config(
        &mut self,
        i: usize,
        files: &[&str],
        scope: &'p str,
        dialect: Dialect,
        expansion: Expansion,
    ) -> Result<(), FindingCode> {
        let rule = FileRule {
            path: "",
            when: Cond::Always,
            dialect,
            expansion,
        };
        let mut chosen: Option<String> = None;
        if let Some(explicit) = self.params.get("config") {
            let Some(full) = path::join("", explicit) else {
                return self.refuse(explicit, FindingCode::Unconfirmed);
            };
            if !self.present(&full)? {
                return self.refuse(&full, FindingCode::MissingFile);
            }
            chosen = Some(full);
        } else {
            for name in files {
                if !self.present(name)? {
                    continue;
                }
                if chosen.is_none() {
                    chosen = Some((*name).to_owned());
                } else if scope == "containerEnv" {
                    self.note(name, FindingCode::IgnoredFile);
                }
            }
        }
        if let Some(path) = chosen {
            let mut file = self.planned(i, path, &rule);
            file.scope = Some(scope);
            self.push(file);
        }
        Ok(())
    }
}
