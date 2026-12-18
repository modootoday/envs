//! The profile precedence cases: each case is a project tree in memory, a process environment
//! and the caller's inputs, and says which value of each key the tool ends up with and where
//! it came from. All values are fake.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use common::{Json, corpus_dir, parse};
use envs_ingest::FindingCode;
use envs_ingest::profile::{
    FileRef, Inputs, Kind, Merged, Origin, OverlayEntry, Profile, ReadError, Tree, detect,
};
use zeroize::Zeroizing;

/// A project tree held in memory: files by path, and directories named or implied.
struct Mem {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
}

impl Mem {
    fn is_dir(&self, path: &str) -> bool {
        if path.is_empty() || self.dirs.contains(path) {
            return true;
        }
        let prefix = if path == "/" {
            "/".to_owned()
        } else {
            format!("{path}/")
        };
        self.files.keys().any(|f| f.starts_with(&prefix))
            || self.dirs.iter().any(|d| d.starts_with(&prefix))
    }
}

impl Tree for Mem {
    fn kind(&self, path: &str) -> Option<Kind> {
        if self.files.contains_key(path) {
            return Some(Kind::File);
        }
        self.is_dir(path).then_some(Kind::Dir)
    }

    fn list(&self, dir: &str) -> Vec<String> {
        if !self.is_dir(dir) {
            return Vec::new();
        }
        let prefix = if dir.is_empty() || dir == "/" {
            dir.to_owned()
        } else {
            format!("{dir}/")
        };
        let mut out = BTreeSet::new();
        for p in self.files.keys().chain(self.dirs.iter()) {
            if let Some(rest) = p.strip_prefix(&prefix)
                && !rest.is_empty()
                && !(prefix.is_empty() && p.starts_with('/'))
            {
                out.insert(rest.split('/').next().unwrap_or(rest).to_owned());
            }
        }
        out.into_iter().collect()
    }

    fn read(&self, path: &str) -> Result<Zeroizing<Vec<u8>>, ReadError> {
        self.files
            .get(path)
            .map(|b| Zeroizing::new(b.clone()))
            .ok_or(ReadError)
    }
}

fn fields(j: Option<&Json>) -> &[(String, Json)] {
    match j {
        Some(Json::Obj(f)) => f,
        _ => &[],
    }
}

fn strings(j: &Json) -> Vec<String> {
    j.arr().iter().map(|s| s.str().to_owned()).collect()
}

fn tree(case: &Json) -> Mem {
    let mut files = BTreeMap::new();
    for (path, body) in fields(case.get("files")) {
        files.insert(path.clone(), body.str().as_bytes().to_vec());
    }
    let dirs = case.get("dirs").map(strings).unwrap_or_default();
    Mem {
        files,
        dirs: dirs.into_iter().collect(),
    }
}

fn env(case: &Json) -> BTreeMap<String, String> {
    fields(case.get("env"))
        .iter()
        .map(|(k, v)| (k.clone(), v.str().to_owned()))
        .collect()
}

fn file_ref(j: &Json) -> FileRef {
    match j {
        Json::Str(s) => FileRef::new(s),
        obj => FileRef {
            path: obj.get("path").expect("path").str().to_owned(),
            required: obj.get("required").is_none_or(Json::bool),
            raw: obj.get("raw").is_some_and(Json::bool),
        },
    }
}

fn inputs(case: &Json) -> Inputs {
    let mut out = Inputs::default();
    for (k, v) in fields(case.get("values")) {
        out.values.insert(k.clone(), v.str().to_owned());
    }
    for (k, v) in fields(case.get("lists")) {
        out.lists.insert(k.clone(), strings(v));
    }
    for (k, v) in fields(case.get("file_refs")) {
        out.files
            .insert(k.clone(), v.arr().iter().map(file_ref).collect());
    }
    for (name, entries) in fields(case.get("overlays")) {
        let list = fields(Some(entries))
            .iter()
            .map(|(key, value)| OverlayEntry {
                key: key.clone(),
                value: match value {
                    Json::Null => None,
                    v => Some(Zeroizing::new(v.str().to_owned())),
                },
            })
            .collect();
        out.overlays.insert(name.clone(), list);
    }
    out.process_names = case.get("process_names").map(strings).unwrap_or_default();
    out
}

fn origin(o: &Origin) -> String {
    match o {
        Origin::File(p) => p.path.clone(),
        Origin::Process => "process".to_owned(),
        Origin::Overlay(n) => format!("overlay:{n}"),
        Origin::Target(n) => format!("target:{n}"),
    }
}

fn finding_text(code: &str, subject: &str) -> String {
    if subject.is_empty() {
        code.to_owned()
    } else {
        format!("{code} {subject}")
    }
}

/// What the run produced, as text the case can be compared with.
fn describe(merged: &Merged) -> String {
    let mut out = String::new();
    for t in &merged.targets {
        let values: Vec<String> = t
            .values
            .iter()
            .map(|v| format!("{}={:?}@{}", v.key, v.value.as_str(), origin(&v.origin)))
            .collect();
        let _ = writeln!(
            out,
            "  target {} refused={:?} [{}]",
            t.name,
            t.refused.map(FindingCode::name),
            values.join(", ")
        );
    }
    let found: Vec<String> = merged
        .findings
        .iter()
        .map(|f| finding_text(f.code.name(), &f.subject))
        .collect();
    let _ = writeln!(out, "  findings [{}]", found.join(", "));
    out
}

fn check_exposed_and_findings(case: &Json, tree: &Mem, merged: &Merged, bad: &mut Vec<String>) {
    for (target, keys) in fields(case.get("exposed")) {
        let mut got: Vec<String> = merged
            .target(target)
            .map(|t| {
                t.values
                    .iter()
                    .filter(|v| v.exposure.is_some())
                    .map(|v| v.key.clone())
                    .collect()
            })
            .unwrap_or_default();
        let mut want = strings(keys);
        want.sort();
        got.sort();
        if got != want {
            bad.push(format!("exposed {target}"));
        }
    }
    let found: Vec<String> = merged
        .findings
        .iter()
        .map(|f| finding_text(f.code.name(), &f.subject))
        .collect();
    for want in case.get("findings").map(strings).unwrap_or_default() {
        if !found.contains(&want) {
            bad.push(format!("missing finding {want}"));
        }
    }
    for code in case.get("no_findings").map(strings).unwrap_or_default() {
        if merged.findings.iter().any(|f| f.code.name() == code) {
            bad.push(format!("unexpected finding {code}"));
        }
    }
    if let Some(want) = case.get("detect") {
        let got: Vec<String> = detect(tree).into_iter().map(|d| d.profile).collect();
        if got != strings(want) {
            bad.push(format!("detect: got {got:?}"));
        }
    }
}

/// Runs one case; returns a description of each mismatch.
fn check(case: &Json) -> Vec<String> {
    let mut bad = Vec::new();
    let name = case.get("profile").expect("profile").str();
    let profile = Profile::builtin(name).expect("profile");
    let tree = tree(case);
    let vars = env(case);
    let lookup = |n: &str| vars.get(n).map(|v| Zeroizing::new(v.clone()));
    let inputs = inputs(case);
    let plan = profile.plan(&tree, &inputs, &lookup);
    for (target, paths) in fields(case.get("plan")) {
        let got: Vec<String> = plan
            .target(target)
            .map(|t| t.files.iter().map(|f| f.path.clone()).collect())
            .unwrap_or_default();
        if got != strings(paths) {
            bad.push(format!("plan {target}: got {got:?}"));
        }
    }
    let merged = plan.merge(&tree, &inputs, &lookup);
    for (target, keys) in fields(case.get("expect")) {
        let Some(t) = merged.target(target) else {
            bad.push(format!("no target {target}"));
            continue;
        };
        let want: BTreeMap<&str, (String, String)> = fields(Some(keys))
            .iter()
            .map(|(k, v)| {
                let pair = v.arr();
                (
                    k.as_str(),
                    (pair[0].str().to_owned(), pair[1].str().to_owned()),
                )
            })
            .collect();
        let got: BTreeMap<&str, (String, String)> = t
            .values
            .iter()
            .map(|v| {
                (
                    v.key.as_str(),
                    (v.value.as_str().to_owned(), origin(&v.origin)),
                )
            })
            .collect();
        if want != got {
            bad.push(format!("values {target}"));
        }
    }
    let refused = fields(case.get("refused"));
    for t in &merged.targets {
        let want = refused
            .iter()
            .find(|(n, _)| *n == t.name)
            .map(|(_, c)| c.str());
        if t.refused.map(FindingCode::name) != want {
            bad.push(format!("refused {}", t.name));
        }
    }
    check_exposed_and_findings(case, &tree, &merged, &mut bad);
    if !bad.is_empty() {
        bad.push(describe(&merged));
    }
    bad
}

/// A case with runs: each run replaces the fields it names.
fn runs(case: &Json) -> Vec<Json> {
    let Json::Obj(base) = case else {
        panic!("case is not an object");
    };
    let Some(list) = case.get("runs") else {
        return vec![case.clone()];
    };
    list.arr()
        .iter()
        .map(|run| {
            let mut merged: Vec<(String, Json)> =
                base.iter().filter(|(k, _)| k != "runs").cloned().collect();
            for (k, v) in fields(Some(run)) {
                match merged.iter_mut().find(|(n, _)| n == k) {
                    Some(slot) => slot.1 = v.clone(),
                    None => merged.push((k.clone(), v.clone())),
                }
            }
            Json::Obj(merged)
        })
        .collect()
}

fn cases(dir: &Path) -> Vec<(String, Json)> {
    let mut out = Vec::new();
    let mut profiles: Vec<_> = fs::read_dir(dir)
        .expect("profiles dir")
        .map(|e| e.expect("entry").path())
        .collect();
    profiles.sort();
    for p in profiles {
        let mut files: Vec<_> = fs::read_dir(&p)
            .expect("profile dir")
            .map(|e| e.expect("entry").path())
            .filter(|f| f.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        for f in files {
            let text = fs::read_to_string(&f).expect("case");
            out.push((f.display().to_string(), parse(&text)));
        }
    }
    out
}

#[test]
fn profile_cases() {
    let dir = corpus_dir().join("profiles");
    let all = cases(&dir);
    let mut failures = Vec::new();
    let mut per_profile: BTreeMap<String, usize> = BTreeMap::new();
    for (path, case) in &all {
        assert_eq!(
            case.get("derived").map(Json::str),
            Some("source-reading"),
            "{path}: derived"
        );
        let profile = case.get("profile").expect("profile").str();
        let folder = Path::new(path)
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        assert_eq!(profile, folder, "{path}: folder");
        *per_profile.entry(profile.to_owned()).or_default() += 1;
        for (i, run) in runs(case).iter().enumerate() {
            let bad = check(run);
            if !bad.is_empty() {
                failures.push(format!("{path} run {i}:\n  {}", bad.join("\n  ")));
            }
        }
    }
    for p in &envs_ingest::profile::BUILTIN {
        let n = per_profile.get(p.name).copied().unwrap_or(0);
        assert!(n >= 5, "{}: {n} cases, want at least 5", p.name);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_builtin_has_a_reference_pin() {
    for p in &envs_ingest::profile::BUILTIN {
        assert!(!p.reference.version.is_empty(), "{}", p.name);
        assert_eq!(Profile::builtin(p.name).map(|b| b.name), Some(p.name));
    }
}
