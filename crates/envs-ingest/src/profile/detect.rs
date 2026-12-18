//! Detection: which layouts a project uses, with the names of the files that say so. It
//! looks only at the project root, one level of `.devcontainer`, and the root package.json.

use super::builtin::BUILTIN;
use super::model::{Profile, Signal};
use super::tree::{Kind, Tree};

/// A profile that applies, and the evidence: paths, or `package.json:<dependency>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    pub profile: String,
    pub evidence: Vec<String>,
}

/// What detection reads once per project.
struct Seen<'a> {
    tree: &'a dyn Tree,
    root: Vec<String>,
    package: Option<String>,
}

impl Seen<'_> {
    /// Whether package.json names the dependency as a quoted key. The file is not parsed;
    /// the name is evidence, not proof.
    fn depends(&self, name: &str) -> bool {
        let Some(text) = &self.package else {
            return false;
        };
        let quoted = format!("\"{name}\"");
        text.match_indices(&quoted)
            .any(|(i, _)| text[i + quoted.len()..].trim_start().starts_with(':'))
    }

    fn signal(&self, signal: &Signal<'_>) -> Vec<String> {
        match *signal {
            Signal::Path(p) => {
                if self.tree.kind(p).is_some() {
                    vec![p.to_owned()]
                } else {
                    Vec::new()
                }
            }
            Signal::Suffix(s) => self
                .root
                .iter()
                .filter(|n| n.ends_with(s) && n.len() > s.len())
                .cloned()
                .collect(),
            Signal::Prefix(s) => self
                .root
                .iter()
                .filter(|n| n.starts_with(s))
                .cloned()
                .collect(),
            Signal::Package(name) => {
                if self.depends(name) {
                    vec![format!("package.json:{name}")]
                } else {
                    Vec::new()
                }
            }
            Signal::Nested(dir, file) => {
                let mut names = self.tree.list(dir);
                names.sort();
                names
                    .into_iter()
                    .map(|n| format!("{dir}/{n}/{file}"))
                    .filter(|p| self.tree.kind(p) == Some(Kind::File))
                    .collect()
            }
        }
    }
}

impl Profile<'_> {
    /// The evidence that the project uses this profile; empty when there is none.
    #[must_use]
    pub fn evidence(&self, tree: &dyn Tree) -> Vec<String> {
        evidence(self, &seen(tree))
    }
}

fn seen(tree: &dyn Tree) -> Seen<'_> {
    let mut root = tree.list("");
    root.sort();
    let package = tree
        .read("package.json")
        .ok()
        .and_then(|b| String::from_utf8(b.to_vec()).ok());
    Seen {
        tree,
        root,
        package,
    }
}

fn evidence(profile: &Profile<'_>, seen: &Seen<'_>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for signal in profile.detect {
        for e in seen.signal(signal) {
            if !out.contains(&e) {
                out.push(e);
            }
        }
    }
    out
}

/// Every built-in profile the project uses. A lone `.env` with no other evidence falls back
/// to `dotenv`.
#[must_use]
pub fn detect(tree: &dyn Tree) -> Vec<Detection> {
    let seen = seen(tree);
    let mut out: Vec<Detection> = BUILTIN
        .iter()
        .filter_map(|p| {
            let evidence = evidence(p, &seen);
            if evidence.is_empty() {
                return None;
            }
            Some(Detection {
                profile: p.name.to_owned(),
                evidence,
            })
        })
        .collect();
    let other = out.iter().any(|d| d.profile != "example");
    if !other && tree.kind(".env") == Some(Kind::File) {
        out.insert(
            0,
            Detection {
                profile: "dotenv".to_owned(),
                evidence: vec![".env".to_owned()],
            },
        );
    }
    out
}
