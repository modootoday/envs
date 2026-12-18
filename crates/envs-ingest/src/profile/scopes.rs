//! envs-scopes: the file list `envFileList` of `@modootoday/envs-config` 0.13.3 builds for
//! the envs 0.x loader. Names after `.env.` are dot-separated segments: one environment, one
//! domain from `envs.domains.toml`, and a trailing `local`; rank is local 8 + domain 4 +
//! environment 2. The loader takes the first definition, and the root `.env` comes first.

use crate::finding::FindingCode;

use super::plan::{LayoutFinding, Params, truthy};
use super::tree::{Kind, Tree};

const ENVIRONMENTS: [&str; 3] = ["development", "production", "staging"];
const REGISTRY: [&str; 1] = ["envs.domains.toml"];
const ENV_DIR: &str = ".env.d";

/// One candidate file and what its name says.
struct Layer {
    path: String,
    domain: Option<String>,
    environment: Option<&'static str>,
    local: bool,
}

impl Layer {
    fn rank(&self) -> u8 {
        let mut rank = 0;
        if self.environment.is_some() {
            rank += 2;
        }
        if self.domain.is_some() {
            rank += 4;
        }
        if self.local {
            rank += 8;
        }
        rank
    }

    fn base(&self) -> bool {
        self.domain.is_none() && self.environment.is_none() && !self.local
    }
}

fn note(findings: &mut Vec<LayoutFinding>, target: &str, subject: &str, code: FindingCode) {
    findings.push(LayoutFinding {
        target: target.to_owned(),
        subject: subject.to_owned(),
        line: 0,
        code,
        cause: None,
    });
}

/// The domain ids of the registry: each `[domains.<id>]` table header. Any other way of
/// writing the domains table is refused rather than read loosely.
fn domains(text: &str) -> Result<Vec<String>, FindingCode> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let header = line.starts_with('[');
        if let Some(rest) = line.strip_prefix("[domains.") {
            let id = rest.strip_suffix(']').ok_or(FindingCode::Unconfirmed)?;
            let mut chars = id.chars();
            let first = chars.next().is_some_and(|c| c.is_ascii_lowercase());
            let tail = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            if !first || !tail {
                return Err(FindingCode::Unconfirmed);
            }
            out.push(id.to_owned());
        } else if (header && line.contains("domains")) || line.starts_with("domains") {
            return Err(FindingCode::Unconfirmed);
        }
    }
    if out.is_empty() {
        return Err(FindingCode::Unconfirmed);
    }
    Ok(out)
}

/// `isCandidate` of discover.ts.
fn candidate(name: &str) -> bool {
    !(name == ".env.example"
        || name == "example"
        || name.starts_with(".env.bak")
        || name.starts_with("bak")
        || name == ".env.backups"
        || name == "README"
        || name == "README.md")
}

/// `parseEnvFilename`; Err holds a name with an unknown segment, None a name that is not an
/// env file at all.
fn parse(name: &str, path: String, registry: &[String]) -> Option<Result<Layer, String>> {
    let tail = name.strip_prefix(".env")?;
    let mut layer = Layer {
        path,
        domain: None,
        environment: None,
        local: false,
    };
    if tail.is_empty() {
        return Some(Ok(layer));
    }
    let tail = tail.strip_prefix('.')?;
    let mut segments: Vec<&str> = tail.split('.').collect();
    if segments.last() == Some(&"local") {
        layer.local = true;
        segments.pop();
    }
    let mut unknown = false;
    for segment in segments {
        if layer.environment.is_none()
            && let Some(env) = ENVIRONMENTS.iter().copied().find(|e| *e == segment)
        {
            layer.environment = Some(env);
            continue;
        }
        if layer.domain.is_none() && registry.iter().any(|d| d == segment) {
            layer.domain = Some(segment.to_owned());
            continue;
        }
        unknown = true;
    }
    if unknown {
        return Some(Err(layer.path));
    }
    Some(Ok(layer))
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    // libuv returns directory entries in strcmp order, which Node passes on.
    names.sort();
    names
}

fn discover(
    tree: &dyn Tree,
    registry: &[String],
    target: &str,
    findings: &mut Vec<LayoutFinding>,
) -> Vec<Layer> {
    let mut layers = Vec::new();
    let mut visit = |name: &str, path: String, inside: bool| {
        if !candidate(name) {
            return;
        }
        let for_parser = if inside && !name.starts_with(".env") {
            format!(".env.{name}")
        } else {
            name.to_owned()
        };
        match parse(&for_parser, path, registry) {
            None => {}
            Some(Ok(layer)) => layers.push(layer),
            Some(Err(path)) => note(findings, target, &path, FindingCode::UnknownLayer),
        }
    };
    for name in sorted(tree.list("")) {
        if name == ENV_DIR || (name != ".env" && !name.starts_with(".env.")) {
            continue;
        }
        if tree.kind(&name) == Some(Kind::File) {
            visit(&name, name.clone(), false);
        }
    }
    for name in sorted(tree.list(ENV_DIR)) {
        let path = format!("{ENV_DIR}/{name}");
        if tree.kind(&path) == Some(Kind::File) {
            visit(&name, path, true);
        }
    }
    layers.sort_by_key(Layer::rank);
    layers
}

/// The files `envFileList` returns, highest precedence first.
pub(crate) fn plan(
    tree: &dyn Tree,
    params: &Params<'_>,
    target: &str,
    findings: &mut Vec<LayoutFinding>,
) -> Result<Vec<String>, FindingCode> {
    let Some(file) = REGISTRY.iter().find(|p| tree.kind(p) == Some(Kind::File)) else {
        note(findings, target, REGISTRY[0], FindingCode::MissingFile);
        return Err(FindingCode::MissingFile);
    };
    let registry = tree
        .read(file)
        .ok()
        .and_then(|b| String::from_utf8(b.to_vec()).ok())
        .ok_or(FindingCode::ReadFailed)
        .and_then(|t| domains(&t));
    let registry = match registry {
        Ok(r) => r,
        Err(code) => {
            note(findings, target, file, code);
            return Err(code);
        }
    };
    let environment = params.get("environment");
    let include_root = params.get("include_root_env").is_none_or(truthy);
    let exclude_local = params.get("exclude_local").is_some_and(truthy);
    let only = params.inputs.lists.get("domains");
    let mut applied: Vec<String> = discover(tree, &registry, target, findings)
        .into_iter()
        .filter(|l| include_root || !l.base())
        .filter(|l| match (&l.domain, only) {
            (Some(d), Some(only)) => only.contains(d),
            _ => true,
        })
        .filter(|l| !(exclude_local && l.local))
        .filter(|l| match environment {
            None => l.environment.is_none(),
            Some(e) => l.environment.is_none_or(|le| le == e),
        })
        .map(|l| l.path)
        .collect();
    if include_root && tree.kind(".env") == Some(Kind::File) {
        applied.push(".env".to_owned());
    }
    let mut ordered: Vec<String> = Vec::new();
    for path in applied.into_iter().rev() {
        if !ordered.contains(&path) {
            ordered.push(path);
        }
    }
    Ok(ordered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_rank_as_the_reference_does() {
        let reg = vec!["api".to_owned()];
        let rank = |n: &str| match parse(n, n.to_owned(), &reg) {
            Some(Ok(l)) => Some(l.rank()),
            _ => None,
        };
        assert_eq!(rank(".env"), Some(0));
        assert_eq!(rank(".env.api"), Some(4));
        assert_eq!(rank(".env.api.local"), Some(12));
        assert_eq!(rank(".env.production.api"), Some(6));
        assert_eq!(rank(".env.local"), Some(8));
        assert_eq!(rank(".env.web"), None);
        assert_eq!(rank(".envx"), None);
    }

    #[test]
    fn registry_headers_only() {
        assert_eq!(
            domains("[domains.api]\nprefixes = [\"API_\"]\n"),
            Ok(vec!["api".to_owned()])
        );
        assert_eq!(
            domains("[domains]\napi = {}\n"),
            Err(FindingCode::Unconfirmed)
        );
        assert_eq!(domains(""), Err(FindingCode::Unconfirmed));
    }
}
