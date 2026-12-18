//! Dev Containers CLI 0.93.0 `src/spec-common/variableSubstitution.ts`. Each `${...}` on one
//! line is split at `:` into a variable and its arguments. Three passes run as the CLI runs
//! them: host variables, then `devcontainerId`, then `containerEnv`, which only the
//! container knows; envs keeps that one literal, with a finding.

use zeroize::Zeroizing;

use crate::cst::Entry;
use crate::finding::FindingCode;

use super::{ExpansionError, HostContext, Lookup, Out, Site, push};

/// The variables the CLI knows; any other `${...}` stays as written.
const KNOWN: [&str; 8] = [
    "env",
    "localEnv",
    "localWorkspaceFolder",
    "localWorkspaceFolderBasename",
    "containerWorkspaceFolder",
    "containerWorkspaceFolderBasename",
    "devcontainerId",
    "containerEnv",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Host,
    Id,
    Container,
}

struct Context<'a> {
    env: &'a dyn Lookup,
    host: &'a HostContext,
    container_folder: Option<Zeroizing<String>>,
}

/// What one pass did to a value: its findings, or the code that refuses it.
struct Report {
    codes: Vec<FindingCode>,
}

pub(super) fn run(
    units: &[Vec<&Entry>],
    env: &dyn Lookup,
    host: &HostContext,
    out: &mut Out,
) -> Result<(), ExpansionError> {
    let mut ctx = Context {
        env,
        host,
        container_folder: None,
    };
    // The CLI resolves the container folder against the host once, before anything else.
    let folder = match host.container_workspace_folder.as_deref() {
        Some(raw) if !raw.is_empty() => {
            ctx.container_folder = Some(Zeroizing::new(raw.to_owned()));
            let mut report = Report { codes: Vec::new() };
            Some(resolve(raw, Pass::Host, &ctx, &mut report))
        }
        other => other.map(|_| Ok(Zeroizing::new(String::new()))),
    };
    let mut folder_failed = None;
    match folder {
        Some(Ok(f)) => ctx.container_folder = Some(f),
        Some(Err(code)) => folder_failed = Some(code),
        None => {}
    }
    for (u, unit) in units.iter().enumerate() {
        for (i, entry) in unit.iter().enumerate() {
            let at = Site::of(u, i, entry);
            if let Some(code) = folder_failed {
                return Err(at.refuse(code));
            }
            let mut report = Report { codes: Vec::new() };
            let mut value = entry.value().clone();
            for pass in [Pass::Host, Pass::Id, Pass::Container] {
                value = resolve(&value, pass, &ctx, &mut report).map_err(|c| at.refuse(c))?;
            }
            for code in report.codes {
                out.find(at, code);
            }
            out.set(u, i, value);
        }
    }
    Ok(())
}

/// `value.replace(/\$\{(.*?)\}/g, ...)` for one pass. The next closing brace and line break
/// are remembered, so a run of unclosed `${` costs linear time.
fn resolve(
    value: &str,
    pass: Pass,
    ctx: &Context<'_>,
    report: &mut Report,
) -> Result<Zeroizing<String>, FindingCode> {
    let mut out = Zeroizing::new(String::with_capacity(value.len()));
    let mut close = Ahead::Unknown;
    let mut stop = Ahead::Unknown;
    let mut copied = 0;
    let mut i = 0;
    while let Some(off) = value[i..].find("${") {
        let at = i + off;
        let body = at + 2;
        let c = next(&mut close, value, body, |ch| ch == '}');
        let t = next(&mut stop, value, body, |ch| {
            matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}')
        });
        let Some(c) = c.filter(|c| t.is_none_or(|t| *c < t)) else {
            i = at + 1;
            continue;
        };
        push(&mut out, &value[copied..at]);
        let whole = &value[at..=c];
        let inner = &value[body..c];
        let mut parts = inner.split(':');
        let variable = parts.next().unwrap_or("");
        let args: Vec<&str> = parts.collect();
        let replaced = match pass {
            Pass::Host => host_variable(whole, variable, &args, ctx, report)?,
            Pass::Id if variable == "devcontainerId" => {
                match ctx
                    .host
                    .devcontainer_id
                    .as_deref()
                    .filter(|id| !id.is_empty())
                {
                    Some(id) => Zeroizing::new(id.to_owned()),
                    None => unresolved(whole, report),
                }
            }
            Pass::Container if variable == "containerEnv" => {
                if args.is_empty() {
                    return Err(FindingCode::InvalidTemplate);
                }
                report.codes.push(FindingCode::ContainerVariable);
                Zeroizing::new(whole.to_owned())
            }
            Pass::Id | Pass::Container => Zeroizing::new(whole.to_owned()),
        };
        push(&mut out, &replaced);
        i = c + 1;
        copied = i;
    }
    push(&mut out, &value[copied..]);
    Ok(out)
}

/// The next position at or after `from` where `want` holds, cached while it lies ahead.
#[derive(Clone, Copy)]
enum Ahead {
    Unknown,
    At(usize),
    Never,
}

fn next(cache: &mut Ahead, s: &str, from: usize, want: fn(char) -> bool) -> Option<usize> {
    match *cache {
        Ahead::At(p) if p >= from => Some(p),
        Ahead::Never => None,
        _ => {
            let p = s[from..].find(want).map(|k| from + k);
            *cache = p.map_or(Ahead::Never, Ahead::At);
            p
        }
    }
}

fn unresolved(whole: &str, report: &mut Report) -> Zeroizing<String> {
    report.codes.push(FindingCode::UnresolvedVariable);
    Zeroizing::new(whole.to_owned())
}

/// `replaceWithContext`.
fn host_variable(
    whole: &str,
    variable: &str,
    args: &[&str],
    ctx: &Context<'_>,
    report: &mut Report,
) -> Result<Zeroizing<String>, FindingCode> {
    let windows = ctx.host.windows;
    let local = ctx.host.local_workspace_folder.as_deref();
    let container = ctx.container_folder.as_deref().map(String::as_str);
    let text = |s: &str| Zeroizing::new(s.to_owned());
    Ok(match variable {
        "env" | "localEnv" => {
            let Some(name) = args.first() else {
                return Err(FindingCode::InvalidTemplate);
            };
            let name = if windows {
                name.to_lowercase()
            } else {
                (*name).to_owned()
            };
            match ctx.env.get(&name) {
                Some(v) => v,
                None => {
                    if let Some(default) = args.get(1) {
                        text(default)
                    } else {
                        report.codes.push(FindingCode::UnsetVariable);
                        text("")
                    }
                }
            }
        }
        "localWorkspaceFolder" => local.map_or_else(|| unresolved(whole, report), text),
        "localWorkspaceFolderBasename" => local.map_or_else(
            || unresolved(whole, report),
            |p| {
                text(if windows {
                    win32_basename(p)
                } else {
                    posix_basename(p)
                })
            },
        ),
        "containerWorkspaceFolder" => container.map_or_else(|| unresolved(whole, report), text),
        "containerWorkspaceFolderBasename" => {
            container.map_or_else(|| unresolved(whole, report), |p| text(posix_basename(p)))
        }
        v if KNOWN.contains(&v) => text(whole),
        _ => unresolved(whole, report),
    })
}

/// Node `path.posix.basename`.
fn posix_basename(p: &str) -> &str {
    let trimmed = p.trim_end_matches('/');
    trimmed.rsplit('/').next().unwrap_or("")
}

/// Node `path.win32.basename`: either slash separates, and a drive letter is not a name.
fn win32_basename(p: &str) -> &str {
    let b = p.as_bytes();
    let p = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        &p[2..]
    } else {
        p
    };
    let trimmed = p.trim_end_matches(['/', '\\']);
    trimmed.rsplit(['/', '\\']).next().unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basenames_follow_node_path() {
        assert_eq!(posix_basename("/workspaces/app/"), "app");
        assert_eq!(posix_basename("/"), "");
        assert_eq!(posix_basename(""), "");
        assert_eq!(win32_basename("C:\\src\\app"), "app");
        assert_eq!(win32_basename("C:"), "");
        assert_eq!(win32_basename("c:/a/b//"), "b");
    }
}
