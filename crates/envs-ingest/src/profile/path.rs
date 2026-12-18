//! Path arithmetic over the caller's tree: `/`-separated, relative to the project root unless
//! absolute. Nothing here touches a file system.

use super::tree::{Kind, Tree};

/// Joins a relative path onto a base and folds `.` and `..`; an absolute path replaces the
/// base. None when `..` climbs above the root.
pub(crate) fn join(base: &str, rel: &str) -> Option<String> {
    let (absolute, joined) = if rel.starts_with('/') {
        (true, rel.to_owned())
    } else {
        (base.starts_with('/'), format!("{base}/{rel}"))
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    let body = parts.join("/");
    Some(if absolute { format!("/{body}") } else { body })
}

/// The directory part of a path, or the empty path for a root entry.
pub(crate) fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) => "/",
        Some(cut) => &path[..cut],
        None => "",
    }
}

/// Whether the last component holds a glob character.
pub(crate) fn has_glob(path: &str) -> bool {
    let name = &path[path.rfind('/').map_or(0, |i| i + 1)..];
    name.contains(['*', '?'])
}

/// `*` and `?` in the last component, as glob(3) matches them: a leading dot only matches a
/// leading dot. Matches that are regular files come back in byte order.
pub(crate) fn glob(tree: &dyn Tree, path: &str) -> Vec<String> {
    let dir = parent(path);
    let pattern = &path[path.rfind('/').map_or(0, |i| i + 1)..];
    let mut names: Vec<String> = tree
        .list(dir)
        .into_iter()
        .filter(|n| !n.starts_with('.') || pattern.starts_with('.'))
        .filter(|n| matches(pattern.as_bytes(), n.as_bytes()))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| {
            if dir == "/" {
                format!("/{n}")
            } else if dir.is_empty() {
                n
            } else {
                format!("{dir}/{n}")
            }
        })
        .filter(|p| tree.kind(p) == Some(Kind::File))
        .collect()
}

fn matches(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|i| matches(rest, &name[i..])),
        Some((b'?', rest)) => !name.is_empty() && matches(rest, &name[1..]),
        Some((c, rest)) => name.first() == Some(c) && matches(rest, &name[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_folds_dots_and_keeps_absolute_paths() {
        assert_eq!(join("", ".env").as_deref(), Some(".env"));
        assert_eq!(join("a/b", "../c").as_deref(), Some("a/c"));
        assert_eq!(join("a", "/etc/x").as_deref(), Some("/etc/x"));
        assert_eq!(join("", "../x"), None);
        assert_eq!(join("/etc", "./x").as_deref(), Some("/etc/x"));
    }

    #[test]
    fn glob_matches_one_component() {
        assert!(matches(b"*.env", b"a.env"));
        assert!(!matches(b"*.env", b"a.envx"));
        assert!(matches(b"?.env", b"b.env"));
        assert!(has_glob("/x/*.env"));
        assert!(!has_glob("/x*/a.env"));
    }
}
