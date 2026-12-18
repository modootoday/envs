//! direnv 2.38.2 `pkg/dotenv` `expandEnv`: each unquoted or double-quoted value is split at
//! every backslash-dollar, which becomes a dollar, and each piece goes through Go `os.Expand`.
//! A name is looked up in the keys read so far, then in the environment, where an empty
//! value takes the `:-` default. Each `dotenv` call exports every key, which later calls see,
//! and sets PWD to the directory of its file (`internal/cmd/cmd_dotenv.go`).

use std::collections::HashMap;

use zeroize::Zeroizing;

use crate::cst::{Entry, QuoteStyle};
use crate::finding::FindingCode;

use super::work::Work;
use super::{ExpansionError, HostContext, Lookup, Out, Site, push};

type Env = HashMap<String, Zeroizing<String>>;

pub(super) fn run(
    units: &[Vec<&Entry>],
    env: &dyn Lookup,
    host: &HostContext,
    work: &mut Work,
    out: &mut Out,
) -> Result<(), ExpansionError> {
    let mut exported: Env = HashMap::new();
    for (u, unit) in units.iter().enumerate() {
        let mut dotenv: Env = HashMap::new();
        for (i, entry) in unit.iter().enumerate() {
            let at = Site::of(u, i, entry);
            let value = if entry.quote() == QuoteStyle::Single {
                entry.value().clone()
            } else {
                let mut vars = Vars {
                    dotenv: &dotenv,
                    exported: &exported,
                    env,
                    directory: host.unit_directories.get(u).map(String::as_str),
                    work: &mut *work,
                    unset: false,
                    unresolved: false,
                    spent: false,
                };
                let value = expand_env(entry.value(), &mut vars);
                if vars.spent {
                    return Err(at.refuse(FindingCode::ExpansionLimit));
                }
                if vars.unset {
                    out.find(at, FindingCode::UnsetVariable);
                }
                if vars.unresolved {
                    out.find(at, FindingCode::UnresolvedVariable);
                }
                value
            };
            dotenv.insert(entry.key().to_owned(), value.clone());
            out.set(u, i, value);
        }
        exported.extend(dotenv);
    }
    Ok(())
}

/// What the mapping of one value reads, and what it noticed.
struct Vars<'a> {
    dotenv: &'a Env,
    exported: &'a Env,
    env: &'a dyn Lookup,
    directory: Option<&'a str>,
    work: &'a mut Work,
    unset: bool,
    unresolved: bool,
    spent: bool,
}

impl Vars<'_> {
    /// The expander of expandEnv; every value it hands out is charged as work.
    fn get(&mut self, name: &str) -> Zeroizing<String> {
        let (key, default) = match name.split_once(":-") {
            Some((k, d)) => (k, Some(d)),
            None => (name, None),
        };
        let value = if let Some(v) = self.dotenv.get(key) {
            v.clone()
        } else {
            let v = self.getenv(key);
            match default {
                Some(d) if v.is_empty() => Zeroizing::new(d.to_owned()),
                None if v.is_empty() => {
                    self.unset = true;
                    v
                }
                _ => v,
            }
        };
        if self.spent || !self.work.take(value.len()) {
            self.spent = true;
            return super::empty();
        }
        value
    }

    /// os.Getenv in the direnv dotenv process: earlier dotenv calls exported their keys, and
    /// PWD is the directory of the file being read.
    fn getenv(&mut self, key: &str) -> Zeroizing<String> {
        // Go keeps no environment name holding = or NUL.
        if key.contains(['=', '\0']) {
            return super::empty();
        }
        if key == "PWD" {
            if let Some(dir) = self.directory {
                return Zeroizing::new(dir.to_owned());
            }
            self.unresolved = true;
        }
        self.exported
            .get(key)
            .cloned()
            .or_else(|| self.work.caller(self.env, key))
            .unwrap_or_else(super::empty)
    }
}

fn expand_env(value: &str, vars: &mut Vars<'_>) -> Zeroizing<String> {
    let mut mapping = |name: &str| vars.get(name);
    let mut out = Zeroizing::new(String::with_capacity(value.len()));
    let mut pieces = value.split("\\$");
    if let Some(first) = pieces.next() {
        os_expand(first, &mut mapping, &mut out);
    }
    for piece in pieces {
        push(&mut out, "$");
        os_expand(piece, &mut mapping, &mut out);
    }
    out
}

fn is_special(c: u8) -> bool {
    matches!(
        c,
        b'*' | b'#' | b'$' | b'@' | b'!' | b'?' | b'-' | b'0'..=b'9'
    )
}

fn is_alnum(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

/// Go `os.Expand` with `getShellName`. The next closing brace is remembered, so a run of
/// unclosed `${` costs linear time.
fn os_expand(
    s: &str,
    mapping: &mut dyn FnMut(&str) -> Zeroizing<String>,
    out: &mut Zeroizing<String>,
) {
    let bytes = s.as_bytes();
    let mut next_close: Option<Option<usize>> = None;
    let mut copied = 0;
    let mut pos = 0;
    while pos < bytes.len() {
        if bytes[pos] != b'$' || pos + 1 >= bytes.len() {
            pos += 1;
            continue;
        }
        push(out, &s[copied..pos]);
        let at = pos + 1;
        let (name, width): (Option<&str>, usize) = if bytes[at] == b'{' {
            if bytes.len() > at + 2 && is_special(bytes[at + 1]) && bytes[at + 2] == b'}' {
                (Some(&s[at + 1..at + 2]), 3)
            } else {
                let close = match next_close {
                    Some(Some(found)) if found > at => Some(found),
                    Some(None) => None,
                    _ => {
                        let found = s[at + 1..].find('}').map(|k| at + 1 + k);
                        next_close = Some(found);
                        found
                    }
                };
                match close {
                    Some(end) if end == at + 1 => (None, 2),
                    Some(end) => (Some(&s[at + 1..end]), end - at + 1),
                    None => (None, 1),
                }
            }
        } else if is_special(bytes[at]) {
            (Some(&s[at..=at]), 1)
        } else {
            let len = bytes[at..].iter().take_while(|c| is_alnum(**c)).count();
            if len == 0 {
                (None, 0)
            } else {
                (Some(&s[at..at + len]), len)
            }
        };
        match name {
            Some(key) => push(out, &mapping(key)),
            None if width == 0 => push(out, "$"),
            None => {}
        }
        pos = at + width;
        copied = pos;
    }
    push(out, &s[copied..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expand(s: &str) -> String {
        let mut out = Zeroizing::new(String::new());
        os_expand(s, &mut |n: &str| Zeroizing::new(format!("<{n}>")), &mut out);
        out.as_str().to_owned()
    }

    #[test]
    fn os_expand_follows_go() {
        for (input, want) in [
            ("$A b", "<A> b"),
            ("${A}b", "<A>b"),
            ("${A:-x}", "<A:-x>"),
            ("$", "$"),
            ("a$", "a$"),
            ("$ x", "$ x"),
            ("${}x", "x"),
            ("${x", "x"),
            ("${${A}", "<${A>"),
            ("$1a", "<1>a"),
            ("${#}", "<#>"),
            ("${#x}", "<#x>"),
            ("$-", "<->"),
            ("${", ""),
        ] {
            assert_eq!(expand(input), want, "{input}");
        }
    }
}
