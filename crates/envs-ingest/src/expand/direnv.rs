//! direnv 2.38.2 `pkg/dotenv` `expandEnv`: each unquoted or double-quoted value is split at
//! every backslash-dollar, which becomes a dollar, and each piece goes through Go `os.Expand`.
//! A name is looked up in the keys read so far, then in the environment, where an empty
//! value takes the `:-` default. Each `dotenv` call exports every key, which later calls see.

use std::collections::HashMap;

use zeroize::Zeroizing;

use crate::cst::{Entry, QuoteStyle};
use crate::finding::FindingCode;

use super::{Lookup, Out, Site};

type Env = HashMap<String, Zeroizing<String>>;

pub(super) fn run(units: &[Vec<&Entry>], env: &dyn Lookup, out: &mut Out) {
    let mut exported: Env = HashMap::new();
    for (u, unit) in units.iter().enumerate() {
        let mut dotenv: Env = HashMap::new();
        for (i, entry) in unit.iter().enumerate() {
            let at = Site::of(u, i, entry);
            let value = if entry.quote() == QuoteStyle::Single {
                entry.value().clone()
            } else {
                let getenv = |name: &str| -> Zeroizing<String> {
                    // Go keeps no environment name holding '=' or NUL.
                    if name.contains(['=', '\0']) {
                        return super::empty();
                    }
                    exported
                        .get(name)
                        .cloned()
                        .or_else(|| env.get(name))
                        .unwrap_or_else(super::empty)
                };
                let mut unset = false;
                let value = expand_env(entry.value(), &dotenv, &getenv, &mut unset);
                if unset {
                    out.find(at, FindingCode::UnsetVariable);
                }
                value
            };
            dotenv.insert(entry.key().to_owned(), value.clone());
            out.set(u, i, value);
        }
        exported.extend(dotenv);
    }
}

fn expand_env(
    value: &str,
    dotenv: &Env,
    getenv: &dyn Fn(&str) -> Zeroizing<String>,
    unset: &mut bool,
) -> Zeroizing<String> {
    let mut mapping = |name: &str| -> Zeroizing<String> {
        let (key, default) = match name.split_once(":-") {
            Some((k, d)) => (k, Some(d)),
            None => (name, None),
        };
        if let Some(v) = dotenv.get(key) {
            return v.clone();
        }
        let v = getenv(key);
        match default {
            Some(d) if v.is_empty() => Zeroizing::new(d.to_owned()),
            None if v.is_empty() => {
                *unset = true;
                v
            }
            _ => v,
        }
    };
    let mut out = Zeroizing::new(String::with_capacity(value.len()));
    let mut pieces = value.split("\\$");
    if let Some(first) = pieces.next() {
        os_expand(first, &mut mapping, &mut out);
    }
    for piece in pieces {
        out.push('$');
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
fn os_expand(s: &str, mapping: &mut dyn FnMut(&str) -> Zeroizing<String>, out: &mut String) {
    let bytes = s.as_bytes();
    let mut next_close: Option<Option<usize>> = None;
    let mut copied = 0;
    let mut pos = 0;
    while pos < bytes.len() {
        if bytes[pos] != b'$' || pos + 1 >= bytes.len() {
            pos += 1;
            continue;
        }
        out.push_str(&s[copied..pos]);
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
            Some(key) => out.push_str(&mapping(key)),
            None if width == 0 => out.push('$'),
            None => {}
        }
        pos = at + width;
        copied = pos;
    }
    out.push_str(&s[copied..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expand(s: &str) -> String {
        let mut out = String::new();
        os_expand(s, &mut |n: &str| Zeroizing::new(format!("<{n}>")), &mut out);
        out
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
