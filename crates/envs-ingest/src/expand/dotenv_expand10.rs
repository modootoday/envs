//! dotenv-expand 10.0.0 `lib/main.js`, which Next.js bundles. Each step takes the right-most
//! unescaped `$`, reads a reference there and replaces the first occurrence of its text in
//! the value. A key not yet expanded is read as written, so forward references resolve.

use std::collections::HashMap;
use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::Entry;
use crate::finding::FindingCode;

use super::js::{self, Object};
use super::work::Work;
use super::{ExpansionError, Lookup, Out, Site};

/// Steps one value may take. The reference recurses once per step and Node.js 22 overflows
/// its stack near 9000; past this bound envs refuses rather than guess where.
const STEPS: usize = 1000;

type Env = HashMap<String, Zeroizing<String>>;

pub(super) fn run(
    units: &[Vec<&Entry>],
    env: &dyn Lookup,
    work: &mut Work,
    out: &mut Out,
) -> Result<(), ExpansionError> {
    let mut written: Env = HashMap::new();
    for (u, unit) in units.iter().enumerate() {
        let object = Object::new(unit);
        let mut parsed: Env = HashMap::new();
        for &(key, i) in &object.order {
            if js::inherited(key) {
                return Err(Site::of(u, i, unit[i]).refuse(FindingCode::ReservedName));
            }
            parsed.insert(key.to_owned(), unit[i].value().clone());
        }
        for &(key, i) in &object.order {
            let at = Site::of(u, i, unit[i]);
            let start =
                environment(&written, env, work, key).unwrap_or_else(|| parsed[key].clone());
            let mut stage = Stage {
                written: &written,
                env,
                parsed: &parsed,
                work: &mut *work,
                at,
                out: &mut *out,
            };
            let value = js::resolve_escapes(&stage.interpolate(start)?);
            parsed.insert(key.to_owned(), value.clone());
            out.set(u, i, value);
        }
        for &(key, _) in &object.order {
            written.insert(key.to_owned(), parsed[key].clone());
        }
    }
    Ok(())
}

/// process.env: what earlier units wrote, then the caller's environment.
fn environment(
    written: &Env,
    env: &dyn Lookup,
    work: &mut Work,
    name: &str,
) -> Option<Zeroizing<String>> {
    written
        .get(name)
        .cloned()
        .or_else(|| work.caller(env, name))
}

struct Stage<'a> {
    written: &'a Env,
    env: &'a dyn Lookup,
    parsed: &'a Env,
    work: &'a mut Work,
    at: Site,
    out: &'a mut Out,
}

/// A reference read at the right-most unescaped `$`: its text, name and default.
struct Group {
    text: Range<usize>,
    name: Range<usize>,
    default: Option<Range<usize>>,
}

impl Stage<'_> {
    fn interpolate(
        &mut self,
        mut value: Zeroizing<String>,
    ) -> Result<Zeroizing<String>, ExpansionError> {
        for _ in 0..=STEPS {
            self.work.spend(value.len(), self.at)?;
            let Some(last) = last_unescaped_dollar(&value) else {
                return Ok(value);
            };
            let Some(g) = group_at(&value, last) else {
                return Ok(value);
            };
            let name = &value[g.name.clone()];
            if js::inherited(name) {
                return Err(self.at.refuse(FindingCode::ReservedName));
            }
            let from_env =
                environment(self.written, self.env, self.work, name).filter(|v| !v.is_empty());
            let default = g
                .default
                .clone()
                .map(|d| &value[d])
                .filter(|d| !d.is_empty());
            let replacement = if let Some(v) = from_env {
                v
            } else if let Some(d) = default {
                Zeroizing::new(d.to_owned())
            } else if let Some(p) = self.parsed.get(name).filter(|p| !p.is_empty()) {
                p.clone()
            } else {
                self.out.find(self.at, FindingCode::UnsetVariable);
                super::empty()
            };
            self.work.spend(replacement.len(), self.at)?;
            let group = Zeroizing::new(value[g.text].to_owned());
            if let Some(next) = js::replace_first(&value, &group, &replacement) {
                value = next;
            }
        }
        Err(self.at.refuse(FindingCode::ExpansionLimit))
    }
}

/// `_searchLast(value, /(?!(?<=\\))\$/g)`: the last `$` with no backslash before it.
fn last_unescaped_dollar(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    (0..b.len())
        .rev()
        .find(|&i| b[i] == b'$' && (i == 0 || b[i - 1] != b'\\'))
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// `/((?!(?<=\\))\${?([\w]+)(?::-([^}\\]*))?}?)/` at `at`, where the scan starts; no later
/// position can match, as every later `$` has a backslash before it.
fn group_at(s: &str, at: usize) -> Option<Group> {
    let b = s.as_bytes();
    let word = |from: usize| b[from..].iter().take_while(|c| is_word(**c)).count();
    let mut p = at + 1;
    if b.get(p) == Some(&b'{') && word(p + 1) > 0 {
        p += 1;
    }
    let len = word(p);
    if len == 0 {
        return None;
    }
    let name = p..p + len;
    p += len;
    let mut default = None;
    if b[p..].starts_with(b":-") {
        let from = p + 2;
        let n = b[from..]
            .iter()
            .take_while(|c| **c != b'}' && **c != b'\\')
            .count();
        default = Some(from..from + n);
        p = from + n;
    }
    if b.get(p) == Some(&b'}') {
        p += 1;
    }
    Some(Group {
        text: at..p,
        name,
        default,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_follow_the_reference_regex() {
        let read = |s: &str| {
            let at = last_unescaped_dollar(s)?;
            group_at(s, at).map(|g| {
                (
                    s[g.text].to_owned(),
                    s[g.name].to_owned(),
                    g.default.map(|d| s[d].to_owned()),
                )
            })
        };
        let some = |t: &str, n: &str, d: Option<&str>| {
            Some((t.to_owned(), n.to_owned(), d.map(str::to_owned)))
        };
        assert_eq!(read("x$A}y"), some("$A}", "A", None));
        assert_eq!(read("${A:-b\\c}"), some("${A:-b", "A", Some("b")));
        assert_eq!(read("${A:-}"), some("${A:-}", "A", Some("")));
        assert_eq!(read("$A $"), None);
        assert_eq!(read("${-x}"), None);
        assert_eq!(read("$A \\$B"), some("$A", "A", None));
    }
}
