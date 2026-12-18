//! dotenv-expand 13.0.0 `lib/main.js`, which 12.0.2 and 12.0.3 share byte for byte. Each key
//! is expanded against the keys before it and the process environment, which wins even when
//! empty. After each replacement the value is searched again from its start.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::Entry;
use crate::finding::FindingCode;

use super::js::{self, Object};
use super::work::Work;
use super::{ExpansionError, Lookup, Out, Site};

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
        let mut running: Env = HashMap::new();
        for &(key, i) in &object.order {
            let at = Site::of(u, i, unit[i]);
            if js::inherited(key) {
                return Err(at.refuse(FindingCode::ReservedName));
            }
            let file_value = unit[i].value();
            let value = match process(&written, env, work, key) {
                Some(p) if !p.is_empty() && *p != **file_value => p,
                _ => {
                    let mut stage = Stage {
                        written: &written,
                        env,
                        running: &running,
                        work: &mut *work,
                        at,
                        out: &mut *out,
                    };
                    stage.expand_value(file_value)?
                }
            };
            let resolved = js::resolve_escapes(&value);
            running.insert(key.to_owned(), resolved.clone());
            out.set(u, i, resolved);
        }
        for &(key, i) in &object.order {
            if let Some(v) = out.get(u, i) {
                written.insert(key.to_owned(), v.clone());
            }
        }
    }
    Ok(())
}

/// The process environment: what earlier units wrote, then the caller's environment.
fn process(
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
    running: &'a Env,
    work: &'a mut Work,
    at: Site,
    out: &'a mut Out,
}

/// One match of the reference regex: the whole template and the expression inside it.
struct Match {
    template: Range<usize>,
    expression: Range<usize>,
}

impl Stage<'_> {
    /// `{ ...runningParsed, ...processEnv }[key]`.
    fn lookup(&mut self, key: &str) -> Result<Option<Zeroizing<String>>, ExpansionError> {
        if js::inherited(key) {
            return Err(self.at.refuse(FindingCode::ReservedName));
        }
        if let Some(v) = process(self.written, self.env, self.work, key) {
            return Ok(Some(v));
        }
        Ok(self.running.get(key).cloned())
    }

    fn expand_value(&mut self, value: &str) -> Result<Zeroizing<String>, ExpansionError> {
        let mut result = Zeroizing::new(value.to_owned());
        let mut seen = Seen::default();
        while let Some(m) = find(&result) {
            self.work.spend(result.len(), self.at)?;
            seen.add(&result);
            let template = Zeroizing::new(result[m.template].to_owned());
            let expression = &result[m.expression];
            let (key, rest, plus) = split(expression);
            let (key, rest) = (key.to_owned(), Zeroizing::new(rest.to_owned()));
            let found = self.lookup(&key)?;
            let truthy = found.as_ref().is_some_and(|v| !v.is_empty());
            let replacement: Zeroizing<String> = if plus {
                if truthy { rest } else { super::empty() }
            } else if truthy {
                let v = found.unwrap_or_else(super::empty);
                if seen.has(&v) {
                    self.out.find(self.at, FindingCode::CyclicReference);
                    rest
                } else {
                    v
                }
            } else {
                if rest.is_empty() {
                    self.out.find(self.at, FindingCode::UnsetVariable);
                }
                rest
            };
            self.work.spend(replacement.len(), self.at)?;
            if let Some(next) = js::replace_first(&result, &template, &replacement) {
                result = next;
            }
            if self.running.get(&key).is_some_and(|r| **r == *result) {
                break;
            }
        }
        Ok(result)
    }
}

/// The first match of `/(?<!\\)\${([^{}]+)}|(?<!\\)\$([A-Za-z_][A-Za-z0-9_]*)/`.
fn find(s: &str) -> Option<Match> {
    let b = s.as_bytes();
    let mut from = 0;
    while let Some(off) = s[from..].find('$') {
        let at = from + off;
        from = at + 1;
        if at > 0 && b[at - 1] == b'\\' {
            continue;
        }
        match b.get(at + 1) {
            Some(b'{') => {
                let body = at + 2;
                let close = s[body..].find(['{', '}']).map(|k| body + k);
                if let Some(c) = close.filter(|c| b[*c] == b'}' && *c > body) {
                    return Some(Match {
                        template: at..c + 1,
                        expression: body..c,
                    });
                }
            }
            Some(c) if c.is_ascii_alphabetic() || *c == b'_' => {
                let body = at + 1;
                let end = s[body..]
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .map_or(s.len(), |k| body + k);
                return Some(Match {
                    template: at..end,
                    expression: body..end,
                });
            }
            _ => {}
        }
    }
    None
}

/// The key, the text after the first operator, and whether the operator is `:+` or `+`.
/// With no operator the reference splits on the string "null", as `split(null)` does.
fn split(expression: &str) -> (&str, &str, bool) {
    let op = expression.char_indices().find_map(|(i, c)| {
        let tail = &expression[i..];
        match c {
            ':' if tail.starts_with(":+") => Some(":+"),
            '+' => Some("+"),
            ':' if tail.starts_with(":-") => Some(":-"),
            '-' => Some("-"),
            _ => None,
        }
    });
    let splitter = op.unwrap_or("null");
    let plus = matches!(op, Some(":+" | "+"));
    match expression.split_once(splitter) {
        Some((key, rest)) => (key, rest, plus),
        None => (expression, "", plus),
    }
}

/// The results a value has passed through, for the self-reference check.
#[derive(Default)]
struct Seen {
    hashes: HashMap<u64, Vec<usize>>,
    texts: Vec<Zeroizing<String>>,
}

impl Seen {
    fn hash(text: &str) -> u64 {
        let mut h = DefaultHasher::new();
        text.hash(&mut h);
        h.finish()
    }

    fn add(&mut self, text: &str) {
        if self.has(text) {
            return;
        }
        let h = Self::hash(text);
        self.hashes.entry(h).or_default().push(self.texts.len());
        self.texts.push(Zeroizing::new(text.to_owned()));
    }

    fn has(&self, text: &str) -> bool {
        self.hashes
            .get(&Self::hash(text))
            .is_some_and(|ids| ids.iter().any(|&i| *self.texts[i] == *text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_follows_the_first_operator_or_the_string_null() {
        assert_eq!(split("A:-b"), ("A", "b", false));
        assert_eq!(split("A-b:-c"), ("A", "b:-c", false));
        assert_eq!(split("A:+b"), ("A", "b", true));
        assert_eq!(split("A+b"), ("A", "b", true));
        assert_eq!(split("A"), ("A", "", false));
        assert_eq!(split("nullable"), ("", "able", false));
    }

    #[test]
    fn find_skips_escaped_and_nested_braces() {
        let m = find("\\${A} ${B{} $C").expect("match");
        assert_eq!(m.template, 12..14);
        let m = find("x${A B}").expect("match");
        assert_eq!(m.expression, 3..6);
        assert!(find("${} $1 \\$A").is_none());
    }
}
