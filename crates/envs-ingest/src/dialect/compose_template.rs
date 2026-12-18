//! The template syntax of compose-go v2.18.0 (template/template.go), checked without an
//! environment. compose-go substitutes while it parses, so a `$` no environment can
//! substitute fails the whole file. The text after an operator is read only in some
//! environments, so an error there is not certain; required variables pass.
//! `substitute` applies the same walk with values, for the compose expansion stage.

use zeroize::Zeroizing;

/// How the templates of one value read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Template {
    Valid,
    /// A `${` that is not a valid substitution where compose-go always substitutes: the value
    /// itself, and the text after the first closing brace of a match.
    Invalid,
    /// An invalid substitution only in the text after an operator, which compose-go reads
    /// in some environments, or operators nested deeper than envs follows.
    Unconfirmed,
}

/// Nested defaults envs follows; real files rarely nest more than twice.
const DEPTH: usize = 16;

pub(super) fn check(value: &str) -> Template {
    walk(value, 0)
}

/// `[_a-z]` under the case-insensitive flag, which also folds to the long s and the Kelvin sign.
fn name_start(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic() || matches!(c, '\u{17F}' | '\u{212A}')
}

fn name_len(s: &str) -> usize {
    let mut chars = s.char_indices();
    match chars.next() {
        Some((_, c)) if name_start(c) => {}
        _ => return 0,
    }
    chars
        .find(|(_, c)| !(name_start(*c) || c.is_ascii_digit()))
        .map_or(s.len(), |(i, _)| i)
}

/// The length of the operator right after a name: `:-`, `-`, `:+`, `+`, `:?` or `?`.
fn op_len(s: &[u8]) -> usize {
    match s {
        [b':', b'-' | b'+' | b'?', ..] => 2,
        [b'-' | b'+' | b'?', ..] => 1,
        _ => 0,
    }
}

/// `ReplaceAllStringFunc` over `DefaultPattern`, then `DefaultReplacementAppliedFunc` on
/// each braced match. A default is walked as its own string; the rest after the first
/// closing brace lies inside the match and is read as the outer walk would read it.
fn walk(s: &str, depth: usize) -> Template {
    if depth > DEPTH {
        return Template::Unconfirmed;
    }
    let mut nested = false;
    let mut line = Line::default();
    let mut i = 0;
    while let Some(off) = s[i..].find('$') {
        let at = i + off;
        let after = at + 1;
        match s[after..].chars().next() {
            Some('$') => i = after + 1,
            Some(c) if name_start(c) => i = after + name_len(&s[after..]),
            Some('{') => {
                let Some(end) = braced(s, after + 1, &mut line) else {
                    return Template::Invalid;
                };
                let found = &s[at..end];
                let head = first_closing(found).map_or(found, |ci| &found[..=ci]);
                let inner = &head[2..head.len() - 1];
                let name = name_len(inner);
                let op = op_len(&inner.as_bytes()[name..]);
                if op > 0 {
                    // A later certain error still decides, so the walk goes on.
                    nested |= walk(&inner[name + op..], depth + 1) != Template::Valid;
                    i = at + head.len();
                } else {
                    i = end;
                }
            }
            _ => i = after,
        }
    }
    if nested {
        Template::Unconfirmed
    } else {
        Template::Valid
    }
}

/// The current line of a walk: where it ends and its last closing brace, so the greedy
/// `.*` of each match on it costs nothing after the first.
#[derive(Default)]
struct Line {
    end: usize,
    last_close: Option<usize>,
}

/// The braced alternative after `${`: a name, then an operator and the greedy `.*` up to
/// the last closing brace of the line, or a closing brace right away. Returns its end.
fn braced(s: &str, from: usize, line: &mut Line) -> Option<usize> {
    let name = name_len(&s[from..]);
    if name == 0 {
        return None;
    }
    let e = from + name;
    let op = op_len(&s.as_bytes()[e..]);
    if op > 0 {
        let body = e + op;
        if body >= line.end {
            let end = s[body..].find('\n').map_or(s.len(), |k| body + k);
            *line = Line {
                end,
                last_close: s[body..end].rfind('}').map(|k| body + k),
            };
        }
        if let Some(close) = line.last_close.filter(|c| *c >= body) {
            return Some(close + 1);
        }
    }
    (s.as_bytes().get(e) == Some(&b'}')).then_some(e + 1)
}

/// Why a substitution failed, as compose-go reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// `InvalidTemplateError`.
    Invalid,
    /// `MissingRequiredError` from `?` or `:?`.
    Required,
    /// Operators nested deeper than envs follows.
    Deep,
}

/// The variables a substitution reads, and where it reports a variable that is not set.
pub(crate) trait Mapping {
    fn get(&mut self, name: &str) -> Option<Zeroizing<String>>;
    /// The reference warns and substitutes empty text.
    fn unset(&mut self);
}

/// `template.Substitute`: the walk of `check`, now with values. The text after the first
/// closing brace of a match is read as the outer walk reads it, so only defaults recurse.
pub(crate) fn substitute(s: &str, m: &mut dyn Mapping) -> Result<Zeroizing<String>, Failure> {
    substitute_at(s, m, 0)
}

fn substitute_at(s: &str, m: &mut dyn Mapping, depth: usize) -> Result<Zeroizing<String>, Failure> {
    if depth > DEPTH {
        return Err(Failure::Deep);
    }
    let mut out = Zeroizing::new(String::with_capacity(s.len()));
    let mut line = Line::default();
    let mut copied = 0;
    let mut i = 0;
    while let Some(off) = s[i..].find('$') {
        let at = i + off;
        let after = at + 1;
        let value = match s[after..].chars().next() {
            Some('$') => {
                i = after + 1;
                Zeroizing::new("$".to_owned())
            }
            Some(c) if name_start(c) => {
                i = after + name_len(&s[after..]);
                lookup(m, &s[after..i])
            }
            Some('{') => {
                let end = braced(s, after + 1, &mut line).ok_or(Failure::Invalid)?;
                let found = &s[at..end];
                let head = first_closing(found).map_or(found, |ci| &found[..=ci]);
                let inner = &head[2..head.len() - 1];
                let name = name_len(inner);
                let op = op_len(&inner.as_bytes()[name..]);
                if op > 0 {
                    i = at + head.len();
                    apply(
                        &inner[..name],
                        &inner[name..name + op],
                        &inner[name + op..],
                        m,
                        depth,
                    )?
                } else {
                    i = end;
                    lookup(m, &inner[..name])
                }
            }
            _ => {
                i = after;
                continue;
            }
        };
        out.push_str(&s[copied..at]);
        out.push_str(&value);
        copied = i;
    }
    out.push_str(&s[copied..]);
    Ok(out)
}

fn lookup(m: &mut dyn Mapping, name: &str) -> Zeroizing<String> {
    m.get(name).unwrap_or_else(|| {
        m.unset();
        Zeroizing::new(String::new())
    })
}

/// The substitution functions of template.go for one operator.
fn apply(
    name: &str,
    op: &str,
    rest: &str,
    m: &mut dyn Mapping,
    depth: usize,
) -> Result<Zeroizing<String>, Failure> {
    let value = m.get(name);
    let set = value.is_some();
    let full = value.as_ref().is_some_and(|v| !v.is_empty());
    let empty = || Zeroizing::new(String::new());
    match op {
        ":-" | "-" if (op == ":-" && !full) || !set => substitute_at(rest, m, depth + 1),
        ":+" | "+" if (op == ":+" && full) || (op == "+" && set) => {
            substitute_at(rest, m, depth + 1)
        }
        ":+" | "+" => Ok(value.unwrap_or_else(empty)),
        ":?" | "?" if (op == ":?" && !full) || !set => {
            substitute_at(rest, m, depth + 1)?;
            Err(Failure::Required)
        }
        _ => Ok(value.unwrap_or_else(empty)),
    }
}

/// `getFirstBraceClosingIndex`, which skips the byte after each opening brace.
fn first_closing(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut open: i64 = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'}' {
            open -= 1;
            if open == 0 {
                return Some(i);
            }
        }
        if b[i] == b'{' {
            open += 1;
            i += 1;
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syntax_errors_are_found_at_any_depth() {
        for ok in [
            "plain",
            "$",
            "$1",
            "$$",
            "$A",
            "${A}",
            "${A:-x}",
            "${A-}",
            "${A:?msg}",
            "${A:-${B}}",
            "${A:-x}y}",
            "${A:-{}}",
            "a $ b",
        ] {
            assert_eq!(check(ok), Template::Valid, "{ok}");
        }
        for bad in [
            "${",
            "${B",
            "${}",
            "${A:x}",
            "x ${1}",
            "${A:-x}y${}}",
            "${A:-${}}${",
            "${A:+x}${",
            "${A:-x}${}",
        ] {
            assert_eq!(check(bad), Template::Invalid, "{bad}");
        }
        for nested in ["${A:-${}}", "${A?${}}", "${A+${}}", "${A:-${B:+${}}}"] {
            assert_eq!(check(nested), Template::Unconfirmed, "{nested}");
        }
        let deep = "${A:-".repeat(40) + &"}".repeat(40);
        assert_eq!(check(&deep), Template::Unconfirmed);
        let wide = "${A:-x}".repeat(40);
        assert_eq!(check(&wide), Template::Valid);
        assert_eq!(check(&(wide + "${")), Template::Invalid);
    }
}
