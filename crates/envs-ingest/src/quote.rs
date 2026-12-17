//! Spellings of a value in each quote style. A spelling is only a candidate: the edit
//! keeps it only if the dialect reads it back to the same value.

use zeroize::Zeroizing;

use crate::cst::QuoteStyle;
use crate::dialect::{Dialect, devcontainer, envrc};

/// Plainest first.
pub(crate) const PLAINEST: [QuoteStyle; 4] = [
    QuoteStyle::Bare,
    QuoteStyle::Single,
    QuoteStyle::Double,
    QuoteStyle::Backtick,
];

/// The spelling of `value` in `style`, or None when the style cannot hold it at all.
pub(crate) fn spell(dialect: Dialect, style: QuoteStyle, value: &str) -> Option<Zeroizing<String>> {
    // Compose and direnv expand a dollar outside single quotes in a later stage, so a
    // value written for them keeps any dollar inside single quotes, where it stays literal.
    let expands = matches!(dialect, Dialect::Compose | Dialect::DirenvDotenv);
    if expands && value.contains('$') && style != QuoteStyle::Single {
        return None;
    }
    match (dialect, style) {
        (Dialect::EnvrcLiteral, QuoteStyle::Bare) => value
            .bytes()
            .all(envrc::is_plain)
            .then(|| Zeroizing::new(value.to_owned())),
        (Dialect::EnvrcLiteral, QuoteStyle::Single) => {
            (!value.contains('\0')).then(|| envrc::single_quoted(value))
        }
        // Substitution would read a variable reference written into the value.
        (Dialect::DevcontainerJson, QuoteStyle::Double) => (!value.contains("${")
            && !value.contains('\0'))
        .then(|| devcontainer::json_string(value)),
        (Dialect::EnvrcLiteral | Dialect::DevcontainerJson, _) => None,
        (Dialect::ComposeRaw, QuoteStyle::Bare) => Some(Zeroizing::new(value.to_owned())),
        (Dialect::ComposeRaw, _)
        | (Dialect::Compose | Dialect::DirenvDotenv | Dialect::Systemd, QuoteStyle::Backtick) => {
            None
        }
        (Dialect::Systemd, QuoteStyle::Bare) => escaped(value, '\0', |ch| match ch {
            '\n' | '\r' => Err(()),
            '\\' => Ok(Some("\\\\")),
            _ => Ok(None),
        }),
        (_, QuoteStyle::Bare) => bare(dialect, value),
        (Dialect::Compose, QuoteStyle::Single) => {
            if value.ends_with('\\') {
                return None;
            }
            escaped(value, '\'', |ch| match ch {
                '\'' => Ok(Some("\\'")),
                _ => Ok(None),
            })
        }
        (_, QuoteStyle::Single) => wrap('\'', value),
        (_, QuoteStyle::Backtick) => wrap('`', value),
        (Dialect::Compose, QuoteStyle::Double) => escaped(value, '"', |ch| match ch {
            '\\' => Ok(Some("\\\\")),
            '"' => Ok(Some("\\\"")),
            '\n' => Ok(Some("\\n")),
            '\r' => Ok(Some("\\r")),
            '\t' => Ok(Some("\\t")),
            _ => Ok(None),
        }),
        (Dialect::Systemd, QuoteStyle::Double) => escaped(value, '"', |ch| match ch {
            '"' => Ok(Some("\\\"")),
            '\\' => Ok(Some("\\\\")),
            '`' => Ok(Some("\\`")),
            '$' => Ok(Some("\\$")),
            _ => Ok(None),
        }),
        (_, QuoteStyle::Double) => escaped(value, '"', |ch| match ch {
            '"' => Err(()),
            '\n' => Ok(Some("\\n")),
            // Node expands only the LF escape and drops every CR byte.
            '\r' if dialect == Dialect::NodeParseEnv => Err(()),
            '\r' => Ok(Some("\\r")),
            '\\' if dialect == Dialect::DirenvDotenv => Ok(Some("\\\\")),
            _ => Ok(None),
        }),
    }
}

/// Wraps value in quote q (none for NUL), replacing each char as `map` says; Err refuses.
fn escaped(
    value: &str,
    q: char,
    map: impl Fn(char) -> Result<Option<&'static str>, ()>,
) -> Option<Zeroizing<String>> {
    // Each escape doubles at most one byte, so the buffer never moves.
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 2 + 2));
    if q != '\0' {
        out.push(q);
    }
    for ch in value.chars() {
        match map(ch) {
            Err(()) => return None,
            Ok(Some(spelled)) => out.push_str(spelled),
            Ok(None) => out.push(ch),
        }
    }
    if q != '\0' {
        out.push(q);
    }
    Some(out)
}

fn wrap(q: char, value: &str) -> Option<Zeroizing<String>> {
    if value.contains(q) {
        return None;
    }
    let mut out = Zeroizing::new(String::with_capacity(value.len() + 2));
    out.push(q);
    out.push_str(value);
    out.push(q);
    Some(out)
}

fn bare(dialect: Dialect, value: &str) -> Option<Zeroizing<String>> {
    // envs 0.x wrote a bare value only from this set; the other dialects try any bare text.
    if dialect == Dialect::Envs0
        && !value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_./:@%+,=-".contains(ch))
    {
        return None;
    }
    Some(Zeroizing::new(value.to_owned()))
}
