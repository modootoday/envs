//! Spellings of a value in each quote style. A spelling is only a candidate: the edit
//! keeps it only if the dialect reads it back to the same value.

use zeroize::Zeroizing;

use crate::cst::QuoteStyle;
use crate::dialect::Dialect;

/// Plainest first.
pub(crate) const PLAINEST: [QuoteStyle; 4] = [
    QuoteStyle::Bare,
    QuoteStyle::Single,
    QuoteStyle::Double,
    QuoteStyle::Backtick,
];

/// The spelling of `value` in `style`, or None when the style cannot hold it at all.
pub(crate) fn spell(dialect: Dialect, style: QuoteStyle, value: &str) -> Option<Zeroizing<String>> {
    match style {
        QuoteStyle::Bare => bare(dialect, value),
        QuoteStyle::Single => wrap('\'', value),
        QuoteStyle::Backtick => wrap('`', value),
        QuoteStyle::Double => {
            // Each escape doubles at most one byte, so the buffer never moves.
            let mut out = Zeroizing::new(String::with_capacity(value.len() * 2 + 2));
            out.push('"');
            for ch in value.chars() {
                match ch {
                    '"' => return None,
                    '\n' => out.push_str("\\n"),
                    // Node expands only the LF escape and drops every CR byte.
                    '\r' if dialect == Dialect::NodeParseEnv => return None,
                    '\r' => out.push_str("\\r"),
                    _ => out.push(ch),
                }
            }
            out.push('"');
            Some(out)
        }
    }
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
