//! What the JavaScript references rely on: the key order of a plain object, the members every
//! object inherits, and the replacement patterns of `String.prototype.replace`.

use std::collections::HashMap;

use zeroize::Zeroizing;

use crate::cst::Entry;

use super::push;

/// The members of `Object.prototype` in Node.js 22; reading one that is not an own property
/// gives a function or an object, which the references then mishandle.
const INHERITED: [&str; 12] = [
    "constructor",
    "__defineGetter__",
    "__defineSetter__",
    "hasOwnProperty",
    "__lookupGetter__",
    "__lookupSetter__",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toString",
    "valueOf",
    "__proto__",
    "toLocaleString",
];

pub(super) fn inherited(name: &str) -> bool {
    INHERITED.contains(&name)
}

/// A canonical array index, which a plain object lists first, in numeric order.
fn array_index(key: &str) -> Option<u32> {
    if key.is_empty() || (key.len() > 1 && key.starts_with('0')) {
        return None;
    }
    if !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    key.parse::<u32>().ok().filter(|n| *n != u32::MAX)
}

/// The parsed object a unit makes: each key once, at its first position, holding the value
/// of its last entry. Keys come in `for...in` order.
pub(super) struct Object<'u> {
    /// Key and the index of the entry whose value the object holds.
    pub(super) order: Vec<(&'u str, usize)>,
}

impl<'u> Object<'u> {
    pub(super) fn new(unit: &[&'u Entry]) -> Self {
        let mut slot: HashMap<&'u str, usize> = HashMap::new();
        let mut order: Vec<(&'u str, usize)> = Vec::new();
        for (i, entry) in unit.iter().enumerate() {
            let key = entry.key();
            if let Some(&s) = slot.get(key) {
                order[s].1 = i;
            } else {
                slot.insert(key, order.len());
                order.push((key, i));
            }
        }
        let (mut indices, names): (Vec<_>, Vec<_>) = order
            .into_iter()
            .partition(|(k, _)| array_index(k).is_some());
        indices.sort_by_key(|(k, _)| array_index(k));
        indices.extend(names);
        Self { order: indices }
    }
}

/// `String.prototype.replace` with a string pattern: the first occurrence of `needle` is
/// replaced, and `$$`, `$&`, `` $` `` and `$'` in the replacement are expanded.
pub(super) fn replace_first(
    haystack: &str,
    needle: &str,
    replacement: &str,
) -> Option<Zeroizing<String>> {
    let at = haystack.find(needle)?;
    let end = at + needle.len();
    let mut out = Zeroizing::new(String::with_capacity(haystack.len() + replacement.len()));
    push(&mut out, &haystack[..at]);
    let r = replacement.as_bytes();
    let mut copied = 0;
    let mut i = 0;
    while i < r.len() {
        if r[i] != b'$' || i + 1 == r.len() {
            i += 1;
            continue;
        }
        let insert = match r[i + 1] {
            b'$' => "$",
            b'&' => needle,
            b'`' => &haystack[..at],
            b'\'' => &haystack[end..],
            _ => {
                i += 1;
                continue;
            }
        };
        push(&mut out, &replacement[copied..i]);
        push(&mut out, insert);
        i += 2;
        copied = i;
    }
    push(&mut out, &replacement[copied..]);
    push(&mut out, &haystack[end..]);
    Some(out)
}

/// `value.replace(/\\\$/g, '$')`.
pub(super) fn resolve_escapes(value: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(value.len()));
    let mut pieces = value.split("\\$");
    if let Some(first) = pieces.next() {
        out.push_str(first);
    }
    for piece in pieces {
        out.push('$');
        out.push_str(piece);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_patterns_follow_get_substitution() {
        for (hay, needle, rep, want) in [
            ("a$Xb", "$X", "v", "avb"),
            ("a$Xb", "$X", "$$", "a$b"),
            ("a$Xb", "$X", "[$&]", "a[$X]b"),
            ("a$Xb", "$X", "$`", "aab"),
            ("a$Xb", "$X", "$'", "abb"),
            ("a$Xb", "$X", "$1$<n>$", "a$1$<n>$b"),
            ("$X$X", "$X", "1", "1$X"),
        ] {
            let got = replace_first(hay, needle, rep).expect("found");
            assert_eq!(got.as_str(), want, "{hay} {rep}");
        }
        assert!(replace_first("abc", "$X", "v").is_none());
    }

    #[test]
    fn array_indices_are_canonical() {
        assert_eq!(array_index("0"), Some(0));
        assert_eq!(array_index("4294967294"), Some(4_294_967_294));
        for not in ["", "01", "4294967295", "1e3", "-1", " 1"] {
            assert_eq!(array_index(not), None, "{not}");
        }
    }
}
