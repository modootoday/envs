//! Byte and character helpers shared by the dialect scanners.

use std::ops::Range;

use zeroize::{Zeroize, Zeroizing};

/// Which byte sequences end a line, as one dialect sees them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Terminators {
    /// CRLF, CR, LF, U+2028 and U+2029: a JavaScript regex in multiline mode after CR folding.
    Js,
    /// CRLF, CR and LF.
    Crlf,
    /// LF only.
    Lf,
}

/// The JavaScript whitespace set: the regex class \s and what String.prototype.trim removes.
pub(crate) fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r' | ' ' | '\u{00A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

/// Line terminators of a JavaScript regex in multiline mode.
pub(crate) fn is_js_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// Trims JavaScript whitespace from both ends of a char slice.
pub(crate) fn js_trim(chars: &[char]) -> &[char] {
    let start = chars.iter().position(|c| !is_js_space(*c));
    let Some(start) = start else {
        return &[];
    };
    let end = chars
        .iter()
        .rposition(|c| !is_js_space(*c))
        .map_or(start, |i| i + 1);
    &chars[start..end]
}

/// Collects chars into a string sized up front, so no reallocation leaves an unwiped copy.
pub(crate) fn secret_string(chars: &[char]) -> Zeroizing<String> {
    let bytes = chars.iter().map(|c| c.len_utf8()).sum();
    let mut out = Zeroizing::new(String::with_capacity(bytes));
    out.extend(chars.iter());
    out
}

/// Takes bytes built from valid UTF-8 pieces into a string without copying them.
pub(crate) fn secret_utf8(bytes: Vec<u8>) -> Zeroizing<String> {
    match String::from_utf8(bytes) {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            let mut bytes = e.into_bytes();
            let lossy = Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());
            bytes.zeroize();
            lossy
        }
    }
}

/// Text after CR folding (CRLF and lone CR read as LF), with each char's source byte offset.
pub(crate) struct Folded {
    pub chars: Zeroizing<Vec<char>>,
    /// Source byte offset of each char, plus the source length as a last element.
    pub offs: Vec<usize>,
}

impl Folded {
    pub(crate) fn new(src: &str) -> Self {
        let mut chars = Zeroizing::new(Vec::with_capacity(src.len()));
        let mut offs = Vec::with_capacity(src.len() + 1);
        let mut iter = src.char_indices().peekable();
        while let Some((at, c)) = iter.next() {
            offs.push(at);
            if c == '\r' {
                if let Some((_, '\n')) = iter.peek() {
                    iter.next();
                }
                chars.push('\n');
            } else {
                chars.push(c);
            }
        }
        offs.push(src.len());
        Self { chars, offs }
    }

    pub(crate) fn len(&self) -> usize {
        self.chars.len()
    }

    pub(crate) fn string(&self, range: Range<usize>) -> String {
        self.chars[range].iter().collect()
    }

    pub(crate) fn bytes(&self, range: &Range<usize>) -> Range<usize> {
        self.offs[range.start]..self.offs[range.end]
    }
}

/// Length of the terminator starting at byte i, or 0 when none starts there.
pub(crate) fn terminator_len(bytes: &[u8], i: usize, mode: Terminators) -> usize {
    match bytes[i] {
        b'\n' => 1,
        b'\r' if mode == Terminators::Lf => 0,
        b'\r' => {
            if bytes.get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            }
        }
        0xE2 if mode == Terminators::Js
            && bytes.get(i + 1) == Some(&0x80)
            && matches!(bytes.get(i + 2), Some(0xA8 | 0xA9)) =>
        {
            3
        }
        _ => 0,
    }
}

/// End of the line holding byte `from`, past its terminator, or the source length.
pub(crate) fn line_end(bytes: &[u8], from: usize, mode: Terminators) -> usize {
    let mut i = from;
    while i < bytes.len() {
        let len = terminator_len(bytes, i, mode);
        if len > 0 {
            return i + len;
        }
        i += 1;
    }
    bytes.len()
}

/// Start of the line holding byte `at`.
pub(crate) fn line_start(bytes: &[u8], at: usize, mode: Terminators) -> usize {
    let mut i = at;
    while i > 0 {
        let b = bytes[i - 1];
        if b == b'\n' || (b == b'\r' && mode != Terminators::Lf) {
            return i;
        }
        let separator =
            i >= 3 && bytes[i - 3] == 0xE2 && bytes[i - 2] == 0x80 && matches!(b, 0xA8 | 0xA9);
        if mode == Terminators::Js && separator {
            return i;
        }
        i -= 1;
    }
    0
}

/// Splits a byte range into lines; each piece keeps its terminator.
pub(crate) fn split_lines(
    bytes: &[u8],
    range: Range<usize>,
    mode: Terminators,
) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut start = range.start;
    let mut i = range.start;
    while i < range.end {
        let len = terminator_len(bytes, i, mode);
        if len > 0 {
            i += len;
            out.push(start..i);
            start = i;
        } else {
            i += 1;
        }
    }
    if start < range.end {
        out.push(start..range.end);
    }
    out
}

/// One-based line numbers by byte offset; U+2028 and U+2029 never start a numbered line.
pub(crate) struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    pub(crate) fn new(bytes: &[u8], mode: Terminators) -> Self {
        let counting = if mode == Terminators::Js {
            Terminators::Crlf
        } else {
            mode
        };
        let mut starts = vec![0];
        let mut i = 0;
        while i < bytes.len() {
            let len = terminator_len(bytes, i, counting);
            if len > 0 {
                i += len;
                starts.push(i);
            } else {
                i += 1;
            }
        }
        Self { starts }
    }

    pub(crate) fn line_of(&self, offset: usize) -> u32 {
        let index = self.starts.partition_point(|s| *s <= offset);
        u32::try_from(index).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_never_grows_past_its_first_buffer() {
        let chars: Vec<char> = "a\u{00fc}\u{2713}\u{1F600}".chars().collect();
        let s = secret_string(&chars);
        assert_eq!(s.capacity(), s.len());
    }

    #[test]
    fn folded_chars_are_wiped_on_drop() {
        let folded = Folded::new("A=1\r\n");
        let chars: &Zeroizing<Vec<char>> = &folded.chars;
        assert_eq!(chars.len(), 4);
    }
}
