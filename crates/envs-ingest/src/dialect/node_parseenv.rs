//! Node `util.parseEnv`: a line-for-line port of `Dotenv::ParseContent` in `src/node_dotenv.cc`
//! (v22.23.4), run on the input with every CR byte removed, as Node does.

use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, LineSpan, NodeKind, QuoteStyle};
use crate::dialect::Dialect;
use crate::text::{LineIndex, Terminators, line_end, line_start};
use crate::tile::{Layout, Scan, assemble};

const LAYOUT: Layout = Layout {
    dialect: Dialect::NodeParseEnv,
    mode: Terminators::Lf,
    classify,
};

/// The input without CR bytes, with each remaining byte's source offset.
struct Stripped {
    b: Zeroizing<Vec<u8>>,
    offs: Vec<usize>,
}

impl Stripped {
    fn new(src: &[u8]) -> Self {
        let mut b = Zeroizing::new(Vec::with_capacity(src.len()));
        let mut offs = Vec::with_capacity(src.len());
        for (i, &x) in src.iter().enumerate() {
            if x != b'\r' {
                b.push(x);
                offs.push(i);
            }
        }
        Self { b, offs }
    }

    fn start(&self, j: usize) -> usize {
        self.offs.get(j).copied().unwrap_or_else(|| self.end(j))
    }

    /// Source offset just past stripped byte j - 1, so an insertion lands before any CR.
    fn end(&self, j: usize) -> usize {
        if j == 0 { 0 } else { self.offs[j - 1] + 1 }
    }

    fn span(&self, r: &Range<usize>) -> Range<usize> {
        if r.is_empty() {
            let at = self.end(r.start);
            return at..at;
        }
        self.start(r.start)..self.end(r.end)
    }
}

fn is_trim(x: u8) -> bool {
    matches!(x, b' ' | b'\t' | b'\n')
}

fn trim(b: &[u8], mut s: usize, mut e: usize) -> (usize, usize) {
    while s < e && is_trim(b[s]) {
        s += 1;
    }
    while e > s && is_trim(b[e - 1]) {
        e -= 1;
    }
    (s, e)
}

fn find(b: &[u8], from: usize, to: usize, x: u8) -> Option<usize> {
    if from >= to {
        return None;
    }
    b[from..to].iter().position(|y| *y == x).map(|i| i + from)
}

fn classify(line: &[u8]) -> NodeKind {
    match line.iter().find(|x| !matches!(x, b' ' | b'\t' | b'\r')) {
        None => NodeKind::Blank,
        Some(b'#') => NodeKind::Comment,
        Some(_) => NodeKind::Skipped,
    }
}

/// One `store_.insert_or_assign` call, in stripped positions.
struct Stored {
    key: Range<usize>,
    first: usize,
    value: Zeroizing<Vec<u8>>,
    quote: QuoteStyle,
    exported: bool,
    edit: Range<usize>,
    /// A stripped position on the entry's last line.
    last: usize,
}

pub(super) fn parse(text: &str) -> Document {
    let src = text.as_bytes();
    let s = Stripped::new(src);
    let index = LineIndex::new(src, Terminators::Lf);
    let entries = scan(&s.b)
        .into_iter()
        .map(|st| {
            let edit = s.span(&st.edit);
            let first = s.start(st.first);
            let last = s.start(st.last).max(first);
            Entry {
                key: String::from_utf8_lossy(&s.b[st.key.clone()]).into_owned(),
                value: Zeroizing::new(String::from_utf8_lossy(&st.value).into_owned()),
                quote: st.quote,
                concatenated: false,
                exported: st.exported,
                lines: LineSpan {
                    first: index.line_of(first),
                    last: index.line_of(last),
                },
                value_span: edit,
                span: line_start(src, first, Terminators::Lf)..line_end(src, last, Terminators::Lf),
                scope: None,
            }
        })
        .collect();
    assemble(
        &LAYOUT,
        src.to_vec(),
        &index,
        Scan {
            entries,
            regions: Vec::new(),
            findings: Vec::new(),
        },
    )
}

#[allow(clippy::too_many_lines)]
fn scan(b: &[u8]) -> Vec<Stored> {
    let mut out = Vec::new();
    let (mut cs, mut ce) = trim(b, 0, b.len());
    while cs < ce {
        if b[cs] == b'\n' || b[cs] == b'#' {
            cs = find(b, cs, ce, b'\n').map_or(ce, |nl| nl + 1);
            continue;
        }
        let first = cs;
        let Some(sep) = b[cs..ce]
            .iter()
            .position(|x| *x == b'=' || *x == b'\n')
            .map(|i| i + cs)
        else {
            break;
        };
        if b[sep] == b'\n' {
            cs = sep + 1;
            (cs, ce) = trim(b, cs, ce);
            continue;
        }
        let (mut ks, mut ke) = trim(b, cs, sep);
        cs = sep + 1;
        let mut exported = false;
        let empty = |key: Range<usize>, exported: bool| Stored {
            key,
            first,
            value: Zeroizing::new(Vec::new()),
            quote: QuoteStyle::Bare,
            exported,
            edit: sep + 1..sep + 1,
            last: sep,
        };
        if cs == ce || b[cs] == b'\n' {
            out.push(empty(ks..ke, false));
            continue;
        }
        (cs, ce) = trim(b, cs, ce);
        if ks == ke {
            continue;
        }
        if b[ks..ke].starts_with(b"export ") {
            exported = true;
            (ks, ke) = trim(b, ks + 7, ke);
        }
        if cs == ce {
            out.push(empty(ks..ke, exported));
            break;
        }
        let key = ks..ke;
        let front = b[cs];
        if front == b'"'
            && let Some(close) = find(b, cs + 1, ce, b'"')
        {
            let value = expand_newlines(&b[cs + 1..close]);
            out.push(Stored {
                key,
                first,
                value,
                quote: QuoteStyle::Double,
                exported,
                edit: cs..close + 1,
                last: close,
            });
            cs = find(b, close + 1, ce, b'\n').map_or(ce, |nl| nl + 1);
            continue;
        }
        if matches!(front, b'\'' | b'"' | b'`') {
            if let Some(close) = find(b, cs + 1, ce, front) {
                let quote = if front == b'\'' {
                    QuoteStyle::Single
                } else {
                    QuoteStyle::Backtick
                };
                let value = Zeroizing::new(b[cs + 1..close].to_vec());
                out.push(Stored {
                    key,
                    first,
                    value,
                    quote,
                    exported,
                    edit: cs..close + 1,
                    last: close,
                });
                cs = find(b, close + 1, ce, b'\n').map_or(ce, |nl| nl + 1);
                continue;
            }
            let value_end = find(b, cs, ce, b'\n');
            let end = value_end.unwrap_or(ce);
            let value = Zeroizing::new(b[cs..end].to_vec());
            out.push(Stored {
                key,
                first,
                value,
                quote: QuoteStyle::Bare,
                exported,
                edit: cs..end,
                last: cs,
            });
            match value_end {
                Some(nl) => cs = nl + 1,
                None => break,
            }
        } else {
            let nl = find(b, cs, ce, b'\n');
            let line_to = nl.unwrap_or(ce);
            let cut = find(b, cs, line_to, b'#').unwrap_or(line_to);
            let (vs, ve) = trim(b, cs, cut);
            let value = Zeroizing::new(b[vs..ve].to_vec());
            let edit = if vs == ve { cs..cs } else { vs..ve };
            out.push(Stored {
                key,
                first,
                value,
                quote: QuoteStyle::Bare,
                exported,
                edit,
                last: cs,
            });
            cs = nl.map_or(ce, |nl| nl + 1);
        }
        (cs, ce) = trim(b, cs, ce);
    }
    out
}

fn expand_newlines(s: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && s.get(i + 1) == Some(&b'n') {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stripped_bytes_are_wiped_on_drop() {
        let s = Stripped::new(b"A=1\r\n");
        let bytes: &Zeroizing<Vec<u8>> = &s.b;
        assert_eq!(bytes.as_slice(), b"A=1\n");
    }
}
