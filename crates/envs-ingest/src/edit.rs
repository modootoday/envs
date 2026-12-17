//! Edits: splice the source, parse it again, and keep the result only if it reads back.

use std::collections::HashMap;
use std::fmt;
use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry};
use crate::dialect::Dialect;
use crate::finding::{Finding, FindingCode};
use crate::quote::{PLAINEST, spell};

/// Why an edit was refused; the document is left unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditError {
    /// The dialect cannot read this key back as written.
    InvalidKey,
    /// No quote style of the dialect reads the value back exactly without disturbing others.
    Unrepresentable,
    /// The edit would change how other lines read: removing the key, or appending after a
    /// last line that takes the next line as its value (dotenv 16 reads A: then a line
    /// break as A with the following line as its value).
    Unstable,
    /// The dialect cannot add a key: devcontainer-json would have to choose between
    /// containerEnv and remoteEnv.
    Unsupported,
}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidKey => "the key cannot be written in this dialect",
            Self::Unrepresentable => "the value cannot be written so that it reads back the same",
            Self::Unstable => "the edit would change other values",
            Self::Unsupported => "the dialect cannot add a key",
        })
    }
}

impl std::error::Error for EditError {}

type Snapshot = Vec<(String, Zeroizing<String>)>;

/// One replaced byte range of the source and its replacement.
struct Splice<'a> {
    span: Range<usize>,
    with: &'a [u8],
}

/// Why a candidate was not kept.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rejection {
    /// The candidate disturbs other keys or raises findings elsewhere.
    Others,
    /// The candidate leaves the others alone but does not read back the wanted value.
    Target,
}

impl Document {
    /// Sets a key. An existing key gets only its winning value rewritten, in the same quote
    /// style when that reads back, else in the plainest style that does, with a finding. A
    /// value joined from several parts is always rewritten in the plainest style, with a finding.
    /// In devcontainer-json the winning value of each object that holds the key is rewritten,
    /// and a containerEnv value written with a control character reads back with an
    /// `altered-by-tool` finding.
    /// A new key is appended as a line at the end of the file, after export in envrc-literal.
    ///
    /// # Errors
    /// `InvalidKey`, `Unrepresentable`, `Unsupported` (a new devcontainer-json key), or
    /// `Unstable` when every appended line would change the last line; nothing changes.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), EditError> {
        let before = self.snapshot();
        if let Some(entry) = self.get(key) {
            // A value joined from several parts has no single style to keep.
            let current = (!entry.concatenated).then_some(entry.quote);
            let line = entry.lines.first;
            let mut spans: Vec<Range<usize>> = self
                .targets(key)
                .iter()
                .map(|e| e.value_span.clone())
                .collect();
            spans.sort_by_key(|s| s.start);
            let order = current
                .into_iter()
                .chain(PLAINEST.into_iter().filter(|s| Some(*s) != current));
            for style in order {
                let Some(spelling) = spell(self.dialect, style, value) else {
                    continue;
                };
                let splices: Vec<Splice<'_>> = spans
                    .iter()
                    .map(|span| Splice {
                        span: span.clone(),
                        with: spelling.as_bytes(),
                    })
                    .collect();
                if let Ok(next) = self.accept(&splices, &before, key, Some(value)) {
                    self.replace_with(next);
                    if Some(style) != current {
                        self.edit_findings.push(Finding {
                            line,
                            code: FindingCode::QuoteStyleChanged,
                        });
                    }
                    return Ok(());
                }
            }
            return Err(EditError::Unrepresentable);
        }
        let Some(prefix) = self.dialect.append_prefix() else {
            return Err(EditError::Unsupported);
        };
        if !self.dialect.accepts_key(key) {
            return Err(EditError::InvalidKey);
        }
        let eol = line_ending(self.dialect, &self.source);
        let lead: &[u8] = if self.source.is_empty() || ends_line(self.dialect, &self.source) {
            b""
        } else {
            eol
        };
        let mut disturbed = false;
        for style in PLAINEST {
            let Some(spelling) = spell(self.dialect, style, value) else {
                continue;
            };
            let size = lead.len() + prefix.len() + key.len() + 1 + spelling.len() + eol.len();
            let mut line = Zeroizing::new(Vec::with_capacity(size));
            line.extend_from_slice(lead);
            line.extend_from_slice(prefix.as_bytes());
            line.extend_from_slice(key.as_bytes());
            line.push(b'=');
            line.extend_from_slice(spelling.as_bytes());
            line.extend_from_slice(eol);
            let end = self.source.len();
            let splices = [Splice {
                span: end..end,
                with: &line,
            }];
            match self.accept(&splices, &before, key, Some(value)) {
                Ok(next) => {
                    self.replace_with(next);
                    return Ok(());
                }
                Err(Rejection::Others) => disturbed = true,
                Err(Rejection::Target) => {}
            }
        }
        // An appended line that disturbs the others means the last line is open-ended, which
        // no quoting of the new value can fix.
        Err(if disturbed {
            EditError::Unstable
        } else {
            EditError::Unrepresentable
        })
    }

    /// Removes every line that assigns the key, so no earlier duplicate takes over.
    /// Returns false when the key was absent.
    ///
    /// # Errors
    /// `Unstable` when the other values would not read back the same.
    pub fn remove(&mut self, key: &str) -> Result<bool, EditError> {
        let mut splices: Vec<Splice<'_>> = self
            .entries
            .iter()
            .filter(|e| e.key == key)
            .map(|e| Splice {
                span: e.span.clone(),
                with: b"",
            })
            .collect();
        // devcontainer-json lists remoteEnv after containerEnv whatever their file order.
        splices.sort_by_key(|s| s.span.start);
        if splices.is_empty() {
            return Ok(false);
        }
        let before = self.snapshot();
        let next = self
            .accept(&splices, &before, key, None)
            .map_err(|_| EditError::Unstable)?;
        self.replace_with(next);
        Ok(true)
    }

    /// The entries a set rewrites: the winning one, and in devcontainer-json the winning one
    /// of each object, since the CLI applies containerEnv and remoteEnv to different processes.
    fn targets(&self, key: &str) -> Vec<&Entry> {
        let mut out: Vec<&Entry> = Vec::new();
        for entry in self.entries.iter().rev().filter(|e| e.key == key) {
            let first = out.is_empty();
            if first || (entry.scope.is_some() && out.iter().all(|e| e.scope != entry.scope)) {
                out.push(entry);
            }
        }
        out
    }

    fn snapshot(&self) -> Snapshot {
        self.resolved()
            .into_iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect()
    }

    fn replace_with(&mut self, next: Document) {
        let kept = std::mem::take(&mut self.edit_findings);
        *self = next;
        self.edit_findings = kept;
    }

    fn accept(
        &self,
        splices: &[Splice<'_>],
        before: &Snapshot,
        key: &str,
        want: Option<&str>,
    ) -> Result<Document, Rejection> {
        let candidate = apply(&self.source, splices);
        let next = self
            .dialect
            .parse(&candidate)
            .map_err(|_| Rejection::Others)?;
        if !findings_kept(self, splices, &next.findings) {
            return Err(Rejection::Others);
        }
        let after = next.snapshot();
        let others = |s: &Snapshot| -> HashMap<String, Zeroizing<String>> {
            s.iter().filter(|(k, _)| k != key).cloned().collect()
        };
        if others(before) != others(&after) {
            return Err(Rejection::Others);
        }
        let target_ok = match want {
            Some(value) => {
                let written = next.targets(key);
                !written.is_empty() && written.iter().all(|e| e.value.as_str() == value)
            }
            None => next.get(key).is_none(),
        };
        if target_ok {
            Ok(next)
        } else {
            Err(Rejection::Target)
        }
    }
}

fn apply(source: &[u8], splices: &[Splice<'_>]) -> Zeroizing<Vec<u8>> {
    let size = source.len() + splices.iter().map(|s| s.with.len()).sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    let mut cursor = 0;
    for s in splices {
        out.extend_from_slice(&source[cursor..s.span.start]);
        out.extend_from_slice(s.with);
        cursor = s.span.end;
    }
    out.extend_from_slice(&source[cursor..]);
    out
}

/// Line breaks as the dialect's findings count them: CRLF, CR and LF, or LF alone where a
/// lone CR does not end a line.
fn breaks(dialect: Dialect, bytes: &[u8]) -> u32 {
    let mut n: u32 = 0;
    for (i, b) in bytes.iter().enumerate() {
        let counted = match b {
            b'\n' => true,
            b'\r' => dialect.lone_cr_ends_line() && bytes.get(i + 1) != Some(&b'\n'),
            _ => false,
        };
        n += u32::from(counted);
    }
    n
}

/// Whether every parse finding of the candidate was already there, at its line moved by the
/// edit. A finding inside a replaced region may land on any line of its replacement.
fn findings_kept(doc: &Document, splices: &[Splice<'_>], next: &[Finding]) -> bool {
    // Old line range of each splice, its added breaks, and the shift in front of it.
    let mut regions = Vec::with_capacity(splices.len());
    let (mut line, mut cursor, mut shift) = (1u32, 0usize, 0i64);
    for s in splices {
        line += breaks(doc.dialect, &doc.source[cursor..s.span.start]);
        let from = line;
        let to = from + breaks(doc.dialect, &doc.source[s.span.clone()]);
        let added = breaks(doc.dialect, s.with);
        regions.push((from, to, added, shift));
        shift += i64::from(added) - i64::from(to - from);
        line = to;
        cursor = s.span.end;
    }
    let moved = |l: u32, by: i64| u32::try_from(i64::from(l) + by).unwrap_or(0);
    let mut exact: HashMap<(u32, FindingCode), usize> = HashMap::new();
    // Per code, the new line range of each region holding old findings, with their count.
    let mut ranged: HashMap<FindingCode, Vec<(u32, u32, usize)>> = HashMap::new();
    for f in &doc.findings {
        // Regions are in file order, so their ends only grow: a binary search keeps this linear
        // in the findings when an edit makes one splice per line.
        let region = regions.get(regions.partition_point(|(_, to, _, _)| *to < f.line));
        match region {
            Some(&(from, _, added, by)) if f.line >= from => {
                let range = (moved(from, by), moved(from + added, by), 1);
                ranged.entry(f.code).or_default().push(range);
            }
            Some(&(_, _, _, by)) => *exact.entry((moved(f.line, by), f.code)).or_default() += 1,
            None => *exact.entry((moved(f.line, shift), f.code)).or_default() += 1,
        }
    }
    // A value written with a control character may raise this finding on its own lines.
    for &(from, _, added, by) in &regions {
        let range = (moved(from, by), moved(from + added, by), 1);
        ranged
            .entry(FindingCode::AlteredByTool)
            .or_default()
            .push(range);
    }
    for ranges in ranged.values_mut() {
        merge_ranges(ranges);
    }
    next.iter().all(|f| {
        if let Some(n) = exact.get_mut(&(f.line, f.code))
            && *n > 0
        {
            *n -= 1;
            return true;
        }
        ranged
            .get_mut(&f.code)
            .is_some_and(|ranges| take_in_range(ranges, f.line))
    })
}

/// Sorts ranges and folds equal ones into one with the summed count. Regions do not overlap
/// and follow each other, so both ends ascend together and only shared endpoints coincide.
fn merge_ranges(ranges: &mut Vec<(u32, u32, usize)>) {
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32, usize)> = Vec::with_capacity(ranges.len());
    for &(lo, hi, n) in ranges.iter() {
        match merged.last_mut() {
            Some(last) if (last.0, last.1) == (lo, hi) => last.2 += n,
            _ => merged.push((lo, hi, n)),
        }
    }
    *ranges = merged;
}

/// Uses one remaining finding from a range holding the line, the earliest such range first.
fn take_in_range(ranges: &mut [(u32, u32, usize)], line: u32) -> bool {
    let start = ranges.partition_point(|&(_, hi, _)| hi < line);
    for range in &mut ranges[start..] {
        if range.0 > line {
            return false;
        }
        // Holds by construction; checked so a broken order can only refuse an edit.
        if range.1 < line {
            continue;
        }
        if range.2 > 0 {
            range.2 -= 1;
            return true;
        }
    }
    false
}

/// The file's own line ending: whichever of CRLF, lone CR and LF ends the most lines, LF
/// when there is none. A dialect that does not read a lone CR as a line end never gets one.
fn line_ending(dialect: Dialect, source: &[u8]) -> &'static [u8] {
    let (mut crlf, mut cr, mut lf) = (0usize, 0usize, 0usize);
    for (i, b) in source.iter().enumerate() {
        match b {
            b'\r' if source.get(i + 1) == Some(&b'\n') => crlf += 1,
            b'\r' => cr += 1,
            b'\n' if i == 0 || source[i - 1] != b'\r' => lf += 1,
            _ => {}
        }
    }
    if !dialect.lone_cr_ends_line() {
        cr = 0;
    }
    if crlf > lf && crlf >= cr {
        b"\r\n"
    } else if cr > lf && cr > crlf {
        b"\r"
    } else {
        b"\n"
    }
}

fn ends_line(dialect: Dialect, source: &[u8]) -> bool {
    source.ends_with(b"\n") || (dialect.lone_cr_ends_line() && source.ends_with(b"\r"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(line: u32, code: FindingCode) -> Finding {
        Finding { line, code }
    }

    #[test]
    fn findings_are_compared_by_code_and_moved_line() {
        let doc = Dialect::Dotenv16.parse(b"A=1\n!!!\nB=2\n").expect("parse");
        let removal = [Splice {
            span: 0..4,
            with: b"",
        }];
        let skipped = FindingCode::SkippedLine;
        assert!(findings_kept(&doc, &removal, &[finding(1, skipped)]));
        assert!(!findings_kept(&doc, &removal, &[finding(2, skipped)]));
        let other = FindingCode::TrailingContent;
        assert!(!findings_kept(&doc, &removal, &[finding(1, other)]));
        let growth = [Splice {
            span: 2..3,
            with: b"'x\ny'",
        }];
        assert!(findings_kept(&doc, &growth, &[finding(3, skipped)]));
        assert!(!findings_kept(&doc, &growth, &[finding(2, skipped)]));
    }
}
