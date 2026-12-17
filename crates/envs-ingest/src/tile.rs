//! Tiles a source into nodes: entry lines, explicit regions, and classified gap lines.

use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, LineSpan, Node, NodeKind};
use crate::dialect::{Dialect, RESERVED_KEY};
use crate::finding::{Finding, FindingCode};
use crate::text::{LineIndex, Terminators, split_lines};

/// What a dialect hands over after scanning.
pub(crate) struct Scan {
    pub entries: Vec<Entry>,
    /// Regions the dialect classified itself, such as envs 0.x refusals.
    pub regions: Vec<(Range<usize>, NodeKind)>,
    pub findings: Vec<Finding>,
}

pub(crate) struct Layout {
    pub dialect: Dialect,
    pub mode: Terminators,
    /// Classifies one gap line, terminator excluded.
    pub classify: fn(&[u8]) -> NodeKind,
}

pub(crate) fn line_span(index: &LineIndex, span: &Range<usize>) -> LineSpan {
    let first = index.line_of(span.start);
    let last = index.line_of(span.end.saturating_sub(1).max(span.start));
    LineSpan { first, last }
}

pub(crate) fn assemble(
    layout: &Layout,
    source: Vec<u8>,
    index: &LineIndex,
    scan: Scan,
) -> Document {
    let source = Zeroizing::new(source);
    let mut findings = scan.findings;
    let mut regions = scan.regions;
    // A JavaScript reference stores into an object, where this key never lands.
    let drops = layout.dialect.drops_reserved_key();
    let (entries, reserved): (Vec<Entry>, Vec<Entry>) = scan
        .entries
        .into_iter()
        .partition(|e| !drops || e.key != RESERVED_KEY);
    for entry in &reserved {
        regions.push((entry.span.clone(), NodeKind::Skipped));
        findings.push(Finding {
            line: entry.lines.first,
            code: FindingCode::ReservedKey,
        });
    }
    let mut placed: Vec<(Range<usize>, NodeKind)> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.span.clone(), NodeKind::Entry(i)))
        .chain(regions)
        .collect();
    placed.sort_by_key(|(span, _)| span.start);
    let mut nodes = Vec::new();
    let mut cursor = 0;
    for (span, kind) in placed {
        debug_assert!(span.start >= cursor, "overlapping nodes");
        let start = span.start.max(cursor);
        if start > cursor {
            gap(
                layout,
                &source,
                index,
                cursor..start,
                &mut nodes,
                &mut findings,
            );
        }
        if span.end > start {
            let whole = start..span.end;
            let lines = line_span(index, &whole);
            cursor = whole.end;
            nodes.push(Node {
                span: whole,
                kind,
                lines,
            });
        }
    }
    if cursor < source.len() {
        gap(
            layout,
            &source,
            index,
            cursor..source.len(),
            &mut nodes,
            &mut findings,
        );
    }
    findings.sort();
    findings.dedup();
    Document {
        dialect: layout.dialect,
        source,
        nodes,
        entries,
        findings,
        includes: Vec::new(),
        edit_findings: Vec::new(),
    }
}

fn gap(
    layout: &Layout,
    source: &[u8],
    index: &LineIndex,
    range: Range<usize>,
    nodes: &mut Vec<Node>,
    findings: &mut Vec<Finding>,
) {
    for line in split_lines(source, range, layout.mode) {
        let body = strip_terminator(&source[line.start..line.end], layout.mode);
        let kind = (layout.classify)(body);
        let lines = line_span(index, &line);
        if kind == NodeKind::Skipped {
            findings.push(Finding {
                line: lines.first,
                code: FindingCode::SkippedLine,
            });
        }
        nodes.push(Node {
            span: line,
            kind,
            lines,
        });
    }
}

fn strip_terminator(line: &[u8], mode: Terminators) -> &[u8] {
    if line.ends_with(b"\r\n") && mode != Terminators::Lf {
        return &line[..line.len() - 2];
    }
    if line.ends_with(b"\n") || (line.ends_with(b"\r") && mode != Terminators::Lf) {
        return &line[..line.len() - 1];
    }
    if mode == Terminators::Js
        && (line.ends_with("\u{2028}".as_bytes()) || line.ends_with("\u{2029}".as_bytes()))
    {
        return &line[..line.len() - 3];
    }
    line
}
