//! Compose `env_file` format raw: a port of `parseKeyValueFile` in docker/cli v29.10.2
//! (pkg/kvfile/kvfile.go), which docker/compose v5.8.1 registers as raw. Values are verbatim.

use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, LineSpan, NodeKind, QuoteStyle};
use crate::dialect::{Dialect, ParseError};
use crate::finding::{Finding, FindingCode};
use crate::text::{LineIndex, Terminators};
use crate::tile::{Layout, Scan, assemble};

const LAYOUT: Layout = Layout {
    dialect: Dialect::ComposeRaw,
    mode: Terminators::Lf,
    classify,
};

/// `bufio.MaxScanTokenSize`: a line this long or longer fails the scanner.
const MAX_LINE: usize = 64 * 1024;

const BOM: &str = "\u{FEFF}";

fn classify(_line: &[u8]) -> NodeKind {
    // Every line of this dialect is classified by the scanner; nothing reaches the gap path.
    NodeKind::Skipped
}

pub(super) fn parse(text: &str) -> Result<Document, ParseError> {
    let src = text.as_bytes();
    let index = LineIndex::new(src, Terminators::Lf);
    let mut entries = Vec::new();
    let mut regions: Vec<(Range<usize>, NodeKind)> = Vec::new();
    let mut findings = Vec::new();
    let mut start = 0;
    let mut line: u32 = 1;
    while start < src.len() {
        let content_end = text[start..].find('\n').map_or(src.len(), |i| start + i);
        let next = (content_end + 1).min(src.len());
        let refuse = |code: FindingCode| ParseError::Refused { line, code };
        if content_end - start >= MAX_LINE {
            return Err(refuse(FindingCode::LineTooLong));
        }
        // The scanner drops one CR before the line end, and the BOM of the first line.
        let token_end = if src[start..content_end].ends_with(b"\r") {
            content_end - 1
        } else {
            content_end
        };
        let mut token_start = start;
        if line == 1 && text[start..token_end].starts_with(BOM) {
            token_start += BOM.len();
        }
        let token = &text[token_start..token_end];
        let body = token.trim_start_matches(char::is_whitespace);
        let body_start = token_end - body.len();
        if body.is_empty() || body.starts_with('#') {
            let kind = if body.is_empty() {
                NodeKind::Blank
            } else {
                NodeKind::Comment
            };
            regions.push((start..next, kind));
        } else {
            let eq = body.find('=');
            let key = &body[..eq.unwrap_or(body.len())];
            if key.is_empty() {
                return Err(refuse(FindingCode::EmptyKey));
            }
            if key.contains([' ', '\t']) {
                return Err(refuse(FindingCode::InvalidKey));
            }
            if let Some(eq) = eq {
                let value_start = body_start + eq + 1;
                entries.push(Entry {
                    key: key.to_owned(),
                    value: Zeroizing::new(text[value_start..token_end].to_owned()),
                    quote: QuoteStyle::Bare,
                    concatenated: false,
                    exported: false,
                    lines: LineSpan {
                        first: line,
                        last: line,
                    },
                    value_span: value_start..token_end,
                    span: start..next,
                    scope: None,
                });
            } else {
                regions.push((start..next, NodeKind::Skipped));
                findings.push(Finding {
                    line,
                    code: FindingCode::InheritedKey,
                });
            }
        }
        start = next;
        line += 1;
    }
    Ok(assemble(
        &LAYOUT,
        src.to_vec(),
        &index,
        Scan {
            entries,
            regions,
            findings,
        },
    ))
}
