//! envrc-literal: the lines of a direnv `.envrc` that read the same without running it.
//! direnv v2.38.2 sources the file with bash inside the stdlib function `source_env`
//! (internal/cmd/rc.go, internal/cmd/stdlib.sh). envs takes top-level `export NAME=word`
//! lines whose word is literal, and `dotenv` or `dotenv_if_exists` calls with a literal path,
//! which it records as includes. A light bash lexer finds where lines start at top level;
//! every other line is reported as not readable, and after a construct it cannot follow, all.

use std::ops::Range;

use zeroize::Zeroizing;

use crate::cst::{Document, Entry, Include, NodeKind, QuoteStyle};
use crate::dialect::{Dialect, ParseError, envrc_stop};
use crate::finding::{Finding, FindingCode};
use crate::text::{LineIndex, Terminators, secret_utf8};
use crate::tile::{Layout, Scan, assemble, line_span};

const LAYOUT: Layout = Layout {
    dialect: Dialect::EnvrcLiteral,
    mode: Terminators::Lf,
    classify,
};

/// Names whose exported value never reaches what direnv loads: bash dynamic or read-only
/// variables, stdlib and `source_env` locals, direnv's `IgnoredKeys` (`env_diff.go`) and the
/// four names `rc.go` sets after the run. Each was confirmed by exporting it alone under
/// bash 5.1, 5.2 and 5.3; any other `DIRENV_` name, such as `DIRENV_LOG_FORMAT`, is loaded.
const SPECIAL: [&str; 51] = [
    "BASHOPTS",
    "BASHPID",
    "BASH_ALIASES",
    "BASH_ARGC",
    "BASH_ARGV",
    "BASH_CMDS",
    "BASH_COMMAND",
    "BASH_LINENO",
    "BASH_MONOSECONDS",
    "BASH_REMATCH",
    "BASH_SOURCE",
    "BASH_SUBSHELL",
    "BASH_TRAPSIG",
    "BASH_VERSINFO",
    "COMP_WORDBREAKS",
    "DIRENV_BASH",
    "DIRENV_CONFIG",
    "DIRENV_DIFF",
    "DIRENV_DIR",
    "DIRENV_FILE",
    "DIRENV_IN_ENVRC",
    "DIRENV_WATCHES",
    "DIRSTACK",
    "EPOCHREALTIME",
    "EPOCHSECONDS",
    "EUID",
    "FUNCNAME",
    "GROUPS",
    "HISTCMD",
    "LINENO",
    "OLDPWD",
    "OPTIND",
    "PIPESTATUS",
    "PPID",
    "PS1",
    "PWD",
    "RANDOM",
    "REPLY",
    "SECONDS",
    "SHELL",
    "SHELLOPTS",
    "SHLVL",
    "SRANDOM",
    "UID",
    "_",
    "direnv",
    "rcfile",
    "rcpath",
    "rcpath_base",
    "rcpath_dir",
    "ret",
];

/// Prefixes `env_diff.go` drops from the diff.
const SPECIAL_PREFIXES: [&str; 2] = ["__fish", "BASH_FUNC_"];

/// Builtins and keywords after which envs no longer follows the file: they end it, change
/// how later lines parse, or change what export does.
const BAIL_WORDS: [&[u8]; 12] = [
    b"alias",
    b"shopt",
    b"enable",
    b"declare",
    b"typeset",
    b"readonly",
    b"local",
    b"return",
    b"case",
    b"esac",
    b"coproc",
    b"function",
];

const RESERVED: [&[u8]; 20] = [
    b"if",
    b"then",
    b"elif",
    b"else",
    b"fi",
    b"while",
    b"until",
    b"for",
    b"select",
    b"do",
    b"done",
    b"{",
    b"}",
    b"!",
    b"time",
    b"[[",
    b"case",
    b"esac",
    b"coproc",
    b"function",
];

fn classify(_line: &[u8]) -> NodeKind {
    // The scanner places every line itself; nothing reaches the gap path.
    NodeKind::Skipped
}

/// A byte bash reads literally in an unquoted word: bash metacharacters (blank, newline and
/// | & ; ( ) < >), quotes and the escape, expansion and glob characters, the brace and tilde
/// expansions, and control bytes are out. Everything else, # inside a word included, is in.
pub(crate) fn is_plain(b: u8) -> bool {
    b >= 0x80 || (b.is_ascii_graphic() && !b"|&;()<>'\"\\`$*?[{}~".contains(&b))
}

pub(crate) fn is_name(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(crate) fn is_special(key: &str) -> bool {
    SPECIAL.contains(&key) || SPECIAL_PREFIXES.iter().any(|p| key.starts_with(p))
}

pub(crate) fn accepts_key(key: &str) -> bool {
    is_name(key) && !is_special(key)
}

/// Spells a value in bash single quotes; a quote in the value closes them and is written
/// as an escaped quote, so a'b becomes 'a'\''b'. Empty pieces are left out.
pub(crate) fn single_quoted(value: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 3 + 2));
    if value.is_empty() {
        out.push_str("''");
        return out;
    }
    for (i, piece) in value.split('\'').enumerate() {
        if i > 0 {
            out.push_str("\\'");
        }
        if !piece.is_empty() {
            out.push('\'');
            out.push_str(piece);
            out.push('\'');
        }
    }
    out
}

pub(super) fn parse(text: &str) -> Result<Document, ParseError> {
    let src = text.as_bytes();
    let index = LineIndex::new(src, Terminators::Lf);
    if let Some(at) = src.iter().position(|b| *b == 0) {
        return Err(ParseError::Refused {
            line: index.line_of(at),
            code: FindingCode::NulByte,
        });
    }
    if let Some(at) = envrc_stop::first(src) {
        return Err(ParseError::Refused {
            line: index.line_of(at),
            code: FindingCode::Unconfirmed,
        });
    }
    let starts = Lexer::default().run(src);
    let mut entries = Vec::new();
    let mut includes = Vec::new();
    let mut regions: Vec<(Range<usize>, NodeKind)> = Vec::new();
    let mut findings = Vec::new();
    let mut k = 0;
    while k < starts.len() {
        let (start, state) = starts[k];
        let end = line_end(src, start);
        let line = index.line_of(start);
        let taken = if state.top { take(src, start) } else { None };
        if let Some((taken, until)) = taken {
            let span = start..until;
            match taken {
                Taken::Export { key, word } => {
                    let name = &text[key];
                    if is_special(name) {
                        findings.push(Finding {
                            line,
                            code: FindingCode::SpecialVariable,
                        });
                        regions.push((span.clone(), NodeKind::Skipped));
                    } else {
                        entries.push(Entry {
                            key: name.to_owned(),
                            value: word.value,
                            quote: word.quote,
                            concatenated: word.concatenated,
                            exported: true,
                            lines: line_span(&index, &span),
                            value_span: word.span,
                            span: span.clone(),
                            scope: None,
                        });
                    }
                }
                Taken::Dotenv { required, word } => {
                    let path = word
                        .map(|w| w.value.as_str().to_owned())
                        .filter(|p| !p.is_empty());
                    regions.push((span.clone(), NodeKind::Include(includes.len())));
                    includes.push(Include {
                        line,
                        path,
                        required,
                    });
                }
            }
            while k < starts.len() && starts[k].0 < until {
                k += 1;
            }
            continue;
        }
        let body = &src[start..end];
        let kind = if !state.quiet {
            NodeKind::Skipped
        } else if body.iter().all(|b| matches!(b, b' ' | b'\t')) {
            NodeKind::Blank
        } else if body.iter().find(|b| !matches!(b, b' ' | b'\t')) == Some(&b'#') {
            NodeKind::Comment
        } else {
            NodeKind::Skipped
        };
        if kind == NodeKind::Skipped {
            findings.push(Finding {
                line,
                code: FindingCode::NotReadable,
            });
        }
        let next = if end < src.len() { end + 1 } else { end };
        regions.push((start..next, kind));
        k += 1;
    }
    let mut doc = assemble(
        &LAYOUT,
        src.to_vec(),
        &index,
        Scan {
            entries,
            regions,
            findings,
        },
    );
    doc.includes = includes;
    Ok(doc)
}

fn line_end(src: &[u8], from: usize) -> usize {
    src[from..]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(src.len(), |i| from + i)
}

/// A literal word: unquoted plain bytes, single-quoted runs and escaped single quotes.
struct Word {
    span: Range<usize>,
    value: Zeroizing<String>,
    quote: QuoteStyle,
    concatenated: bool,
}

enum Taken {
    Export { key: Range<usize>, word: Word },
    Dotenv { required: bool, word: Option<Word> },
}

fn blanks(s: &[u8], mut p: usize) -> usize {
    while matches!(s.get(p), Some(b' ' | b'\t')) {
        p += 1;
    }
    p
}

/// Matches one whole taken line at a top-level line start; returns it and the offset after
/// its last line break.
fn take(s: &[u8], start: usize) -> Option<(Taken, usize)> {
    let p = blanks(s, start);
    let rest = &s[p..];
    let (taken, after) = if rest.starts_with(b"export") && matches!(rest.get(6), Some(b' ' | b'\t'))
    {
        let k = blanks(s, p + 6);
        let mut q = k;
        while s
            .get(q)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            q += 1;
        }
        if q == k || s[k].is_ascii_digit() || s.get(q) != Some(&b'=') {
            return None;
        }
        let word = word(s, q + 1)?;
        let after = word.span.end;
        (Taken::Export { key: k..q, word }, after)
    } else {
        let (required, len) = if rest.starts_with(b"dotenv_if_exists") {
            (false, 16)
        } else if rest.starts_with(b"dotenv") {
            (true, 6)
        } else {
            return None;
        };
        let q = p + len;
        match s.get(q) {
            None | Some(b' ' | b'\t' | b'\n') => {}
            _ => return None,
        }
        let r = blanks(s, q);
        match s.get(r) {
            None | Some(b'\n' | b'#') => (
                Taken::Dotenv {
                    required,
                    word: None,
                },
                r,
            ),
            _ => {
                let word = word(s, r)?;
                let after = word.span.end;
                (
                    Taken::Dotenv {
                        required,
                        word: Some(word),
                    },
                    after,
                )
            }
        }
    };
    // A word takes any # that touches it, so a # here follows a blank and starts a comment.
    let mut t = blanks(s, after);
    if s.get(t) == Some(&b'#') {
        t = line_end(s, t);
    }
    match s.get(t) {
        None => Some((taken, t)),
        Some(b'\n') => Some((taken, t + 1)),
        _ => None,
    }
}

fn word(s: &[u8], start: usize) -> Option<Word> {
    let (mut p, mut len) = (start, 0);
    let (mut plain, mut quoted) = (false, false);
    let mut first = None;
    loop {
        match s.get(p) {
            Some(b'\'') => {
                let close = s[p + 1..].iter().position(|b| *b == b'\'')?;
                len += close;
                p += close + 2;
                quoted = true;
                first.get_or_insert(QuoteStyle::Single);
            }
            Some(b'\\') if s.get(p + 1) == Some(&b'\'') => {
                len += 1;
                p += 2;
                quoted = true;
                first.get_or_insert(QuoteStyle::Single);
            }
            Some(&b) if is_plain(b) => {
                len += 1;
                p += 1;
                plain = true;
                first.get_or_insert(QuoteStyle::Bare);
            }
            _ => break,
        }
    }
    let mut value = Vec::with_capacity(len);
    let mut q = start;
    while q < p {
        match s[q] {
            b'\'' => {
                let close = q + 1 + s[q + 1..].iter().position(|b| *b == b'\'').unwrap_or(0);
                value.extend_from_slice(&s[q + 1..close]);
                q = close + 1;
            }
            b'\\' => {
                value.push(b'\'');
                q += 2;
            }
            b => {
                value.push(b);
                q += 1;
            }
        }
    }
    Some(Word {
        span: start..p,
        value: secret_utf8(value),
        quote: first.unwrap_or(QuoteStyle::Bare),
        concatenated: plain && quoted,
    })
}

/// What the lexer knows at the start of a line.
#[derive(Clone, Copy, Default)]
struct LineState {
    /// No quote or expansion is open, the line does not continue an escaped line break, and
    /// the lexer still follows the file: a blank or comment line here is one.
    quiet: bool,
    /// Quiet, outside every compound command, and no command is under way.
    top: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Single,
    Double,
    Backtick,
    AnsiC,
    /// A command or arithmetic substitution, with its open parentheses.
    Sub(u32),
    /// A parameter expansion, with its open braces.
    Param(u32),
    /// The old arithmetic expansion $[ ], with its open brackets.
    Arith(u32),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    IfCond,
    IfBody,
    IfElse,
    LoopHead,
    LoopCond,
    LoopBody,
    Brace,
    Paren,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ContOp {
    #[default]
    None,
    List,
    Pipe,
}

// Each flag is an independent fact about the current command, not one mode among several.
#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
struct Lexer {
    ctx: Vec<Ctx>,
    blocks: Vec<Block>,
    /// Per open block, whether its current part holds a command; bash refuses an empty one.
    filled: Vec<bool>,
    bailed: bool,
    comment: bool,
    joined: bool,
    in_word: bool,
    word_start: usize,
    cmd_pos: bool,
    has_cmd: bool,
    assign: bool,
    redirect: bool,
    cont_op: ContOp,
    cond: bool,
    /// Words seen inside the open conditional; bash refuses an empty one.
    cond_words: usize,
    /// A compound command just closed; only a redirection, an operator or a reserved word
    /// ending the enclosing one may follow.
    closed: bool,
}

impl Lexer {
    /// Each line start of the source with the lexer state there.
    fn run(mut self, s: &[u8]) -> Vec<(usize, LineState)> {
        self.cmd_pos = true;
        let mut out = Vec::new();
        let mut i = 0;
        let mut line_start = true;
        while i < s.len() {
            if line_start {
                out.push((i, self.state()));
                self.joined = false;
                line_start = false;
            }
            if self.bailed {
                i = line_end(s, i);
                if i < s.len() {
                    i += 1;
                    line_start = true;
                }
                continue;
            }
            i = self.step(s, i);
            line_start = s[i - 1] == b'\n';
        }
        if !self.bailed {
            self.end_word(s, s.len());
        }
        out
    }

    fn state(&self) -> LineState {
        let quiet = !self.bailed && self.ctx.is_empty() && !self.joined && !self.cond;
        let top = quiet
            && self.blocks.is_empty()
            && self.cmd_pos
            && !self.has_cmd
            && self.cont_op == ContOp::None
            && !self.assign
            && !self.redirect
            && !self.in_word;
        LineState { quiet, top }
    }

    fn bail(&mut self) {
        self.bailed = true;
    }

    /// Consumes one byte, or a short sequence, at i; returns the next offset.
    fn step(&mut self, s: &[u8], i: usize) -> usize {
        let b = s[i];
        let next = s.get(i + 1).copied();
        if let Some(&top) = self.ctx.last() {
            return self.step_inside(s, i, top);
        }
        if self.comment {
            if b == b'\n' {
                self.comment = false;
                self.newline();
            }
            return i + 1;
        }
        match b {
            b'\\' => {
                if next == Some(b'\n') {
                    self.joined = true;
                } else {
                    self.begin_word(i);
                }
                (i + 2).min(s.len())
            }
            b' ' | b'\t' => {
                self.end_word(s, i);
                i + 1
            }
            b'\n' => {
                self.end_word(s, i);
                self.newline();
                i + 1
            }
            b'#' if !self.in_word => {
                self.comment = true;
                i + 1
            }
            b'\'' => {
                self.begin_word(i);
                self.ctx.push(Ctx::Single);
                i + 1
            }
            b'"' => {
                self.begin_word(i);
                self.ctx.push(Ctx::Double);
                i + 1
            }
            b'`' => {
                self.begin_word(i);
                self.ctx.push(Ctx::Backtick);
                i + 1
            }
            b'$' => {
                self.begin_word(i);
                Self::dollar(next).map_or(i + 1, |ctx| {
                    self.ctx.push(ctx);
                    i + 2
                })
            }
            b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' => {
                self.end_word(s, i);
                if self.cond {
                    return i + 1;
                }
                self.operator(s, i)
            }
            _ => {
                self.begin_word(i);
                i + 1
            }
        }
    }

    fn dollar(next: Option<u8>) -> Option<Ctx> {
        match next {
            Some(b'\'') => Some(Ctx::AnsiC),
            Some(b'"') => Some(Ctx::Double),
            Some(b'(') => Some(Ctx::Sub(1)),
            Some(b'{') => Some(Ctx::Param(1)),
            Some(b'[') => Some(Ctx::Arith(1)),
            _ => None,
        }
    }

    fn step_inside(&mut self, s: &[u8], i: usize, top: Ctx) -> usize {
        let b = s[i];
        let next = s.get(i + 1).copied();
        let skip = (i + 2).min(s.len());
        match top {
            Ctx::Single => {
                if b == b'\'' {
                    self.ctx.pop();
                }
                i + 1
            }
            Ctx::AnsiC => match b {
                b'\\' => skip,
                b'\'' => {
                    self.ctx.pop();
                    i + 1
                }
                _ => i + 1,
            },
            Ctx::Double => match b {
                b'\\' => skip,
                b'"' => {
                    self.ctx.pop();
                    i + 1
                }
                b'`' => {
                    self.ctx.push(Ctx::Backtick);
                    i + 1
                }
                b'$' if matches!(next, Some(b'(' | b'{' | b'[')) => {
                    self.ctx.extend(Self::dollar(next));
                    skip
                }
                _ => i + 1,
            },
            Ctx::Backtick => match b {
                b'\\' => skip,
                b'`' => {
                    self.ctx.pop();
                    i + 1
                }
                b'\'' | b'"' => {
                    self.bail();
                    i + 1
                }
                _ => i + 1,
            },
            Ctx::Sub(depth) => self.step_sub(s, i, depth),
            Ctx::Arith(depth) => self.step_arith(s, i, depth),
            Ctx::Param(depth) => match b {
                b'\\' => skip,
                b'\'' | b'{' => {
                    self.bail();
                    i + 1
                }
                b'"' => {
                    self.ctx.push(Ctx::Double);
                    i + 1
                }
                b'`' => {
                    self.ctx.push(Ctx::Backtick);
                    i + 1
                }
                b'$' if matches!(next, Some(b'(' | b'[')) => {
                    self.ctx.extend(Self::dollar(next));
                    skip
                }
                b'$' if next == Some(b'{') => {
                    self.set_top(Ctx::Param(depth + 1));
                    skip
                }
                b'}' => {
                    if depth == 1 {
                        self.ctx.pop();
                    } else {
                        self.set_top(Ctx::Param(depth - 1));
                    }
                    i + 1
                }
                _ => i + 1,
            },
        }
    }

    /// Inside the old arithmetic form, which bash closes at the matching bracket.
    fn step_arith(&mut self, s: &[u8], i: usize, depth: u32) -> usize {
        let next = s.get(i + 1).copied();
        match s[i] {
            b'\\' => (i + 2).min(s.len()),
            b'\'' | b'"' | b'`' => {
                self.bail();
                i + 1
            }
            b'$' if matches!(next, Some(b'(' | b'{' | b'[')) => {
                self.ctx.extend(Self::dollar(next));
                (i + 2).min(s.len())
            }
            b'[' => {
                self.set_top(Ctx::Arith(depth + 1));
                i + 1
            }
            b']' => {
                if depth == 1 {
                    self.ctx.pop();
                } else {
                    self.set_top(Ctx::Arith(depth - 1));
                }
                i + 1
            }
            _ => i + 1,
        }
    }

    fn step_sub(&mut self, s: &[u8], i: usize, depth: u32) -> usize {
        let b = s[i];
        let next = s.get(i + 1).copied();
        let word_start = i == 0
            || matches!(
                s[i - 1],
                b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(' | b')'
            );
        if word_start {
            let rest = &s[i..];
            let keyword = |w: &[u8]| {
                rest.starts_with(w)
                    && rest
                        .get(w.len())
                        .is_none_or(|c| !is_plain(*c) || *c == b'#')
            };
            if b == b'#' || keyword(b"case") || keyword(b"esac") {
                self.bail();
                return i + 1;
            }
        }
        match b {
            b'\\' => (i + 2).min(s.len()),
            b'\'' => {
                self.ctx.push(Ctx::Single);
                i + 1
            }
            b'"' => {
                self.ctx.push(Ctx::Double);
                i + 1
            }
            b'`' => {
                self.ctx.push(Ctx::Backtick);
                i + 1
            }
            b'$' if next == Some(b'\'') => {
                self.ctx.push(Ctx::AnsiC);
                i + 2
            }
            b'$' if matches!(next, Some(b'{' | b'[')) => {
                self.ctx.extend(Self::dollar(next));
                i + 2
            }
            b'<' if next == Some(b'<') => {
                self.bail();
                i + 1
            }
            b'(' => {
                self.set_top(Ctx::Sub(depth + 1));
                i + 1
            }
            b')' => {
                if depth == 1 {
                    self.ctx.pop();
                } else {
                    self.set_top(Ctx::Sub(depth - 1));
                }
                i + 1
            }
            _ => i + 1,
        }
    }

    fn set_top(&mut self, ctx: Ctx) {
        if let Some(top) = self.ctx.last_mut() {
            *top = ctx;
        }
    }

    fn begin_word(&mut self, i: usize) {
        if !self.in_word {
            self.in_word = true;
            self.word_start = i;
        }
    }

    fn newline(&mut self) {
        // bash takes a line break inside [[ ]] only after some operators; envs does not
        // follow which.
        if self.redirect || self.cond {
            self.bail();
            return;
        }
        if self.cont_op != ContOp::None {
            return;
        }
        self.end_command();
    }

    /// Whether the current command has a word; an assignment alone is a command too.
    fn has_command(&self) -> bool {
        self.has_cmd || self.assign
    }

    fn end_command(&mut self) {
        self.cmd_pos = true;
        self.has_cmd = false;
        self.assign = false;
        self.closed = false;
    }

    fn operator(&mut self, s: &[u8], i: usize) -> usize {
        let next = s.get(i + 1).copied();
        if self.redirect {
            self.bail();
            return i + 1;
        }
        match s[i] {
            b';' => {
                if matches!(next, Some(b';' | b'&')) || !self.has_command() {
                    self.bail();
                }
                self.end_command();
                i + 1
            }
            b'&' if next == Some(b'&') => {
                if !self.has_command() {
                    self.bail();
                }
                self.end_command();
                self.cont_op = ContOp::List;
                i + 2
            }
            b'&' if next == Some(b'>') => {
                self.redirect = true;
                if s.get(i + 2) == Some(&b'>') {
                    i + 3
                } else {
                    i + 2
                }
            }
            b'&' => {
                if !self.has_command() {
                    self.bail();
                }
                self.end_command();
                i + 1
            }
            b'|' => {
                if !self.has_command() {
                    self.bail();
                }
                self.end_command();
                self.cont_op = if next == Some(b'|') {
                    ContOp::List
                } else {
                    ContOp::Pipe
                };
                if matches!(next, Some(b'|' | b'&')) {
                    i + 2
                } else {
                    i + 1
                }
            }
            b'(' => {
                if self.cmd_pos && !self.has_cmd && !self.assign && next != Some(b'(') {
                    self.open(Block::Paren);
                } else {
                    self.bail();
                }
                i + 1
            }
            b')' => {
                if self.cont_op == ContOp::None {
                    self.close(Block::Paren);
                } else {
                    self.bail();
                }
                i + 1
            }
            _ => {
                // A redirection: < > >> <> <& >& >| ; a here-document or a process
                // substitution is past what envs follows.
                if next == Some(b'(') || (s[i] == b'<' && next == Some(b'<')) {
                    self.bail();
                    return i + 1;
                }
                self.redirect = true;
                self.cont_op = ContOp::None;
                if self.cmd_pos {
                    self.mark();
                }
                match (s[i], next) {
                    (b'>', Some(b'>' | b'&' | b'|')) | (b'<', Some(b'>' | b'&')) => i + 2,
                    _ => i + 1,
                }
            }
        }
    }

    fn end_word(&mut self, s: &[u8], i: usize) {
        if !self.in_word {
            return;
        }
        self.in_word = false;
        let after_cont = self.cont_op;
        self.cont_op = ContOp::None;
        let w = &s[self.word_start..i];
        if self.redirect {
            self.redirect = false;
            return;
        }
        if self.cond {
            if w == b"]]" {
                if self.cond_words == 0 {
                    self.bail();
                }
                self.cond = false;
                self.has_cmd = true;
                self.cmd_pos = false;
                self.closed = true;
            }
            self.cond_words += 1;
            return;
        }
        if self.closed {
            // bash takes a reserved word that ends the enclosing compound command here.
            if matches!(
                w,
                b"then" | b"else" | b"elif" | b"fi" | b"do" | b"done" | b"}"
            ) {
                self.keyword(w, after_cont);
            } else {
                self.bail();
            }
            return;
        }
        if !self.cmd_pos {
            return;
        }
        // Digits right before a redirection name a file descriptor, not a command.
        if w.iter().all(u8::is_ascii_digit) && matches!(s.get(i), Some(b'<' | b'>')) {
            return;
        }
        if self.assign && RESERVED.contains(&w) {
            self.bail();
            return;
        }
        self.keyword(w, after_cont);
    }

    fn open(&mut self, block: Block) {
        self.blocks.push(block);
        self.filled.push(false);
        self.cmd_pos = true;
        self.has_cmd = false;
        self.cont_op = ContOp::None;
        self.closed = false;
    }

    fn mark(&mut self) {
        if let Some(filled) = self.filled.last_mut() {
            *filled = true;
        }
    }

    /// Closes the innermost block if it is the wanted one and its last part was not empty.
    fn close(&mut self, want: Block) {
        if self.blocks.last() != Some(&want) || self.filled.last() != Some(&true) {
            self.bail();
            return;
        }
        self.blocks.pop();
        self.filled.pop();
        self.mark();
        self.has_cmd = true;
        self.cmd_pos = false;
        self.closed = true;
    }

    fn keyword(&mut self, w: &[u8], after_cont: ContOp) {
        let top = self.blocks.last().copied();
        match w {
            b"if" => self.open(Block::IfCond),
            b"while" | b"until" => self.open(Block::LoopCond),
            b"{" => self.open(Block::Brace),
            b"then" | b"elif" | b"else" | b"do" => {
                if after_cont != ContOp::None {
                    self.bail();
                    return;
                }
                let next = match (w, top) {
                    (b"then", Some(Block::IfCond)) => Block::IfBody,
                    (b"else", Some(Block::IfBody)) => Block::IfElse,
                    (b"elif", Some(Block::IfBody)) => Block::IfCond,
                    (b"do", Some(Block::LoopCond | Block::LoopHead)) => Block::LoopBody,
                    _ => {
                        self.bail();
                        return;
                    }
                };
                let empty = self.filled.last() != Some(&true);
                if empty && top != Some(Block::LoopHead) {
                    self.bail();
                    return;
                }
                self.blocks.pop();
                self.filled.pop();
                self.open(next);
            }
            b"fi" | b"done" | b"}" => {
                if after_cont != ContOp::None {
                    self.bail();
                    return;
                }
                match w {
                    b"fi" if top == Some(Block::IfElse) => self.close(Block::IfElse),
                    b"fi" => self.close(Block::IfBody),
                    b"done" => self.close(Block::LoopBody),
                    b"}" => self.close(Block::Brace),
                    _ => unreachable!(),
                }
            }
            b"for" | b"select" => {
                self.blocks.push(Block::LoopHead);
                self.filled.push(false);
                self.has_cmd = true;
                self.cmd_pos = false;
            }
            b"!" => {
                if after_cont == ContOp::Pipe {
                    self.bail();
                }
            }
            b"time" => {
                if after_cont == ContOp::Pipe {
                    self.cmd_pos = false;
                    self.has_cmd = true;
                    self.mark();
                }
            }
            b"[[" => {
                self.cond = true;
                self.cond_words = 0;
                self.mark();
            }
            _ if open_subscript(w) => self.bail(),
            _ if is_assignment(w) => {
                self.assign = true;
                self.mark();
            }
            _ => {
                self.cmd_pos = false;
                self.has_cmd = true;
                self.mark();
                if BAIL_WORDS.contains(&w) {
                    self.bail();
                }
            }
        }
    }
}

fn name_len(w: &[u8]) -> usize {
    let name = w
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
        .unwrap_or(w.len());
    if name > 0 && w[0].is_ascii_digit() {
        0
    } else {
        name
    }
}

/// The offset after the bracket closing the subscript that starts at w[at], if any.
fn subscript_end(w: &[u8], at: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (k, b) in w.iter().enumerate().skip(at) {
        match b {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(k + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// A name and a subscript the word does not close: bash reads an assignment's subscript
/// on, past blanks and line breaks, so where the command ends cannot be followed.
fn open_subscript(w: &[u8]) -> bool {
    let name = name_len(w);
    name > 0 && w.get(name) == Some(&b'[') && subscript_end(w, name).is_none()
}

fn is_assignment(w: &[u8]) -> bool {
    let name = name_len(w);
    if name == 0 {
        return false;
    }
    let rest = match w.get(name) {
        Some(b'[') => subscript_end(w, name).map_or(&[][..], |end| &w[end..]),
        _ => &w[name..],
    };
    matches!(rest, [b'=', ..] | [b'+', b'=', ..])
}

#[cfg(test)]
mod tests {
    use super::parse;

    fn values(text: &str) -> Vec<(String, String)> {
        let doc = parse(text).unwrap();
        doc.entries
            .into_iter()
            .map(|e| (e.key, e.value.as_str().to_owned()))
            .collect()
    }

    #[test]
    fn bails_on_continuation_operator_followed_by_invalid_token() {
        assert_eq!(
            values("if true; then\ntrue &&\nfi\nexport K3=00x\n"),
            Vec::<(String, String)>::new()
        );
        assert_eq!(
            values("export K2='|!1*'\nexport Z7= 9|!\nexport Z8=\nexport K2=later\n"),
            vec![("K2".to_owned(), "|!1*".to_owned())]
        );
        assert_eq!(
            values("( true && )\nexport K=1\n"),
            Vec::<(String, String)>::new()
        );
        assert_eq!(
            values("echo a |& ! true\nexport K=1\n"),
            Vec::<(String, String)>::new()
        );
        assert_eq!(
            values("( echo a | )\nexport K=1\n"),
            Vec::<(String, String)>::new()
        );
        assert_eq!(
            values("echo a | time (echo a)\nexport K=1\n"),
            Vec::<(String, String)>::new()
        );
    }

    #[test]
    fn preserves_exports_after_valid_bang_and_pipeline_time() {
        assert_eq!(
            values("true && ! false\nexport K=1\n"),
            vec![("K".to_owned(), "1".to_owned())]
        );
        assert_eq!(
            values("echo a | time true\nexport K=1\n"),
            vec![("K".to_owned(), "1".to_owned())]
        );
        assert_eq!(
            values("echo a | time && echo b\nexport K=1\n"),
            vec![("K".to_owned(), "1".to_owned())]
        );
        assert_eq!(
            values("echo a |& time true\nexport K=1\n"),
            vec![("K".to_owned(), "1".to_owned())]
        );
    }
}
