//! Commands in a direnv `.envrc` after which direnv may load nothing: `exit`, `exec`, `trap`,
//! `kill`, `return` outside a function, `strict_env`, and `set` or `shopt` turning on errexit,
//! nounset or noexec. The whole file is searched, past where the envrc-literal lexer stops,
//! for each command name with its quotes and backslashes removed, also after `builtin`,
//! `command` or `eval`. A name an expansion or a substitution builds is not resolved.

use std::collections::VecDeque;

const STOP: [&[u8]; 5] = [b"exit", b"exec", b"trap", b"kill", b"strict_env"];

const STOP_OPTIONS: [&[u8]; 3] = [b"errexit", b"nounset", b"noexec"];

/// Offset of the first command that can keep direnv from loading anything.
pub(super) fn first(s: &[u8]) -> Option<usize> {
    let mut scan = Scan {
        ctx: vec![Ctx::Cmd],
        frames: vec![Frame::new(false)],
        queue: VecDeque::new(),
        here: None,
        stop: None,
    };
    let mut i = 0;
    while i < s.len() && scan.stop.is_none() {
        if let Some(h) = scan.here
            && i >= h.end
        {
            scan.ctx.truncate(h.ctx);
            scan.frames.truncate(h.frames);
            scan.here = None;
            i = scan.heredocs(s, h.resume);
            continue;
        }
        i = scan.step(s, i);
    }
    while let Some(mut frame) = scan.frames.pop() {
        frame.end_word(&mut scan.stop, &mut scan.queue);
        frame.end_command(&mut scan.stop);
    }
    scan.stop
}

#[derive(Clone, Copy)]
enum Ctx {
    Cmd,
    Single,
    Double,
    AnsiC,
    Expansion { open: u8, close: u8, depth: u32 },
    Here,
}

#[derive(Clone, Copy)]
struct Group {
    paren: bool,
    function: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    None,
    Prefix,
    Args,
    Set,
    Shopt,
    Eval,
}

struct Pending {
    delimiter: Vec<u8>,
    strip_tabs: bool,
    quoted: bool,
}

#[derive(Clone, Copy)]
struct Here {
    end: usize,
    resume: usize,
    ctx: usize,
    frames: usize,
}

/// One command list: the file itself or a command substitution.
// Each flag is an independent fact about the current word or command.
#[allow(clippy::struct_excessive_bools)]
struct Frame {
    backtick: bool,
    groups: Vec<Group>,
    word: Vec<u8>,
    in_word: bool,
    word_start: usize,
    dirty: bool,
    quoted: bool,
    cmd_pos: bool,
    fn_pending: bool,
    fn_name: bool,
    redirect: bool,
    here_next: Option<bool>,
    mode: Mode,
    eval: Vec<u8>,
    eval_start: usize,
}

impl Frame {
    fn new(backtick: bool) -> Self {
        Frame {
            backtick,
            groups: Vec::new(),
            word: Vec::new(),
            in_word: false,
            word_start: 0,
            dirty: false,
            quoted: false,
            cmd_pos: true,
            fn_pending: false,
            fn_name: false,
            redirect: false,
            here_next: None,
            mode: Mode::None,
            eval: Vec::new(),
            eval_start: 0,
        }
    }

    fn begin(&mut self, i: usize) {
        if !self.in_word {
            self.in_word = true;
            self.word_start = i;
            self.word.clear();
            self.dirty = false;
            self.quoted = false;
        }
    }

    fn in_function(&self) -> bool {
        self.groups.iter().any(|g| g.function)
    }

    fn end_word(&mut self, stop: &mut Option<usize>, queue: &mut VecDeque<Pending>) {
        if !self.in_word {
            return;
        }
        self.in_word = false;
        let w = std::mem::take(&mut self.word);
        if self.redirect {
            self.redirect = false;
            if let Some(strip_tabs) = self.here_next.take() {
                queue.push_back(Pending {
                    delimiter: w,
                    strip_tabs,
                    quoted: self.quoted,
                });
            }
            return;
        }
        if self.fn_name {
            self.fn_name = false;
            self.cmd_pos = true;
            return;
        }
        if !self.cmd_pos {
            self.argument(&w, stop);
            return;
        }
        if self.dirty {
            self.cmd_pos = false;
            self.mode = Mode::Args;
            return;
        }
        if self.mode == Mode::Prefix && w.first() == Some(&b'-') {
            return;
        }
        if is_assignment(&w) {
            return;
        }
        match w.as_slice() {
            b"if" | b"then" | b"else" | b"elif" | b"do" | b"while" | b"until" | b"!" | b"time" => {}
            b"{" => {
                self.groups.push(Group {
                    paren: false,
                    function: self.fn_pending,
                });
                self.fn_pending = false;
            }
            b"}" => {
                if self.groups.last().is_some_and(|g| !g.paren) {
                    self.groups.pop();
                }
                self.cmd_pos = false;
            }
            b"fi" | b"done" | b"esac" | b"for" | b"select" | b"case" | b"in" | b"[[" => {
                self.cmd_pos = false;
            }
            b"function" => {
                self.fn_name = true;
                self.fn_pending = true;
                self.cmd_pos = false;
            }
            _ => self.command(&w, stop),
        }
    }

    fn command(&mut self, w: &[u8], stop: &mut Option<usize>) {
        let base = w.rsplit(|b| *b == b'/').next().unwrap_or(w);
        let returns = w == b"return" && !self.in_function();
        if STOP.contains(&w) || base == b"kill" || returns {
            stop.get_or_insert(self.word_start);
            return;
        }
        self.fn_pending = false;
        self.cmd_pos = false;
        self.mode = match w {
            b"builtin" | b"command" => {
                self.cmd_pos = true;
                Mode::Prefix
            }
            b"eval" => {
                self.eval.clear();
                self.eval_start = self.word_start;
                Mode::Eval
            }
            b"set" => Mode::Set,
            b"shopt" => Mode::Shopt,
            _ => Mode::Args,
        };
    }

    fn argument(&mut self, w: &[u8], stop: &mut Option<usize>) {
        match self.mode {
            Mode::Set if w == b"--" || w == b"-" => self.mode = Mode::Args,
            Mode::Set if set_option_stops(w) || STOP_OPTIONS.contains(&w) => {
                stop.get_or_insert(self.word_start);
            }
            Mode::Shopt if STOP_OPTIONS.contains(&w) => {
                stop.get_or_insert(self.word_start);
            }
            Mode::Eval => {
                self.eval.extend_from_slice(w);
                self.eval.push(b' ');
            }
            _ => {}
        }
    }

    fn end_command(&mut self, stop: &mut Option<usize>) {
        if self.mode == Mode::Eval && eval_stops(&self.eval) {
            stop.get_or_insert(self.eval_start);
        }
        self.mode = Mode::None;
        self.cmd_pos = true;
        self.redirect = false;
        self.fn_name = false;
    }
}

struct Scan {
    ctx: Vec<Ctx>,
    frames: Vec<Frame>,
    queue: VecDeque<Pending>,
    here: Option<Here>,
    stop: Option<usize>,
}

impl Scan {
    fn frame(&mut self) -> &mut Frame {
        // The root frame is never popped while the scan runs.
        let last = self.frames.len() - 1;
        &mut self.frames[last]
    }

    fn push_byte(&mut self, b: u8) {
        self.frame().word.push(b);
    }

    fn end_word(&mut self) {
        if let Some(frame) = self.frames.last_mut() {
            frame.end_word(&mut self.stop, &mut self.queue);
        }
    }

    fn end_command(&mut self) {
        self.end_word();
        if let Some(frame) = self.frames.last_mut() {
            frame.end_command(&mut self.stop);
        }
    }

    /// Opens a command substitution inside the current word, which an expansion makes.
    fn open_frame(&mut self, i: usize, backtick: bool) {
        let frame = self.frame();
        frame.begin(i);
        frame.dirty = true;
        let in_function = frame.in_function();
        let mut inner = Frame::new(backtick);
        if in_function {
            inner.groups.push(Group {
                paren: false,
                function: true,
            });
        }
        self.frames.push(inner);
        self.ctx.push(Ctx::Cmd);
    }

    fn close_frame(&mut self) {
        self.end_command();
        if self.frames.len() > 1 {
            self.frames.pop();
            self.ctx.pop();
        }
    }

    fn dirty(&mut self, i: usize) {
        let frame = self.frame();
        frame.begin(i);
        frame.dirty = true;
    }

    fn quoted(&mut self, i: usize) {
        let frame = self.frame();
        frame.begin(i);
        frame.quoted = true;
    }

    fn step(&mut self, s: &[u8], i: usize) -> usize {
        match self.ctx.last().copied().unwrap_or(Ctx::Cmd) {
            Ctx::Cmd => self.step_cmd(s, i),
            Ctx::Single => {
                if s[i] == b'\'' {
                    self.ctx.pop();
                } else {
                    self.push_byte(s[i]);
                }
                i + 1
            }
            Ctx::AnsiC => match s[i] {
                b'\\' => {
                    match s.get(i + 1) {
                        Some(&c @ (b'\'' | b'\\' | b'"')) => self.push_byte(c),
                        _ => self.dirty(i),
                    }
                    (i + 2).min(s.len())
                }
                b'\'' => {
                    self.ctx.pop();
                    i + 1
                }
                b => {
                    self.push_byte(b);
                    i + 1
                }
            },
            Ctx::Double => self.step_double(s, i, true),
            Ctx::Here => self.step_double(s, i, false),
            Ctx::Expansion { open, close, depth } => self.step_expansion(s, i, open, close, depth),
        }
    }

    fn dollar(&mut self, s: &[u8], i: usize) -> Option<usize> {
        match s.get(i + 1) {
            Some(b'(') => {
                self.open_frame(i, false);
                Some(i + 2)
            }
            Some(&c @ (b'{' | b'[')) => {
                self.dirty(i);
                let close = if c == b'{' { b'}' } else { b']' };
                self.ctx.push(Ctx::Expansion {
                    open: c,
                    close,
                    depth: 1,
                });
                Some(i + 2)
            }
            Some(c) if c.is_ascii_alphanumeric() || b"_@*#?-$!".contains(c) => {
                self.dirty(i);
                Some(i + 2)
            }
            _ => None,
        }
    }

    fn step_double(&mut self, s: &[u8], i: usize, closes: bool) -> usize {
        let b = s[i];
        match b {
            b'\\' => {
                match s.get(i + 1) {
                    Some(b'\n') => {}
                    Some(&c @ (b'$' | b'`' | b'"' | b'\\')) => self.push_byte(c),
                    _ => {
                        self.push_byte(b'\\');
                        return i + 1;
                    }
                }
                (i + 2).min(s.len())
            }
            b'"' if closes => {
                self.ctx.pop();
                i + 1
            }
            b'`' => {
                self.open_frame(i, true);
                i + 1
            }
            b'$' => self.dollar(s, i).unwrap_or_else(|| {
                self.push_byte(b);
                i + 1
            }),
            _ => {
                self.push_byte(b);
                i + 1
            }
        }
    }

    fn step_expansion(&mut self, s: &[u8], i: usize, open: u8, close: u8, depth: u32) -> usize {
        let b = s[i];
        match b {
            b'\\' => (i + 2).min(s.len()),
            b'\'' if open == b'{' => {
                self.ctx.push(Ctx::Single);
                i + 1
            }
            b'"' => {
                self.ctx.push(Ctx::Double);
                i + 1
            }
            b'`' => {
                self.open_frame(i, true);
                i + 1
            }
            b'$' => self.dollar(s, i).unwrap_or(i + 1),
            _ if b == open || b == close => {
                let depth = if b == open { depth + 1 } else { depth - 1 };
                if let Some(top) = self.ctx.last_mut() {
                    *top = Ctx::Expansion { open, close, depth };
                }
                if depth == 0 {
                    self.ctx.pop();
                }
                i + 1
            }
            _ => i + 1,
        }
    }

    fn step_cmd(&mut self, s: &[u8], i: usize) -> usize {
        let b = s[i];
        let next = s.get(i + 1).copied();
        match b {
            b'\\' => {
                if next != Some(b'\n') {
                    self.quoted(i);
                    if let Some(c) = next {
                        self.push_byte(c);
                    }
                }
                (i + 2).min(s.len())
            }
            b' ' | b'\t' => {
                self.end_word();
                i + 1
            }
            b'\n' => {
                self.end_command();
                self.heredocs(s, i + 1)
            }
            b'#' if !self.frame().in_word => s[i..]
                .iter()
                .position(|c| *c == b'\n')
                .map_or(s.len(), |n| i + n),
            b'\'' => {
                self.quoted(i);
                self.ctx.push(Ctx::Single);
                i + 1
            }
            b'"' => {
                self.quoted(i);
                self.ctx.push(Ctx::Double);
                i + 1
            }
            b'`' => {
                if self.frame().backtick {
                    self.close_frame();
                } else {
                    self.open_frame(i, true);
                }
                i + 1
            }
            b'$' if next == Some(b'\'') => {
                self.quoted(i);
                self.ctx.push(Ctx::AnsiC);
                i + 2
            }
            b'$' if next == Some(b'"') => {
                self.quoted(i);
                self.ctx.push(Ctx::Double);
                i + 2
            }
            b'$' => self.dollar(s, i).unwrap_or_else(|| {
                self.push_byte(b);
                i + 1
            }),
            b';' | b'&' | b'|' => {
                self.end_command();
                i + 1
            }
            b'(' => self.open_paren(s, i),
            b')' => {
                self.end_word();
                let nested = self.frames.len() > 1;
                let frame = self.frame();
                if frame.groups.last().is_some_and(|g| g.paren) {
                    frame.groups.pop();
                    frame.cmd_pos = true;
                } else if !frame.backtick && nested {
                    self.close_frame();
                } else {
                    // A case pattern: a command follows it.
                    self.end_command();
                }
                i + 1
            }
            b'<' | b'>' => self.redirection(s, i),
            _ => {
                self.frame().begin(i);
                self.push_byte(b);
                i + 1
            }
        }
    }

    fn open_paren(&mut self, s: &[u8], i: usize) -> usize {
        let array = {
            let frame = self.frame();
            frame.in_word && frame.word.last() == Some(&b'=')
        };
        self.end_word();
        let mut j = i + 1;
        while matches!(s.get(j), Some(b' ' | b'\t')) {
            j += 1;
        }
        let frame = self.frame();
        if !array && s.get(j) == Some(&b')') {
            frame.fn_pending = true;
            frame.cmd_pos = true;
            frame.mode = Mode::None;
            return j + 1;
        }
        frame.groups.push(Group {
            paren: true,
            function: frame.fn_pending && !array,
        });
        frame.fn_pending = false;
        frame.cmd_pos = !array;
        i + 1
    }

    fn redirection(&mut self, s: &[u8], i: usize) -> usize {
        self.end_word();
        let next = s.get(i + 1).copied();
        if next == Some(b'(') {
            self.open_frame(i, false);
            return i + 2;
        }
        let frame = self.frame();
        frame.redirect = true;
        if s[i] == b'<' && next == Some(b'<') {
            if s.get(i + 2) == Some(&b'<') {
                return i + 3;
            }
            let strip_tabs = s.get(i + 2) == Some(&b'-');
            frame.here_next = Some(strip_tabs);
            return i + 2 + usize::from(strip_tabs);
        }
        match next {
            Some(b'>' | b'&' | b'|') => i + 2,
            _ => i + 1,
        }
    }

    /// Skips or enters the bodies of the here-documents the line just ended opened.
    fn heredocs(&mut self, s: &[u8], mut i: usize) -> usize {
        while let Some(p) = self.queue.pop_front() {
            let mut end = s.len();
            let mut resume = s.len();
            let mut at = i;
            while at < s.len() {
                let line_end = s[at..]
                    .iter()
                    .position(|c| *c == b'\n')
                    .map_or(s.len(), |n| at + n);
                let mut line = &s[at..line_end];
                if p.strip_tabs {
                    let tabs = line.iter().take_while(|c| **c == b'\t').count();
                    line = &line[tabs..];
                }
                if line == p.delimiter.as_slice() {
                    end = at;
                    resume = (line_end + 1).min(s.len());
                    break;
                }
                at = line_end + 1;
            }
            if p.quoted || self.here.is_some() {
                i = resume;
                continue;
            }
            self.here = Some(Here {
                end,
                resume,
                ctx: self.ctx.len(),
                frames: self.frames.len(),
            });
            self.ctx.push(Ctx::Here);
            return i;
        }
        i
    }
}

fn is_assignment(w: &[u8]) -> bool {
    let name = w
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
        .unwrap_or(w.len());
    name > 0 && !w[0].is_ascii_digit() && matches!(&w[name..], [b'=' | b'[', ..] | [b'+', b'=', ..])
}

/// A set option word turning on errexit, noexec or nounset, alone or with other letters.
fn set_option_stops(w: &[u8]) -> bool {
    w.first() == Some(&b'-') && w != b"--" && w[1..].iter().any(|b| matches!(b, b'e' | b'n' | b'u'))
}

/// Whether the words eval runs name a stopping command anywhere; eval rereads its words as
/// a whole command line, so their order is not followed.
fn eval_stops(words: &[u8]) -> bool {
    let mut set = false;
    for t in words.split(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))) {
        if STOP.contains(&t) || t == b"return" || STOP_OPTIONS.contains(&t) {
            return true;
        }
        if t == b"set" {
            set = true;
        } else if set && set_option_stops(t) {
            return true;
        }
    }
    false
}
