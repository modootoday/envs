//! Secrets the user types: read from the terminal without echo, or from piped standard input
//! when standard input is not a terminal. A secret is never taken from the arguments.

use std::io::{BufRead, Write};

use zeroize::Zeroizing;

/// Shows a prompt and reads one line from the terminal without echo.
pub type TerminalPrompt = fn(&str) -> std::io::Result<String>;

/// The terminal reader: the controlling terminal on Unix, the console on Windows.
pub fn terminal_prompt(prompt: &str) -> std::io::Result<String> {
    rpassword::prompt_password(prompt)
}

/// One secret line, without its line ending. `None` when nothing could be read.
pub fn read(
    prompt: &str,
    terminal: Option<TerminalPrompt>,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Option<Zeroizing<String>> {
    if let Some(prompt_terminal) = terminal {
        return prompt_terminal(prompt).ok().map(Zeroizing::new);
    }
    let _ = write!(err, "{prompt}");
    let _ = err.flush();
    // The bufread reader is deprecated upstream only in favour of an owned reader, which
    // would take standard input away from the questions that follow.
    #[allow(deprecated)]
    let line = rpassword::read_password_from_bufread(input);
    let _ = writeln!(err);
    line.ok().map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::{TerminalPrompt, read};

    #[test]
    fn piped_input_is_read_line_by_line_and_never_echoed() {
        let mut input = "first secret\r\nsecond\n".as_bytes();
        let mut err = Vec::new();
        let one = read("A: ", None, &mut input, &mut err).unwrap();
        let two = read("B: ", None, &mut input, &mut err).unwrap();
        assert_eq!((one.as_str(), two.as_str()), ("first secret", "second"));
        assert!(read("C: ", None, &mut input, &mut err).is_none());
        let shown = String::from_utf8(err).unwrap();
        assert_eq!(shown, "A: \nB: \nC: \n");
    }

    #[test]
    fn a_line_without_its_ending_is_not_taken() {
        let mut input = "cut off".as_bytes();
        assert!(read("A: ", None, &mut input, &mut Vec::new()).is_none());
    }

    #[test]
    fn the_terminal_reader_takes_precedence_over_piped_input() {
        let mut input = "piped\n".as_bytes();
        let mut err = Vec::new();
        let typed: TerminalPrompt = |_| Ok("from the terminal".to_owned());
        let got = read("A: ", Some(typed), &mut input, &mut err).unwrap();
        assert_eq!(got.as_str(), "from the terminal");
        assert_eq!(err, Vec::<u8>::new());
    }
}
