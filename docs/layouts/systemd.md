# Layout dialect `systemd`

Reference: `parse_env_file_internal` in systemd v262.2 (`src/basic/env-file.c`), read through
`load_env_file` for `EnvironmentFile=`, with the name check that drops invalid variables
(`src/basic/env-util.c`, `src/core/execute.c`). The conformance cases are in
`tests/layouts/systemd/`.

## Grammar

The file is read character by character. Whitespace is space, tab, CR and LF; a line ends at
CR or LF, so CRLF, a lone CR and LF all end lines.

- Leading whitespace is skipped. A line whose first character is `#` or `;` is a comment. A
  backslash at the end of a comment line does not continue the comment.
- The key runs to `=`; trailing whitespace is trimmed from it. A line that ends before any `=`
  is ignored.
- Whitespace after `=` is skipped. The value is then:
  - **unquoted**: up to the end of the line, trailing whitespace removed. `#` is not a comment
    here. A backslash takes the next character literally; a backslash before a line break
    joins the next line. Before CRLF it consumes only the CR, so the LF still ends the value.
  - **single-quoted**: up to the next `'`, literally, across lines.
  - **double-quoted**: up to the next `"`, across lines. A backslash before `"`, `\`, a
    backtick or `$` yields that character; before LF it joins the lines; before anything
    else it is kept.
- A quote left open at the end of the file still yields its value, up to the end.
- No variable expansion happens in an `EnvironmentFile=`.

A variable name must be ASCII letters, digits and `_`, not starting with a digit. An assignment
with any other name (including `export A=1`, whose key is `export A`) is dropped; envs records
`invalid-key` and keeps the line. A later assignment of the same key wins.

## Refusals

- A NUL byte fails the read (`nul-byte`).
- envs cannot confirm, and refuses as `unconfirmed`, a UTF-8 byte order mark at the start of
  the file and any text after a closing quote, such as `A='a'b` or `A="a" 'b'`, which the
  reference would concatenate.
- A file that is not UTF-8 is refused; systemd skips only the assignments that are not.

## Writing

Unquoted values escape backslashes. A value with a line break, or leading or trailing
whitespace, is written in quotes.
