# Layout dialect `systemd`

Reference: `parse_env_file_internal` in systemd v262.2 (`src/basic/env-file.c`), read through
`load_env_file` for `EnvironmentFile=`, with the name check that drops invalid variables
(`src/basic/env-util.c`, `src/core/execute.c`). The conformance cases are in
`tests/layouts/systemd/`.

The expected values of these cases are typed by hand from the cited reference lines, then
read by a harness that runs the reference at its pinned tag; a case carries `verified` with
that tag when the harness agrees. A generator for these dialects, like the one for the
JavaScript dialects, arrives in a later release.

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
- After a closing quote, whitespace is skipped and the value goes on: another quote opens a
  new quoted part, and any other character starts an unquoted part. The parts are joined,
  so `A='a'b` is `ab`, `A="a" 'b'` is `ab` and `A="x" # c "y"` is `x# c "y"`.
- A quote left open at the end of the file still yields its value, up to the end.
- No variable expansion happens in an `EnvironmentFile=`.

A variable name must be ASCII letters, digits and `_`, not starting with a digit. An assignment
with any other name (including `export A=1`, whose key is `export A`, and a key that starts
with a UTF-8 byte order mark) is dropped; envs records `invalid-key` and keeps the line. A
later assignment of the same key wins.

## Refusals

- A NUL byte fails the read (`nul-byte`).
- A file of up to 67108863 bytes (64 MiB minus one) always loads. A longer one loads only if
  it fits in the read buffer, whose size the allocator rounds up, usually by less than a
  page: envs refuses files up to 64 KiB past the limit as `unconfirmed`, and longer files,
  which fail with the usual page sizes, as `file-too-large`. A host whose allocator uses
  huge pages for large buffers can load a little more; envs does not model that.
- An assignment whose `key=value` text is longer than 131071 bytes passes systemd's check only
  where `ARG_MAX` is larger than its 128 KiB minimum; otherwise systemd drops it, and the
  earlier value of the same key with it. envs refuses it (`assignment-too-long`).
- A file that is not UTF-8 is refused, as systemd refuses the whole file: its assignment
  callback rejects a key or value that is not UTF-8, and the error ends the load.

## Writing

Unquoted values escape backslashes. A value with a line break, or leading or trailing
whitespace, is written in quotes. A value joined from several parts is rewritten whole, in
the plainest style that reads back, and the edit records `quote-style-changed`.
