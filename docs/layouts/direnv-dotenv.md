# Layout dialect `direnv-dotenv`

Reference: `Parse` in direnv v2.38.2 (`pkg/dotenv/parse.go`), used by `dotenv` and
`dotenv_if_exists` in an `.envrc`. The conformance cases are in `tests/layouts/direnv-dotenv/`.

The expected values of these cases are typed by hand from the cited reference lines, then
read by a harness that runs the reference at its pinned tag; a case carries `verified` with
that tag when the harness agrees. A generator for these dialects, like the one for the
JavaScript dialects, arrives in a later release.

envs reports the value direnv hands to expansion: `$VAR` and `${VAR:-default}` are kept as
written in unquoted and double-quoted values. Expansion is a separate, later stage.

## Lines

The file is split on runs of CR and LF, so CRLF, a lone CR and blank lines all just separate
lines. Each line must match this pattern, where `\s` is `[\t\n\f\r ]` and `\w` is
`[0-9A-Za-z_]`:

    \A\s*(?:|#.*|(?:export\s+)?([\w.]+)(?:\s*=\s*|:\s+?)
      ('(?:'|[^'])*'|"(?:"|[^"])*"|[^\s#\n]+)?\s*(?:#.*)?)\z

- A blank line or a comment line is skipped. A line that does not match fails the file.
- The separator is `=` with optional whitespace around it, or `:` followed by at least one
  whitespace character. `A:1` fails.
- An unquoted value stops at whitespace or `#`. `A=1#c` is `1`, `A=#x` is empty, and
  `A=x y` fails.
- `export` followed by whitespace is dropped; `export=1` assigns the key `export`.
- Go's regular expressions pick the match a backtracking engine would, and the quoted
  alternatives are greedy: a quoted value ends at the last quote of its kind after which
  only whitespace and an optional comment remain. `A='a' 'b'` is `a' 'b`, `A='x' # 'c'` is
  `x' # 'c`, and `A="say \"hi\""` is `say "hi"`. When no such quote exists, the unquoted
  alternative is tried, so `A='x'y` is `'x'y`.
- `\s` and `\w` are ASCII only. A UTF-8 byte order mark at the start of the file is text,
  so the first line fails, unless it opens a multi-line value, which is then dropped.

## Multi-line values

A line that is not a comment, has a `=` or `:` that is neither first nor last, and whose value
starts with a quote not closed on that line (an escaped quote does not close it) opens a
multi-line value. Lines are joined with LF until a line whose trimmed text ends with the same
quote. The joined text is matched against the pattern; if it does not match, it is dropped
without an error (envs records `skipped-line`). A value still open at the end of the file
fails it. Because blank lines vanish in the split, they vanish from a multi-line value too.

## Values

- Single quotes are removed and the value is final.
- Double quotes are removed, `\n` and `\r` become LF and CR, then a backslash before any
  character except `$` is dropped. `\t` therefore becomes `t`, and `\$` stays for expansion.
- An unquoted value, or one that does not both start and end with the same quote (such as
  `'x'y`), is kept as written.

A later assignment of the same key wins.

## Refusals

envs refuses where direnv fails (`invalid-line`, `unterminated-quote`). A file that is not
UTF-8 is refused.

## Writing

A value with a `$` is only written in single quotes. A bare value must be one run without
whitespace or `#`; otherwise envs quotes it.
