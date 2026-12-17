# Layout dialect `envrc-literal`

Reference: direnv v2.38.2, which runs an `.envrc` with bash inside the stdlib function
`source_env` (`internal/cmd/rc.go`, `internal/cmd/stdlib.sh`), then loads the environment
that the stdlib's EXIT trap dumps. The conformance cases are in `tests/layouts/envrc-literal/`.

envs never runs or evaluates an `.envrc`. It takes the lines whose meaning is fixed by their
text alone and reports every other line as not readable. It never guesses what such a line
does.

The expected values of these cases are typed by hand, then checked by a harness. The harness
runs the pinned direnv stdlib in bash 5.1.16, 5.2.37 and 5.3.20, in a scratch directory with
fake values, and compares what direnv would load. A case carries `verified` with that tag
when all three agree with envs.

## Lines envs takes

A taken line starts at top level: outside any quote, substitution, compound command or
continued line, and after the previous command has ended. envs finds these starts with a
small bash lexer. When the lexer meets a construct it does not follow, it stops, and every
later line is not readable. These constructs are:

- here-documents and process substitution;
- `((`, and `(` anywhere but at the start of a command;
- `case`, `function`, `coproc`, `alias`, `shopt`, `enable`, `declare`, `typeset`,
  `readonly`, `local` and `return`;
- an operator with no command before it;
- a closing keyword (`then`, `else`, `elif`, `do`, `fi`, `done`, `}`, `)`) that does not
  close the innermost open compound command, or that closes an empty part of it;
- a word right after a closed compound command or `]]` that is not a redirection, an
  operator or a keyword ending the enclosing compound command, which bash refuses; an
  empty `[[ ]]`; a line break inside `[[ ]]`;
- a command word made of a name and a `[` that the word does not close, since bash reads an
  assignment's subscript on across blanks and line breaks.

The old arithmetic form `$[ ... ]` is followed like `$(( ))`: lines inside it are not
readable.

Two forms are taken:

- `export NAME=WORD`. `export` is followed by spaces or tabs, the name is ASCII letters,
  digits and `_`, not starting with a digit, and `=` follows the name directly. WORD is
  literal, and only blanks and an optional `#` comment may follow it on its last line.
- `dotenv [WORD]` and `dotenv_if_exists [WORD]`, with an optional `#` comment. These are
  recorded as includes, with their line, their path and whether the file is required
  (`dotenv` fails when the file is missing; `dotenv_if_exists` does not). With no path, or an
  empty one, the stdlib reads `.env`; envs records no path. The path may name a directory,
  in which case the stdlib reads `.env` inside it; envs records the path as written and
  leaves that to the layer that reads includes. The included file is not read. Its path is
  relative to the directory of the `.envrc`, unless a line that is not readable changed the
  directory first.

A literal WORD is a run of the following parts. Each part reads as written:

- A plain byte. These are all bytes except the bash metacharacters (space, tab, newline,
  `|`, `&`, `;`, `(`, `)`, `<`, `>`), quotes and backslash, `$` and backtick, the glob
  characters `*`, `?` and `[`, `{`, `}` and `~`, and ASCII control bytes. Bytes from 0x80 up
  are plain. `#` is plain inside a word.
- A single-quoted run `'...'`, which may span lines.
- The escaped quote `\'`.

An empty WORD is an empty value. Anything else, such as double quotes, `$VAR`, `$(...)`,
`~` or a glob, makes the line not readable.

## Other lines

- Blank lines and comment lines are kept as they are, unless they are inside a quote, a
  substitution or a continued line, or come after the lexer stopped.
- Every other line is kept byte for byte and reported once per physical line with
  `not-readable`. This covers lines inside compound commands, functions and multi-line
  strings, and lines after the lexer stopped. A taken line inside an `if`, a loop or braces
  is not readable either, because whether it runs is not known.
- `export` of a name whose value does not reach the loaded environment is reported with
  `special-variable` and not taken. These names are bash's dynamic and read-only variables
  (`PWD`, `SHLVL`, `RANDOM` and others), names the stdlib uses itself (`direnv`, `REPLY`, the
  locals of `source_env`), names direnv drops (`DIRENV_CONFIG`, `DIRENV_BASH`,
  `DIRENV_IN_ENVRC`, `BASH_FUNC_*`, `__fish*`) and names direnv sets after the run
  (`DIRENV_DIR`, `DIRENV_FILE`, `DIRENV_DIFF`, `DIRENV_WATCHES`). Each was confirmed by
  exporting it alone under the three bash versions. Other `DIRENV_` names, such as
  `DIRENV_LOG_FORMAT`, are loaded like any name.

A later assignment of the same key wins.

## Limits

A line that is not readable still runs in direnv. It can change a value envs took (`unset`,
`cd`, `source`, `eval`, a function), or stop the file early. It can also make bash end with
a failing status, and then direnv loads nothing at all, not even the values envs took: a
failing command under `set -e`, or under `strict_env` in direnv's configuration; an unset
variable under `set -u`; a missing required include; a command whose name is computed, such
as `$(echo exit) 1`; a script run with `source` that exits. Files in direnv's `lib`
directory and `direnvrc` run first and can redefine `export` or `dotenv`, or turn on
`strict_env`. envs does not run the file, so it cannot tell whether any of this happens. The
`not-readable` finding is the signal: a file with no findings is one where none of this can
happen within the file itself.

## Refusals

- A NUL byte (`nul-byte`). bash drops it silently, which would change the value.
- A command that can keep direnv from loading anything, wherever it is in the file,
  including inside functions, substitutions, here-documents with an unquoted delimiter
  and lines after the lexer stopped (`unconfirmed`). envs compares each command name with
  its quotes and backslashes removed, so `exit`, `'exit'` and `\exit` match, also after
  `builtin`, `command` (and its options) or `eval`. Every word that `eval` reruns is
  checked, in any order. The names are:
  - `exit`, `exec`, `trap` and `kill` (also as a path such as `/bin/kill`), and
    `strict_env`;
  - `return` outside a function body;
  - `set` with an option word that holds `e`, `n` or `u` (such as `-e`, `-u`, `-n` or
    `-eu`), or with `errexit`, `nounset` or `noexec`; `shopt` with one of those three names.

  Each can keep the EXIT trap from dumping the environment, make bash exit with a failing
  status, or make a later failure do so; direnv then loads nothing. Whether they run cannot
  be read. A name that an expansion, a substitution, a glob or an ANSI-C escape builds is not
  resolved; such a line is reported as `not-readable`, as above. The same holds for a
  command that another program runs (`env kill`, `xargs kill`), an alias, and a line that
  redefines or unsets direnv's own functions or variables: the scan does not catch them,
  and only the `not-readable` finding on that line says that direnv may load nothing.
  The scan errs the other way too: an `exit` inside a command substitution, which leaves
  only the subshell, is still refused.
- A file that is not UTF-8 is refused.

The line is the only line break. A CR before LF is part of the line, so `export A=1` followed
by CRLF is not readable: bash would read the value as `1` plus CR.

## Writing

An edit rewrites only an `export` line that envs took. A value of plain bytes is written
bare; anything else is written in single quotes, and each quote in the value closes them
and is written as `\'`. For example, `a'b` becomes `'a'\''b'`. A value that changes the
line's quoting records `quote-style-changed`. A value with a NUL byte cannot be written.

A new key is appended as `export NAME=WORD` on a new line, after the last line. Special
names cannot be written.
